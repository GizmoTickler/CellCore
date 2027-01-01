use std::{
    net::SocketAddr,
    os::fd::AsRawFd,
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    sync::watch,
    task::JoinSet,
};
use tokio_rustls::TlsConnector;

use crate::{
    auth::now_secs,
    state::{
        AppState, ModemSnapshot, SpeedtestLiveState, SpeedtestRfSnapshot, SpeedtestRun,
        SpeedtestSample, format_now_hms, mono_ms, save_json_atomic_async,
    },
};

mod mlab;

pub const SPEEDTEST_HISTORY_PATH: &str = "/etc/cellcore/speedtest_history.json";

const NATIVE_DEFAULT_HOST: &str = "speed.cloudflare.com";
const NATIVE_DEFAULT_PORT: u16 = 443;
const NATIVE_HTTP_PORT: u16 = 80;
const NATIVE_DL_STREAMS: usize = 8;
const NATIVE_UL_STREAMS: usize = 6;
const NATIVE_DL_CHUNK_BYTES: usize = 90_000_000;
/// Base upload POST size (`64 MiB`, staggered `+4 MiB` per stream up to `84 MiB`
/// across 6 streams = `444 MiB` total, staying under Cloudflare's `100 MB` proxy limit).
/// Keeps an 8 s cellular upload inside a single uninterrupted POST per stream and
/// prevents synchronized multi-stream HTTP/1.1 turnaround stalls even on faster links.
const NATIVE_UL_CHUNK_BYTES: usize = 64 * 1024 * 1024;
const NATIVE_UL_CHUNK_STAGGER_BYTES: usize = 4 * 1024 * 1024;
const NATIVE_UL_FALLBACK_CHUNK_BYTES: usize = 16 * 1024 * 1024;
/// Long enough to average over the swings of a shared cell.
const NATIVE_DL_SECS: u64 = 20;
const NATIVE_UL_SECS: u64 = 8;
const NATIVE_WARMUP_SECS: f64 = 2.0;

fn ul_chunk_bytes_for_stream(stream_idx: usize) -> usize {
    NATIVE_UL_CHUNK_BYTES + (stream_idx % NATIVE_UL_STREAMS) * NATIVE_UL_CHUNK_STAGGER_BYTES
}

fn fallback_ul_chunk_bytes(current: usize) -> Option<usize> {
    if current <= NATIVE_UL_FALLBACK_CHUNK_BYTES {
        None
    } else {
        Some((current / 2).max(NATIVE_UL_FALLBACK_CHUNK_BYTES))
    }
}

pub const SERVER_ID_CLOUDFLARE_HTTPS: i64 = 1;
pub const SERVER_ID_CLOUDFLARE_HTTP: i64 = 2;
pub const SERVER_ID_MLAB_BASE: i64 = 100;

/// Selectable speedtest target returned by `GET /api/v1/speedtest/servers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedtestServer {
    pub id: i64,
    pub engine: String,
    pub name: String,
    pub location: String,
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

/// Built-in Cloudflare targets (HTTPS `:443` primary to bypass carrier port-80 proxies,
/// plus explicit HTTP `:80` fallback).
pub fn builtin_servers() -> Vec<SpeedtestServer> {
    vec![
        SpeedtestServer {
            id: SERVER_ID_CLOUDFLARE_HTTPS,
            engine: "cloudflare".into(),
            name: "Cloudflare Edge (HTTPS :443)".into(),
            location: "Anycast Edge (TLS)".into(),
            host: NATIVE_DEFAULT_HOST.into(),
            port: NATIVE_DEFAULT_PORT,
            tls: true,
        },
        SpeedtestServer {
            id: SERVER_ID_CLOUDFLARE_HTTP,
            engine: "cloudflare-http".into(),
            name: "Cloudflare Edge (HTTP :80)".into(),
            location: "Anycast Edge (Plaintext)".into(),
            host: NATIVE_DEFAULT_HOST.into(),
            port: NATIVE_HTTP_PORT,
            tls: false,
        },
    ]
}

/// Discover selectable speedtest targets: Cloudflare HTTPS `:443`, Cloudflare HTTP `:80`,
/// and the nearest M-Lab NDT7 machines (gracefully returning built-in Cloudflare targets if offline).
#[allow(dead_code)]
pub async fn list_servers() -> Vec<SpeedtestServer> {
    let mut servers = builtin_servers();
    let bind = crate::vpn::bypass_iface();
    let url = format!(
        "https://locate.measurementlab.net/v2/nearest/ndt/ndt7?client_name=cellcore&client_version={}",
        env!("CARGO_PKG_VERSION")
    );
    let mut args: Vec<&str> = vec!["-fsS", "--proto", "=https", "--max-time", "5", "--max-filesize", "65536"];
    if let Some(dev) = bind.as_deref() {
        args.extend(["--interface", dev]);
    }
    args.push(&url);
    if let Ok(body) = crate::proc_exec::run_cmd("curl", &args, Duration::from_secs(6)).await
        && let Ok(targets) = mlab::parse_locate(body.as_bytes())
    {
        for (idx, t) in targets.into_iter().take(4).enumerate() {
            let loc = match (t.city.is_empty(), t.country.is_empty()) {
                (false, false) => format!("{}, {}", t.city, t.country),
                (false, true) => t.city.clone(),
                (true, false) => t.country.clone(),
                (true, true) => "Nearest M-Lab".into(),
            };
            servers.push(SpeedtestServer {
                id: SERVER_ID_MLAB_BASE + idx as i64,
                engine: "mlab".into(),
                name: format!("M-Lab NDT7 ({})", t.machine),
                location: loc,
                host: t.machine,
                port: 80,
                tls: false,
            });
        }
    }
    servers
}

static CLOUDFLARE_TLS_CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();

fn build_system_tls_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let bundle_paths = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-bundle.crt",
    ];
    for p in bundle_paths {
        if Path::new(p).exists()
            && let Ok(iter) = CertificateDer::pem_file_iter(p)
        {
            for cert in iter.flatten() {
                let _ = roots.add(cert);
            }
            if !roots.is_empty() {
                break;
            }
        }
    }
    if roots.is_empty()
        && let Ok(rd) = std::fs::read_dir("/etc/ssl/certs")
    {
        for ent in rd.flatten() {
            let path = ent.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "pem" | "crt"))
                && let Ok(iter) = CertificateDer::pem_file_iter(&path)
            {
                for cert in iter.flatten() {
                    let _ = roots.add(cert);
                }
            }
        }
    }
    if roots.is_empty() {
        return Err("No system CA root certificates found in /etc/ssl/certs".into());
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS protocol config: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn cloudflare_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    CLOUDFLARE_TLS_CFG
        .get_or_init(build_system_tls_client_config)
        .clone()
}

/// Transport stream for Cloudflare measurement connections: plaintext HTTP `:80`
/// or TLS-encrypted HTTPS `:443` (default, bypassing carrier port-80 transparent proxies).
enum NativeStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl NativeStream {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        match self {
            Self::Plain(s) => s.as_raw_fd(),
            Self::Tls(s) => s.get_ref().0.as_raw_fd(),
        }
    }

    fn plain_tcp(&self) -> Option<&TcpStream> {
        match self {
            Self::Plain(s) => Some(s),
            Self::Tls(_) => None,
        }
    }
}

async fn connect_native_stream(
    addr: SocketAddr,
    host: &str,
    use_tls: bool,
    tls_cfg: Option<&Arc<rustls::ClientConfig>>,
    bypass_dev: Option<&str>,
    notsent_lowat: Option<i32>,
) -> Result<NativeStream, String> {
    let tcp = connect_native_socket(addr, bypass_dev, notsent_lowat).await?;
    if !use_tls {
        return Ok(NativeStream::Plain(tcp));
    }
    let cfg = match tls_cfg {
        Some(c) => Arc::clone(c),
        None => cloudflare_tls_config()?,
    };
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("invalid TLS server name {host:?}"))?;
    let connector = TlsConnector::from(cfg);
    let tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    Ok(NativeStream::Tls(Box::new(tls)))
}

/// Grace period after a local speedtest ends during which rmnet byte deltas
/// are still draining and must not falsely trip failover or standby-leak alerts.
const SELF_TRAFFIC_SETTLE_MS: u64 = 15_000;

static LAST_SPEEDTEST_END_MONO_MS: AtomicU64 = AtomicU64::new(0);
static SPEEDTEST_RUNNING: AtomicBool = AtomicBool::new(false);
static NEXT_SPEEDTEST_RUN_ID: AtomicU64 = AtomicU64::new(1);
/// Held by `cellctl bench speedtest` for its whole run. A real speed test
/// and the loopback benchmark exclude each other (and the benchmark excludes
/// itself): each sets its own flag first and then looks at the other's, so
/// when both start at once at least one of them backs out.
static BENCH_RUNNING: AtomicBool = AtomicBool::new(false);

/// One side of the mutual exclusion: set `mine`, then look at `theirs`.
/// `false` (with `mine` cleared again) when the other side is running.
fn claim_against(mine: &AtomicBool, theirs: &AtomicBool) -> bool {
    mine.store(true, Ordering::SeqCst);
    if theirs.load(Ordering::SeqCst) {
        mine.store(false, Ordering::SeqCst);
        return false;
    }
    true
}

/// Tests that start a real speed test or the loopback benchmark share the
/// process-wide flags above: they take this lock so that they exclude each
/// other the way the daemon makes the real things exclude each other.
#[cfg(test)]
pub(crate) static TEST_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct BenchClaim;

/// The benchmark's side: refuses a second benchmark, then a real test.
fn claim_bench(bench: &AtomicBool, real: &AtomicBool) -> Result<(), String> {
    if bench.swap(true, Ordering::SeqCst) {
        return Err("a throughput benchmark is already running".into());
    }
    if !claim_against(bench, real) {
        return Err("a speed test is running".into());
    }
    Ok(())
}

impl BenchClaim {
    fn take() -> Result<BenchClaim, String> {
        claim_bench(&BENCH_RUNNING, &SPEEDTEST_RUNNING).map(|()| BenchClaim)
    }
}

impl Drop for BenchClaim {
    fn drop(&mut self) {
        BENCH_RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Lock-free check returning true while CellCore's own speedtest is running (or
/// within `SELF_TRAFFIC_SETTLE_MS` after it finished) so the failover throughput
/// heuristic and standby-leak detector handle self-generated test traffic safely.
pub fn is_self_traffic_active() -> bool {
    if SPEEDTEST_RUNNING.load(Ordering::Acquire) {
        return true;
    }
    let ended = LAST_SPEEDTEST_END_MONO_MS.load(Ordering::Acquire);
    ended != 0 && mono_ms().saturating_sub(ended) < SELF_TRAFFIC_SETTLE_MS
}

pub fn compute_bufferbloat_grade(
    idle_ping: Option<f64>,
    dl_iqm: Option<f64>,
    ul_iqm: Option<f64>,
) -> String {
    let Some(idle) = idle_ping.filter(|&v| v > 0.0 && v.is_finite()) else {
        return "--".into();
    };
    let dl_delta = dl_iqm.map(|v| (v - idle).max(0.0)).unwrap_or(0.0);
    let ul_delta = ul_iqm.map(|v| (v - idle).max(0.0)).unwrap_or(0.0);
    let worst = dl_delta.max(ul_delta);
    if worst < 5.0 {
        "A+".into()
    } else if worst < 15.0 {
        "A".into()
    } else if worst < 30.0 {
        "B".into()
    } else if worst < 60.0 {
        "C".into()
    } else if worst < 150.0 {
        "D".into()
    } else {
        "F".into()
    }
}

/// Interquartile mean (IQM) of positive finite latency samples — robust against
/// single-packet spikes, matching Cloudflare loaded-latency reporting.
pub fn compute_iqm(samples: &[f64]) -> Option<f64> {
    let mut vals: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .collect();
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    if vals.len() < 4 {
        let mean = vals.iter().sum::<f64>() / vals.len() as f64;
        return Some(round2(mean));
    }
    let lo = vals.len() / 4;
    let hi = vals.len() - lo;
    let slice = &vals[lo..hi];
    let mean = slice.iter().sum::<f64>() / slice.len() as f64;
    Some(round2(mean))
}

/// Compute jitter as the mean absolute difference between consecutive RTT samples.
pub fn compute_jitter(samples: &[f64]) -> Option<f64> {
    if samples.len() < 2 {
        return Some(0.0);
    }
    let mut sum = 0.0;
    let mut count = 0usize;
    for w in samples.windows(2) {
        if w[0].is_finite() && w[1].is_finite() {
            sum += (w[1] - w[0]).abs();
            count += 1;
        }
    }
    (count > 0).then(|| round2(sum / count as f64))
}

/// Parse Cloudflare edge headers (`cf-meta-ip` and `cf-ray` PoP code) from a raw HTTP header block.
pub fn parse_cf_meta_headers(headers_text: &str) -> (Option<String>, Option<String>) {
    let mut ext_ip = None;
    let mut colo = None;
    for line in headers_text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "cf-meta-ip" && !val.is_empty() {
                ext_ip = Some(val.to_string());
            } else if key == "cf-ray"
                && let Some((_, pop)) = val.rsplit_once('-')
                && pop.len() == 3
                && pop.bytes().all(|b| b.is_ascii_alphabetic())
            {
                colo = Some(pop.to_ascii_uppercase());
            }
        }
    }
    (ext_ip, colo)
}

/// Parse Cloudflare `/cdn-cgi/trace` plain-text `key=value` body for `ip` and `colo`.
pub fn parse_cf_trace_body(body_text: &str) -> (Option<String>, Option<String>) {
    let mut ext_ip = None;
    let mut colo = None;
    for line in body_text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "ip" && !val.is_empty() {
                ext_ip = Some(val.to_string());
            } else if key == "colo"
                && val.len() == 3
                && val.bytes().all(|b| b.is_ascii_alphabetic())
            {
                colo = Some(val.to_ascii_uppercase());
            }
        }
    }
    (ext_ip, colo)
}

/// Check whether HTTP response headers request closing the keep-alive connection.
fn header_requests_close(headers_text: &str) -> bool {
    for line in headers_text.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("connection")
            && v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        {
            return true;
        }
    }
    false
}

/// Release the speedtest ownership slot only if `run_id` still owns it.
/// Returns `true` if `run_id` was still the active owner.
async fn finish_speedtest_slot(state: &AppState, run_id: u64) -> bool {
    let mut pid_guard = state.speedtest_pid.lock().await;
    if *pid_guard != Some(run_id) {
        return false;
    }
    *pid_guard = None;
    *state.speedtest_cancel.lock().await = None;
    SPEEDTEST_RUNNING.store(false, Ordering::Release);
    LAST_SPEEDTEST_END_MONO_MS.store(mono_ms(), Ordering::Release);
    true
}

/// Which servers a speed test measures against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// Cloudflare's edge over HTTPS `:443` (`speed.cloudflare.com`); recorded as `native`.
    Cloudflare,
    /// Cloudflare's edge over plaintext HTTP `:80` (explicit fallback target).
    CloudflareHttp,
    /// The nearest M-Lab (Measurement Lab) NDT7 server.
    Mlab,
}

impl Engine {
    /// `auto`, `native`, `cloudflare`, `cloudflare-https`, `https` or nothing: Cloudflare HTTPS `:443`;
    /// `cloudflare-http` / `http`: Cloudflare HTTP `:80`; `mlab` (`m-lab`, `ndt7`): M-Lab.
    pub fn parse(s: Option<&str>) -> Result<Self, String> {
        match s.map(str::trim).unwrap_or("") {
            "" | "auto" | "native" | "cloudflare" | "cloudflare-https" | "https" => Ok(Self::Cloudflare),
            "cloudflare-http" | "http" => Ok(Self::CloudflareHttp),
            "mlab" | "m-lab" | "ndt7" => Ok(Self::Mlab),
            "ookla" => Err("Ookla is no longer offered: its terms do not allow it on a modem (use \"cloudflare\" or \"mlab\")".into()),
            other => Err(format!("Unsupported speedtest engine {other:?} (use \"cloudflare\", \"cloudflare-http\", or \"mlab\")")),
        }
    }
}

/// Check a start request (HTTP and `cellctl`). Neither engine takes a
/// server number (Cloudflare is anycast, M-Lab picks the nearest machine).
pub fn parse_start(engine: Option<&str>, server_id: Option<i64>) -> Result<Engine, String> {
    let engine = Engine::parse(engine)?;
    if server_id.is_some() {
        return Err("serverId is not supported: the server is chosen automatically".into());
    }
    Ok(engine)
}

/// Resolve a multi-server selection request (`GET /api/v1/speedtest/servers` IDs)
/// to an `Engine`: `1` = Cloudflare HTTPS `:443`, `2` = Cloudflare HTTP `:80`,
/// `>= 100` = M-Lab NDT7, `None` = `Engine::parse(engine)`.
#[allow(dead_code)]
pub fn resolve_start_target(engine: Option<&str>, server_id: Option<i64>) -> Result<Engine, String> {
    match server_id {
        None => Engine::parse(engine),
        Some(SERVER_ID_CLOUDFLARE_HTTPS) => Ok(Engine::Cloudflare),
        Some(SERVER_ID_CLOUDFLARE_HTTP) => Ok(Engine::CloudflareHttp),
        Some(id) if id >= SERVER_ID_MLAB_BASE => Ok(Engine::Mlab),
        Some(other) => Err(format!(
            "Unsupported serverId {other} (expected 1=Cloudflare HTTPS, 2=Cloudflare HTTP, or >=100=M-Lab)"
        )),
    }
}

/// What one run measures against.
enum RunPlan {
    Cloudflare {
        host: String,
        port: u16,
        use_tls: bool,
        tls_cfg: Option<Arc<rustls::ClientConfig>>,
    },
    /// `targets`: the machines to use (from M-Lab's locate service when `None`).
    Mlab { targets: Option<Vec<mlab::Target>> },
}

/// The wire protocol the transfer streams and latency probes speak.
enum Proto {
    Cloudflare {
        host: String,
        use_tls: bool,
        tls_cfg: Option<Arc<rustls::ClientConfig>>,
        meas_id: u64,
        probe_path: ProbePath,
    },
    /// One WebSocket per direction (the NDT7 design); latency comes from
    /// the server's TCP_INFO (download) and ours (upload).
    Mlab(Arc<mlab::Session>),
}

pub async fn start_speedtest(state: AppState, engine: Engine) -> Result<(), String> {
    let plan = match engine {
        Engine::Cloudflare => RunPlan::Cloudflare {
            host: NATIVE_DEFAULT_HOST.to_string(),
            port: NATIVE_DEFAULT_PORT,
            use_tls: true,
            tls_cfg: None,
        },
        Engine::CloudflareHttp => RunPlan::Cloudflare {
            host: NATIVE_DEFAULT_HOST.to_string(),
            port: NATIVE_HTTP_PORT,
            use_tls: false,
            tls_cfg: None,
        },
        Engine::Mlab => RunPlan::Mlab { targets: None },
    };
    start_run(state, plan, None).await
}

// ---------------------------------------------------------------------------
// Pure-Rust Native Multi-Stream Speedtest & Loaded Bufferbloat Engine
// ---------------------------------------------------------------------------

/// Fallback send-buffer bound for kernels without `TCP_NOTSENT_LOWAT`.
const UL_FALLBACK_SNDBUF_BYTES: i32 = 128 * 1024;

/// Connect a measurement socket.
///
/// Socket buffers are left to kernel autotuning: pinning `SO_RCVBUF`/`SO_SNDBUF`
/// switches autotuning off and is clamped by `rmem_max`/`wmem_max`, which on a stock
/// system caps the per-stream window far below a fast link and under-reports it.
/// Upload streams pass `notsent_lowat` instead: the socket stops accepting data once
/// that many bytes are queued but not yet sent, so the byte counter cannot run ahead
/// of the link, while the in-flight window still grows with the path.
async fn connect_native_socket(
    addr: SocketAddr,
    bypass_dev: Option<&str>,
    notsent_lowat: Option<i32>,
) -> Result<TcpStream, String> {
    let sock = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(|e| format!("socket: {e}"))?;

    unsafe {
        if let Some(lowat) = notsent_lowat {
            let rc = libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NOTSENT_LOWAT,
                (&lowat as *const i32) as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            );
            if rc != 0 {
                let _ = libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&UL_FALLBACK_SNDBUF_BYTES as *const i32) as *const libc::c_void,
                    std::mem::size_of::<i32>() as libc::socklen_t,
                );
            }
        }
        if let Some(dev) = bypass_dev {
            let mut ifname = dev.as_bytes().to_vec();
            ifname.push(0);
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                ifname.as_ptr() as *const libc::c_void,
                ifname.len() as libc::socklen_t,
            );
        }
    }
    let stream = tokio::time::timeout(Duration::from_secs(5), sock.connect(addr))
        .await
        .map_err(|_| "connect timed out".to_string())?
        .map_err(|e| format!("connect: {e}"))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Largest chunk discarded per wake-up of a download stream.
const DL_DISCARD_MAX_BYTES: usize = 1024 * 1024;

/// Count and discard up to `max` received bytes without copying them to user space
/// (`MSG_TRUNC` on a TCP socket). Returns 0 at end of stream.
async fn discard_received(stream: &TcpStream, max: usize) -> std::io::Result<usize> {
    let fd = stream.as_raw_fd();
    loop {
        stream.readable().await?;
        let res = stream.try_io(tokio::io::Interest::READABLE, || {
            let n = unsafe { libc::recv(fd, std::ptr::null_mut(), max, libc::MSG_TRUNC) };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        });
        match res {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            other => return other,
        }
    }
}

/// The kernel does not implement the copy-free discard for this socket.
fn discard_unsupported(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::EFAULT) | Some(libc::EOPNOTSUPP)
    )
}

fn parse_http_status(headers: &str) -> u16 {
    headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0)
}

#[derive(Debug)]
enum ProbeErr {
    /// Clean keep-alive socket recycle by the remote edge (EOF / reset on reused socket)
    /// — NOT network packet loss; caller should transparently reconnect once.
    KeepAliveClosed,
    /// Genuine probe timeout or transport error.
    Transport(String),
}

async fn read_http_headers_typed(stream: &mut NativeStream) -> Result<(String, Vec<u8>), ProbeErr> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut tmp))
            .await
            .map_err(|_| ProbeErr::Transport("header timeout".to_string()))?
            .map_err(|e| {
                if buf.is_empty()
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::UnexpectedEof
                    )
                {
                    ProbeErr::KeepAliveClosed
                } else {
                    ProbeErr::Transport(format!("header read: {e}"))
                }
            })?;
        if n == 0 {
            if buf.is_empty() {
                return Err(ProbeErr::KeepAliveClosed);
            }
            return Err(ProbeErr::Transport("unexpected EOF reading HTTP headers".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr = String::from_utf8_lossy(&buf[..pos]).to_string();
            let rest = buf[pos + 4..].to_vec();
            return Ok((hdr, rest));
        }
        if buf.len() > 16384 {
            return Err(ProbeErr::Transport("HTTP response headers too large".into()));
        }
    }
}

async fn read_http_headers(stream: &mut NativeStream) -> Result<(String, Vec<u8>), String> {
    read_http_headers_typed(stream).await.map_err(|e| match e {
        ProbeErr::KeepAliveClosed => "keep-alive closed".into(),
        ProbeErr::Transport(s) => s,
    })
}

async fn read_tcp_http_headers(stream: &mut TcpStream) -> Result<(String, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut tmp))
            .await
            .map_err(|_| "header timeout".to_string())?
            .map_err(|e| format!("header read: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading HTTP headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr = String::from_utf8_lossy(&buf[..pos]).to_string();
            let rest = buf[pos + 4..].to_vec();
            return Ok((hdr, rest));
        }
        if buf.len() > 16384 {
            return Err("HTTP response headers too large".into());
        }
    }
}

fn parse_content_length(headers: &str) -> Option<usize> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            return v.trim().parse::<usize>().ok();
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbePath {
    /// Native Cloudflare edge endpoint (`/cdn-cgi/trace`): bypasses the
    /// `/__down` JS Worker (which adds 30-100 ms overhead and tarpits rapid
    /// `bytes=0` probes to 400-4000+ ms, causing bogus latency, jitter, and loss).
    CfTrace,
    /// Legacy fallback (`/__down?measId=...&bytes=0`) used only if a non-Cloudflare
    /// or test server does not serve `/cdn-cgi/trace`.
    DownZero,
}

async fn probe_http_rtt_typed(
    stream: &mut NativeStream,
    host: &str,
    meas_id: u64,
    path: ProbePath,
) -> Result<(f64, String, String, bool), ProbeErr> {
    let req_path = match path {
        ProbePath::CfTrace => "/cdn-cgi/trace".to_string(),
        ProbePath::DownZero => format!("/__down?measId={meas_id}&bytes=0"),
    };
    let req = format!(
        "GET {req_path} HTTP/1.1\r\nHost: {host}\r\nReferer: https://speed.cloudflare.com/\r\nUser-Agent: CellCore-NativeSpeedtest/2.0\r\nConnection: keep-alive\r\n\r\n"
    );
    let t0 = Instant::now();
    tokio::time::timeout(Duration::from_secs(3), stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| ProbeErr::Transport("probe write timeout".to_string()))?
        .map_err(|e| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) {
                ProbeErr::KeepAliveClosed
            } else {
                ProbeErr::Transport(format!("probe write: {e}"))
            }
        })?;
    let (hdr, rest) = read_http_headers_typed(stream).await?;
    let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mut body = rest;
    let mut framing_clean = true;
    if let Some(cl) = parse_content_length(&hdr)
        && cl > body.len()
    {
        let mut rem = cl - body.len();
        let mut sink = [0u8; 2048];
        let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while rem > 0 {
            let take = rem.min(sink.len());
            match tokio::time::timeout_at(drain_deadline, stream.read(&mut sink[..take])).await {
                Ok(Ok(n)) if n > 0 => {
                    if body.len() < 4096 {
                        let keep = n.min(4096 - body.len());
                        body.extend_from_slice(&sink[..keep]);
                    }
                    rem -= n;
                }
                _ => {
                    framing_clean = false;
                    break;
                }
            }
        }
    }
    let body_text = String::from_utf8_lossy(&body).to_string();
    Ok((rtt_ms, hdr, body_text, framing_clean))
}

async fn probe_http_rtt(
    stream: &mut NativeStream,
    host: &str,
    meas_id: u64,
    path: ProbePath,
) -> Result<(f64, String, String, bool), String> {
    probe_http_rtt_typed(stream, host, meas_id, path)
        .await
        .map_err(|e| match e {
            ProbeErr::KeepAliveClosed => "keep-alive closed".into(),
            ProbeErr::Transport(s) => s,
        })
}

#[allow(clippy::too_many_arguments)]
async fn native_dl_worker(
    addr: SocketAddr,
    host: String,
    use_tls: bool,
    tls_cfg: Option<Arc<rustls::ClientConfig>>,
    meas_id: u64,
    bypass_dev: Option<String>,
    bytes_total: Arc<AtomicU64>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let req = format!(
        "GET /__down?measId={meas_id}&bytes={NATIVE_DL_CHUNK_BYTES} HTTP/1.1\r\nHost: {host}\r\nReferer: https://speed.cloudflare.com/\r\nUser-Agent: CellCore-NativeSpeedtest/1.2\r\nConnection: keep-alive\r\n\r\n"
    );
    let mut buf = vec![0u8; 64 * 1024];
    while !*stop_rx.borrow() {
        // Receive window is left to tcp_rmem autotuning (see connect_native_socket).
        let conn = tokio::select! {
            _ = stop_rx.changed() => break,
            res = connect_native_stream(addr, &host, use_tls, tls_cfg.as_ref(), bypass_dev.as_deref(), None) => res,
        };
        // Payload is only counted, never inspected: discard it in the kernel on plain TCP.
        // TLS streams decrypt into `buf` (and plain TCP falls back to `buf` if kernel refuses MSG_TRUNC).
        let mut discard_in_kernel = !use_tls;
        let Ok(mut stream) = conn else {
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis(120)) => continue,
            }
        };
        while !*stop_rx.borrow() {
            let write_res = tokio::select! {
                _ = stop_rx.changed() => break,
                res = stream.write_all(req.as_bytes()) => res,
            };
            if write_res.is_err() {
                break;
            }
            let hdr_res = tokio::select! {
                _ = stop_rx.changed() => break,
                res = read_http_headers(&mut stream) => res,
            };
            let Ok((hdr, rest)) = hdr_res else {
                break;
            };
            let status = parse_http_status(&hdr);
            if status == 429 {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(400)) => break,
                }
            }
            if !(200..300).contains(&status) {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(250)) => break,
                }
            }
            let target = parse_content_length(&hdr).unwrap_or(NATIVE_DL_CHUNK_BYTES);
            let mut got = rest.len();
            bytes_total.fetch_add(got as u64, Ordering::Relaxed);
            let mut eof = false;
            while got < target && !*stop_rx.borrow() {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = async {
                        if discard_in_kernel && let Some(tcp) = stream.plain_tcp() {
                            discard_received(tcp, DL_DISCARD_MAX_BYTES.min(target - got)).await
                        } else {
                            let take = buf.len().min(target - got);
                            stream.read(&mut buf[..take]).await
                        }
                    } => {
                        match res {
                            Err(ref e) if discard_in_kernel && discard_unsupported(e) => {
                                discard_in_kernel = false;
                            }
                            Ok(0) | Err(_) => {
                                eof = true;
                                break;
                            }
                            Ok(n) => {
                                got += n;
                                bytes_total.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
            if eof || header_requests_close(&hdr) {
                break;
            }
        }
    }
}

const NATIVE_UL_PAYLOAD_BYTES: usize = 64 * 1024;

#[cfg(target_os = "linux")]
fn read_tcp_bytes_acked(fd: std::os::fd::RawFd) -> Option<u64> {
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast::<libc::c_void>(),
            &mut len,
        )
    };
    let needed = std::mem::offset_of!(libc::tcp_info, tcpi_bytes_acked) + std::mem::size_of::<u64>();
    if rc == 0 && (len as usize) >= needed {
        Some(info.tcpi_bytes_acked)
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
fn read_tcp_bytes_acked(_fd: std::os::fd::RawFd) -> Option<u64> {
    None
}

/// Smoothed RTT of a socket, in µs (TCP_INFO `tcpi_rtt`).
#[cfg(target_os = "linux")]
fn read_tcp_rtt_us(fd: std::os::fd::RawFd) -> Option<u32> {
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast::<libc::c_void>(),
            &mut len,
        )
    };
    let needed = std::mem::offset_of!(libc::tcp_info, tcpi_rtt) + std::mem::size_of::<u32>();
    (rc == 0 && (len as usize) >= needed).then_some(info.tcpi_rtt)
}

#[cfg(not(target_os = "linux"))]
fn read_tcp_rtt_us(_fd: std::os::fd::RawFd) -> Option<u32> {
    None
}

pub fn compute_probe_loss_pct(sent: u64, failed: u64) -> Option<f64> {
    if sent == 0 {
        return None;
    }
    Some(round2(((failed.min(sent) as f64) / (sent as f64)) * 100.0))
}

#[derive(Default)]
struct UlPhaseStats {
    chunks_done: AtomicU64,
    http_429: AtomicU64,
    http_other_err: AtomicU64,
    reconnects: AtomicU64,
}

impl UlPhaseStats {
    fn has_anomalies(&self) -> bool {
        self.http_429.load(Ordering::Relaxed) > 0
            || self.http_other_err.load(Ordering::Relaxed) > 0
            || self.reconnects.load(Ordering::Relaxed) > 0
    }
}

fn credit_tcp_bytes_acked(
    fd: std::os::fd::RawFd,
    last_acked: &mut u64,
    bytes_total: &AtomicU64,
) -> bool {
    if let Some(acked) = read_tcp_bytes_acked(fd) {
        let delta = acked.saturating_sub(*last_acked);
        if delta > 0 {
            bytes_total.fetch_add(delta, Ordering::Relaxed);
            *last_acked = acked;
        }
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
async fn native_ul_worker(
    addr: SocketAddr,
    host: String,
    use_tls: bool,
    tls_cfg: Option<Arc<rustls::ClientConfig>>,
    meas_id: u64,
    bypass_dev: Option<String>,
    payload: Arc<[u8]>,
    initial_chunk_bytes: usize,
    bytes_total: Arc<AtomicU64>,
    stats: Option<Arc<UlPhaseStats>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut chunk_bytes = initial_chunk_bytes.max(1);
    while !*stop_rx.borrow() {
        // Bound the not-yet-sent backlog (128 KiB per stream) so cellular uploads don't
        // show a fake initial buffer-fill spike followed by a drain stall.
        let conn = tokio::select! {
            _ = stop_rx.changed() => break,
            res = connect_native_stream(addr, &host, use_tls, tls_cfg.as_ref(), bypass_dev.as_deref(), Some(128 * 1024)) => res,
        };
        let Ok(mut stream) = conn else {
            if let Some(ref s) = stats {
                s.reconnects.fetch_add(1, Ordering::Relaxed);
            }
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis(120)) => continue,
            }
        };
        let fd = stream.as_raw_fd();
        let (mut use_tcp_info, mut last_acked) = match read_tcp_bytes_acked(fd) {
            Some(acked) => (true, acked),
            None => (false, 0),
        };
        let header = format!(
            "POST /__up?measId={meas_id} HTTP/1.1\r\nHost: {host}\r\nReferer: https://speed.cloudflare.com/\r\nUser-Agent: CellCore-NativeSpeedtest/1.2\r\nContent-Type: application/octet-stream\r\nContent-Length: {chunk_bytes}\r\nConnection: keep-alive\r\n\r\n"
        );
        while !*stop_rx.borrow() {
            let hdr_write = tokio::select! {
                _ = stop_rx.changed() => break,
                res = stream.write_all(header.as_bytes()) => res,
            };
            if hdr_write.is_err() {
                if let Some(ref s) = stats {
                    s.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
            let mut sent = 0usize;
            let mut failed = false;
            while sent < chunk_bytes && !*stop_rx.borrow() {
                let to_send = (chunk_bytes - sent).min(payload.len());
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = stream.write_all(&payload[..to_send]) => {
                        if res.is_err() {
                            failed = true;
                            break;
                        }
                        sent += to_send;
                        if use_tcp_info {
                            if !credit_tcp_bytes_acked(fd, &mut last_acked, &bytes_total) {
                                use_tcp_info = false;
                                bytes_total.fetch_add(to_send as u64, Ordering::Relaxed);
                            }
                        } else {
                            bytes_total.fetch_add(to_send as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
            if use_tcp_info {
                credit_tcp_bytes_acked(fd, &mut last_acked, &bytes_total);
            }
            if failed {
                if let Some(ref s) = stats {
                    s.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
            if *stop_rx.borrow() {
                break;
            }
            // Drain the short 200 OK response before reusing keep-alive socket,
            // continuing to credit in-flight TCP ACKs while the edge drains the tail.
            let hdr_res = {
                let hdr_fut = read_http_headers(&mut stream);
                tokio::pin!(hdr_fut);
                let mut ack_tick = tokio::time::interval_at(
                    tokio::time::Instant::now() + Duration::from_millis(125),
                    Duration::from_millis(125),
                );
                ack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => break None,
                        _ = ack_tick.tick(), if use_tcp_info => {
                            credit_tcp_bytes_acked(fd, &mut last_acked, &bytes_total);
                        }
                        res = &mut hdr_fut => break Some(res),
                    }
                }
            };
            if use_tcp_info {
                credit_tcp_bytes_acked(fd, &mut last_acked, &bytes_total);
            }
            let Some(hdr_res) = hdr_res else {
                break;
            };
            let Ok((hdr, rest)) = hdr_res else {
                if let Some(ref s) = stats {
                    s.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                break;
            };
            let status = parse_http_status(&hdr);
            if status == 413
                && let Some(smaller) = fallback_ul_chunk_bytes(chunk_bytes)
            {
                chunk_bytes = smaller;
                if let Some(ref s) = stats {
                    s.http_other_err.fetch_add(1, Ordering::Relaxed);
                    s.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
            if status == 429 {
                if let Some(ref s) = stats {
                    s.http_429.fetch_add(1, Ordering::Relaxed);
                    s.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(400)) => break,
                }
            }
            if !(200..300).contains(&status) {
                if let Some(ref s) = stats {
                    s.http_other_err.fetch_add(1, Ordering::Relaxed);
                    s.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(250)) => break,
                }
            }
            if let Some(ref s) = stats {
                s.chunks_done.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(cl) = parse_content_length(&hdr)
                && cl > rest.len()
            {
                let mut rem = cl - rest.len();
                let mut sink = [0u8; 512];
                let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                while rem > 0 && !*stop_rx.borrow() {
                    let take = rem.min(sink.len());
                    let read_res = tokio::select! {
                        _ = stop_rx.changed() => break,
                        res = tokio::time::timeout_at(drain_deadline, stream.read(&mut sink[..take])) => res,
                    };
                    match read_res {
                        Ok(Ok(n)) if n > 0 => rem = rem.saturating_sub(n),
                        _ => break,
                    }
                }
            }
            if header_requests_close(&hdr) {
                if let Some(ref s) = stats {
                    s.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
        }
    }
}

/// Probe a single HTTP(S) RTT, transparently reconnecting once when the remote
/// server closes an idle/max-requests keep-alive socket so normal keep-alive
/// recycles are never miscounted as packet loss.
#[allow(clippy::too_many_arguments)]
async fn probe_once_with_keepalive_retry(
    stream_opt: &mut Option<NativeStream>,
    addr: SocketAddr,
    host: &str,
    use_tls: bool,
    tls_cfg: Option<&Arc<rustls::ClientConfig>>,
    meas_id: u64,
    bypass_dev: Option<&str>,
    path: ProbePath,
) -> Result<f64, ()> {
    let mut reused = stream_opt.is_some();
    for _attempt in 0..2 {
        if stream_opt.is_none() {
            match connect_native_stream(addr, host, use_tls, tls_cfg, bypass_dev, None).await {
                Ok(s) => {
                    *stream_opt = Some(s);
                    reused = false;
                }
                Err(_) => return Err(()),
            }
        }
        let s = stream_opt.as_mut().expect("stream populated");
        match probe_http_rtt_typed(s, host, meas_id, path).await {
            Ok((rtt, hdr, _body, clean)) => {
                let status = parse_http_status(&hdr);
                if !clean || header_requests_close(&hdr) {
                    *stream_opt = None;
                }
                if (200..300).contains(&status) {
                    return Ok(rtt);
                }
                *stream_opt = None;
                return Err(());
            }
            Err(ProbeErr::KeepAliveClosed) if reused => {
                *stream_opt = None;
                reused = false;
                continue;
            }
            Err(_) => {
                *stream_opt = None;
                return Err(());
            }
        }
    }
    Err(())
}

#[allow(clippy::too_many_arguments)]
async fn native_loaded_ping_worker(
    addr: SocketAddr,
    host: String,
    use_tls: bool,
    tls_cfg: Option<Arc<rustls::ClientConfig>>,
    meas_id: u64,
    bypass_dev: Option<String>,
    probe_path: ProbePath,
    samples: Arc<Mutex<Vec<f64>>>,
    probes_sent: Arc<AtomicU64>,
    probes_failed: Arc<AtomicU64>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut stream_opt: Option<NativeStream> = None;
    while !*stop_rx.borrow() {
        let res = tokio::select! {
            _ = stop_rx.changed() => break,
            r = probe_once_with_keepalive_retry(
                &mut stream_opt,
                addr,
                &host,
                use_tls,
                tls_cfg.as_ref(),
                meas_id,
                bypass_dev.as_deref(),
                probe_path,
            ) => r,
        };
        if *stop_rx.borrow() {
            break;
        }
        probes_sent.fetch_add(1, Ordering::Relaxed);
        match res {
            Ok(rtt) => {
                if let Ok(mut g) = samples.lock() {
                    g.push(rtt);
                }
            }
            Err(()) => {
                probes_failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    }
}

#[derive(Clone, Copy)]
struct NativePhaseDurations {
    dl_secs: u64,
    ul_secs: u64,
    warmup_secs: f64,
}

impl Default for NativePhaseDurations {
    fn default() -> Self {
        Self {
            dl_secs: NATIVE_DL_SECS,
            ul_secs: NATIVE_UL_SECS,
            warmup_secs: NATIVE_WARMUP_SECS,
        }
    }
}

#[cfg(test)]
async fn start_native_speedtest(
    state: AppState,
    host: String,
    port: u16,
    custom_durations: Option<NativePhaseDurations>,
) -> Result<(), String> {
    start_run(
        state,
        RunPlan::Cloudflare {
            host,
            port,
            use_tls: false,
            tls_cfg: None,
        },
        custom_durations,
    )
    .await
}

async fn start_run(state: AppState, plan: RunPlan, custom_durations: Option<NativePhaseDurations>) -> Result<(), String> {
    let mut pid_guard = state.speedtest_pid.lock().await;
    if pid_guard.is_some() {
        return Err("Speedtest is already running".into());
    }
    if matches!(plan, RunPlan::Mlab { .. }) {
        mlab::claim_daily_slot()?;
    }
    let run_id = NEXT_SPEEDTEST_RUN_ID.fetch_add(1, Ordering::Relaxed);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    if !claim_against(&SPEEDTEST_RUNNING, &BENCH_RUNNING) {
        // The loopback benchmark saturates the runtime workers: a result
        // taken now would be wrong.
        return Err("A throughput benchmark (cellctl bench speedtest) is running; try again in a few seconds".into());
    }
    *pid_guard = Some(run_id);
    *state.speedtest_cancel.lock().await = Some(cancel_tx);
    drop(pid_guard);

    let hist_path = crate::paths::p(SPEEDTEST_HISTORY_PATH);
    let custom = custom_durations;

    {
        let mut live = state.speedtest_live.write().await;
        *live = SpeedtestLiveState {
            running: true,
            phase: "starting".into(),
            progress: 4,
            ..Default::default()
        };
        match &plan {
            RunPlan::Cloudflare { use_tls, .. } => {
                live.engine = Some("native".into());
                live.server_name = Some(if *use_tls {
                    "Cloudflare Edge (HTTPS :443)".into()
                } else {
                    "Cloudflare Edge (HTTP :80)".into()
                });
                live.isp = Some("Cloudflare Anycast".into());
            }
            RunPlan::Mlab { .. } => {
                live.engine = Some("mlab".into());
                live.phase = "servers".into();
                live.server_name = Some("M-Lab".into());
            }
        }
        broadcast_speedtest(&state, &live);
    }

    tokio::spawn(async move {
        let res = match plan {
            RunPlan::Cloudflare { host, port, use_tls, tls_cfg } => {
                run_native_pipeline(
                    &state,
                    &host,
                    port,
                    use_tls,
                    tls_cfg,
                    &hist_path,
                    custom.unwrap_or_default(),
                    cancel_rx,
                )
                .await
            }
            RunPlan::Mlab { targets } => mlab::run_pipeline(&state, targets, &hist_path, custom, cancel_rx).await,
        };
        let still_owner = finish_speedtest_slot(&state, run_id).await;
        if still_owner && let Err(msg) = res {
            let mut live = state.speedtest_live.write().await;
            if live.running && live.phase != "stopped" {
                live.running = false;
                live.phase = "error".into();
                live.error = Some(msg);
                broadcast_speedtest(&state, &live);
            }
        }
    });

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_native_pipeline(
    state: &AppState,
    host: &str,
    port: u16,
    use_tls: bool,
    tls_cfg: Option<Arc<rustls::ClientConfig>>,
    hist_path: &str,
    durs: NativePhaseDurations,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let lookup_res = tokio::select! {
        _ = cancel_rx.changed() => return Ok(()),
        res = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host, port)),
        ) => res,
    };
    let addrs: Vec<SocketAddr> = lookup_res
        .map_err(|_| format!("DNS lookup timed out for {host}"))?
        .map_err(|e| format!("DNS lookup failed for {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No IP address resolved for {host}"));
    }

    // Iterate all resolved SocketAddrs (IPv4 + IPv6) until one connects cleanly.
    let mut connected: Option<(SocketAddr, Option<String>, NativeStream)> = None;
    let mut last_err = format!("Failed to connect to {host}");
    for cand in addrs {
        if *cancel_rx.borrow() {
            return Ok(());
        }
        let bypass_dev = if cand.ip().is_loopback() {
            None
        } else {
            crate::vpn::bypass_iface()
        };
        let conn_res = tokio::select! {
            _ = cancel_rx.changed() => return Ok(()),
            res = connect_native_stream(cand, host, use_tls, tls_cfg.as_ref(), bypass_dev.as_deref(), None) => res,
        };
        match conn_res {
            Ok(stream) => {
                connected = Some((cand, bypass_dev, stream));
                break;
            }
            Err(e) => {
                last_err = format!("connect {cand}: {e}");
            }
        }
    }
    let (addr, bypass_dev, ping_stream) = connected.ok_or(last_err)?;

    // --- Phase 1: Idle Latency & Edge Discovery ---
    let meas_id = now_secs()
        .wrapping_mul(1_000_003)
        .wrapping_add(u64::from(std::process::id()));
    let mut idle_rtts: Vec<f64> = Vec::with_capacity(9);
    let mut ext_ip: Option<String> = None;
    let mut colo: Option<String> = None;
    let probes_sent = Arc::new(AtomicU64::new(0));
    let probes_failed = Arc::new(AtomicU64::new(0));

    let mut ping_opt: Option<NativeStream> = Some(ping_stream);
    let mut probe_path = ProbePath::CfTrace;
    for i in 0..10 {
        if *cancel_rx.borrow() {
            return Ok(());
        }
        if i == 0 {
            let s = ping_opt.as_mut().expect("initial stream");
            let (hdr, body) = match probe_http_rtt(s, host, meas_id, ProbePath::CfTrace).await {
                Ok((_rtt, h, b, clean)) if (200..300).contains(&parse_http_status(&h)) => {
                    if !clean || header_requests_close(&h) {
                        ping_opt = None;
                    }
                    (h, b)
                }
                _ => {
                    // Fallback for custom/mock servers that do not expose /cdn-cgi/trace.
                    probe_path = ProbePath::DownZero;
                    ping_opt = None;
                    let mut s2 = connect_native_stream(
                        addr,
                        host,
                        use_tls,
                        tls_cfg.as_ref(),
                        bypass_dev.as_deref(),
                        None,
                    )
                    .await?;
                    let (_rtt, h, b, clean) =
                        probe_http_rtt(&mut s2, host, meas_id, ProbePath::DownZero).await?;
                    if clean && !header_requests_close(&h) {
                        ping_opt = Some(s2);
                    }
                    (h, b)
                }
            };
            let (hdr_ip, hdr_colo) = parse_cf_meta_headers(&hdr);
            let (body_ip, body_colo) = parse_cf_trace_body(&body);
            ext_ip = hdr_ip.or(body_ip);
            colo = hdr_colo.or(body_colo);
            let mut live = state.speedtest_live.write().await;
            live.phase = "ping".into();
            live.progress = 8;
            if let Some(pop) = colo.as_deref() {
                live.server_location = Some(format!("PoP {pop}"));
            }
            live.external_ip = ext_ip.clone();
            broadcast_speedtest(state, &live);
            continue;
        }
        probes_sent.fetch_add(1, Ordering::Relaxed);
        match probe_once_with_keepalive_retry(
            &mut ping_opt,
            addr,
            host,
            use_tls,
            tls_cfg.as_ref(),
            meas_id,
            bypass_dev.as_deref(),
            probe_path,
        )
        .await
        {
            Ok(rtt) => {
                idle_rtts.push(rtt);
            }
            Err(()) => {
                probes_failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        let cur_ping = compute_iqm(&idle_rtts);
        let cur_jit = compute_jitter(&idle_rtts);
        let mut live = state.speedtest_live.write().await;
        live.phase = "ping".into();
        live.ping_ms = cur_ping;
        live.jitter_ms = cur_jit;
        live.progress = 8 + (((i as f64) / 9.0) * 12.0).round() as u8;
        broadcast_speedtest(state, &live);
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    drop(ping_opt);

    let idle_ping = compute_iqm(&idle_rtts);
    let idle_jitter = compute_jitter(&idle_rtts);

    // --- Phase 2: Multi-Stream Download + Loaded Latency ---
    let proto = Proto::Cloudflare {
        host: host.to_string(),
        use_tls,
        tls_cfg,
        meas_id,
        probe_path,
    };
    let dl = run_native_transfer_phase(
        state,
        addr,
        &proto,
        bypass_dev.clone(),
        "download",
        20,
        54,
        durs.dl_secs,
        durs.warmup_secs,
        Arc::clone(&probes_sent),
        Arc::clone(&probes_failed),
        cancel_rx.clone(),
    )
    .await?;
    if *cancel_rx.borrow() {
        return Ok(());
    }

    // Brief 400ms pause to let buffers drain before upload phase
    tokio::time::sleep(Duration::from_millis(400)).await;

    // --- Phase 3: Multi-Stream Upload + Loaded Latency ---
    let ul = run_native_transfer_phase(
        state,
        addr,
        &proto,
        bypass_dev,
        "upload",
        74,
        24,
        durs.ul_secs,
        durs.warmup_secs,
        Arc::clone(&probes_sent),
        Arc::clone(&probes_failed),
        cancel_rx.clone(),
    )
    .await?;
    if *cancel_rx.borrow() {
        return Ok(());
    }

    // --- Phase 4: Finalize & Persist ---
    record_run(
        state,
        hist_path,
        RunSummary {
            engine: "native",
            idle_ping,
            idle_jitter,
            dl,
            ul,
            probes_sent: probes_sent.load(Ordering::Relaxed),
            probes_failed: probes_failed.load(Ordering::Relaxed),
            isp: Some("Cloudflare Anycast".into()),
            server_id: Some(if use_tls {
                SERVER_ID_CLOUDFLARE_HTTPS
            } else {
                SERVER_ID_CLOUDFLARE_HTTP
            }),
            server_name: Some(if use_tls {
                "Cloudflare Edge (HTTPS :443)".to_string()
            } else {
                "Cloudflare Edge (HTTP :80)".to_string()
            }),
            server_location: colo.map(|c| format!("PoP {c}")).or_else(|| Some("Anycast Edge".into())),
            external_ip: ext_ip,
        },
    )
    .await;
    Ok(())
}

/// One direction's figures.
#[derive(Debug, Clone, Copy, Default)]
struct PhaseResult {
    /// Average after the warm-up.
    mbps: f64,
    loaded_latency: Option<f64>,
    /// Slowest and fastest second after the warm-up.
    range: Option<(f64, f64)>,
}

/// Whole seconds only, and none that reaches back into the warm-up.
fn record_rate_window(
    range: &mut Option<(f64, f64)>,
    warmup_mark: Option<(Instant, u64)>,
    win_t: Instant,
    dt: f64,
    smooth_mbps: f64,
) {
    if warmup_mark.is_some_and(|(t0, _)| win_t >= t0) && dt >= 0.9 {
        let (low, high) = range.unwrap_or((smooth_mbps, smooth_mbps));
        *range = Some((low.min(smooth_mbps), high.max(smooth_mbps)));
    }
}

/// A finished run's figures.
struct RunSummary {
    engine: &'static str,
    idle_ping: Option<f64>,
    idle_jitter: Option<f64>,
    dl: PhaseResult,
    ul: PhaseResult,
    probes_sent: u64,
    probes_failed: u64,
    isp: Option<String>,
    server_id: Option<i64>,
    server_name: Option<String>,
    server_location: Option<String>,
    external_ip: Option<String>,
}

/// Publish the result to the live state and prepend it to the saved history.
async fn record_run(state: &AppState, hist_path: &str, r: RunSummary) {
    let grade = compute_bufferbloat_grade(r.idle_ping, r.dl.loaded_latency, r.ul.loaded_latency);
    let packet_loss = compute_probe_loss_pct(r.probes_sent, r.probes_failed);
    let ts = now_secs();

    {
        let mut live = state.speedtest_live.write().await;
        live.running = false;
        live.phase = "complete".into();
        live.progress = 100;
        live.ping_ms = r.idle_ping;
        live.jitter_ms = r.idle_jitter;
        live.download_mbps = Some(r.dl.mbps);
        live.upload_mbps = Some(r.ul.mbps);
        live.set_ranges(r.dl.range, r.ul.range);
        live.dl_latency_iqm = r.dl.loaded_latency;
        live.ul_latency_iqm = r.ul.loaded_latency;
        live.bufferbloat_grade = Some(grade.clone());
        live.packet_loss = packet_loss;
        live.server_name = r.server_name.clone();
        live.server_location = r.server_location.clone();
        live.external_ip = r.external_ip.clone();
        live.isp = r.isp.clone();
        live.engine = Some(r.engine.into());
        broadcast_speedtest(state, &live);
    }

    let rf = {
        let modem = state.modem.read().await;
        capture_rf_snapshot(&modem)
    };

    let run = SpeedtestRun {
        id: format!("st-{ts}"),
        timestamp: format_now_hms(),
        ts,
        download_mbps: r.dl.mbps,
        upload_mbps: r.ul.mbps,
        download_low_mbps: r.dl.range.map(|v| v.0),
        download_high_mbps: r.dl.range.map(|v| v.1),
        upload_low_mbps: r.ul.range.map(|v| v.0),
        upload_high_mbps: r.ul.range.map(|v| v.1),
        ping_ms: r.idle_ping.unwrap_or(0.0),
        jitter_ms: r.idle_jitter.unwrap_or(0.0),
        packet_loss,
        dl_latency_iqm: r.dl.loaded_latency,
        ul_latency_iqm: r.ul.loaded_latency,
        bufferbloat_grade: grade,
        isp: r.isp,
        server_id: r.server_id,
        server_name: r.server_name,
        server_location: r.server_location,
        external_ip: r.external_ip,
        result_url: None,
        engine: Some(r.engine.into()),
        rf,
    };

    let hist_snap = {
        let mut hist = state.speedtest_history.write().await;
        hist.insert(0, run);
        hist.truncate(50);
        hist.clone()
    };
    let _ = save_json_atomic_async(hist_path, hist_snap, 0o600).await;
}

#[allow(clippy::too_many_arguments)]
async fn run_native_transfer_phase(
    state: &AppState,
    addr: SocketAddr,
    proto: &Proto,
    bypass_dev: Option<String>,
    phase: &str,
    prog_base: u8,
    prog_span: u8,
    duration_secs: u64,
    warmup_secs: f64,
    probes_sent: Arc<AtomicU64>,
    probes_failed: Arc<AtomicU64>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<PhaseResult, String> {
    let (phase_stop_tx, phase_stop_rx) = watch::channel(false);
    let bytes_total = Arc::new(AtomicU64::new(0));
    let rtt_samples = Arc::new(Mutex::new(Vec::<f64>::new()));

    let streams = if phase == "download" {
        NATIVE_DL_STREAMS
    } else {
        NATIVE_UL_STREAMS
    };
    let ul_payload: Option<Arc<[u8]>> = if phase == "download" {
        None
    } else {
        Some(vec![0x5Au8; NATIVE_UL_PAYLOAD_BYTES].into())
    };
    let ul_stats = (phase != "download" && matches!(proto, Proto::Cloudflare { .. }))
        .then(|| Arc::new(UlPhaseStats::default()));
    let mut workers = JoinSet::new();
    for stream_idx in 0..streams {
        let b = Arc::clone(&bytes_total);
        let rx = phase_stop_rx.clone();
        let dev = bypass_dev.clone();
        let payload = ul_payload.as_ref().map(Arc::clone);
        match (proto, payload) {
            (Proto::Cloudflare { host, use_tls, tls_cfg, meas_id, .. }, None) => {
                workers.spawn(native_dl_worker(
                    addr,
                    host.clone(),
                    *use_tls,
                    tls_cfg.clone(),
                    *meas_id,
                    dev,
                    b,
                    rx,
                ));
            }
            (Proto::Cloudflare { host, use_tls, tls_cfg, meas_id, .. }, Some(payload)) => {
                workers.spawn(native_ul_worker(
                    addr,
                    host.clone(),
                    *use_tls,
                    tls_cfg.clone(),
                    *meas_id,
                    dev,
                    payload,
                    ul_chunk_bytes_for_stream(stream_idx),
                    b,
                    ul_stats.clone(),
                    rx,
                ));
            }
            (Proto::Mlab(session), None) => {
                let samples = Arc::clone(&rtt_samples);
                workers.spawn(mlab::dl_worker(Arc::clone(session), addr, dev, b, samples, rx));
            }
            (Proto::Mlab(session), Some(_)) => {
                let samples = Arc::clone(&rtt_samples);
                workers.spawn(mlab::ul_worker(Arc::clone(session), addr, dev, b, samples, rx));
            }
        }
        if matches!(proto, Proto::Mlab(_)) {
            break;
        }
    }
    let samples = Arc::clone(&rtt_samples);
    match proto {
        Proto::Cloudflare { host, use_tls, tls_cfg, meas_id, probe_path } => {
            workers.spawn(native_loaded_ping_worker(
                addr,
                host.clone(),
                *use_tls,
                tls_cfg.clone(),
                *meas_id,
                bypass_dev,
                *probe_path,
                samples,
                probes_sent,
                probes_failed,
                phase_stop_rx,
            ));
        }
        Proto::Mlab(_) => {
            drop((samples, probes_sent, probes_failed, phase_stop_rx, bypass_dev));
        }
    };

    let start = Instant::now();
    let total_dur = Duration::from_secs(duration_secs.max(1));
    let mut window: std::collections::VecDeque<(Instant, u64)> = std::collections::VecDeque::with_capacity(8);
    window.push_back((start, 0));
    let mut warmup_mark: Option<(Instant, u64)> = None;
    let mut range: Option<(f64, f64)> = None;

    loop {
        tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    let _ = phase_stop_tx.send(true);
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }

        let now = Instant::now();
        let elapsed = now.duration_since(start);
        let cur_bytes = bytes_total.load(Ordering::Relaxed);
        window.push_back((now, cur_bytes));
        // 1.0-second rolling sliding window eliminates 250 ms cellular TDD/HARQ sawtooth noise
        while window.len() > 2
            && window
                .front()
                .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_millis(1050))
        {
            window.pop_front();
        }
        let (win_t, win_b) = window.front().copied().unwrap_or((start, 0));
        let dt = now.duration_since(win_t).as_secs_f64().max(0.1);
        let smooth_mbps = round2(((cur_bytes.saturating_sub(win_b) as f64) * 8.0) / (dt * 1_000_000.0));

        if warmup_mark.is_none() && elapsed.as_secs_f64() >= warmup_secs {
            warmup_mark = Some((now, cur_bytes));
        }
        record_rate_window(&mut range, warmup_mark, win_t, dt, smooth_mbps);

        let iqm = rtt_samples.lock().ok().and_then(|g| compute_iqm(&g));
        let frac = (elapsed.as_secs_f64() / total_dur.as_secs_f64()).clamp(0.0, 1.0);
        let progress = prog_base + (frac * f64::from(prog_span)).round() as u8;

        {
            let mut live = state.speedtest_live.write().await;
            live.phase = phase.into();
            live.progress = progress;
            if phase == "download" {
                live.download_mbps = Some(smooth_mbps);
                live.dl_latency_iqm = iqm;
            } else {
                live.upload_mbps = Some(smooth_mbps);
                live.ul_latency_iqm = iqm;
            }
            live.samples.push(SpeedtestSample {
                // Four samples a second: whole seconds would stack them in the chart.
                ts: crate::telemetry::now_ms(),
                phase: phase.into(),
                mbps: smooth_mbps,
                latency_iqm: iqm,
            });
            if live.samples.len() > 160 {
                live.samples.remove(0);
            }
            broadcast_speedtest(state, &live);
        }

        if elapsed >= total_dur {
            break;
        }
        // NDT7 servers end the test themselves; stop with them so the idle
        // tail does not dilute the rate.
        while workers.try_join_next().is_some() {}
        if workers.is_empty() {
            break;
        }
    }

    let _ = phase_stop_tx.send(true);
    let end = Instant::now();
    let final_bytes = bytes_total.load(Ordering::Relaxed);
    let join_deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    loop {
        match tokio::time::timeout_at(join_deadline, workers.join_next()).await {
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => {
                workers.abort_all();
                break;
            }
        }
    }
    if let Some(ul_stats) = ul_stats
        && ul_stats.has_anomalies()
    {
        state.push_daemon_log(format!(
            "speedtest upload anomalies: chunks={} http_429={} http_err={} reconnects={}",
            ul_stats.chunks_done.load(Ordering::Relaxed),
            ul_stats.http_429.load(Ordering::Relaxed),
            ul_stats.http_other_err.load(Ordering::Relaxed),
            ul_stats.reconnects.load(Ordering::Relaxed),
        ));
    }

    let steady_mbps = match warmup_mark {
        Some((t0, b0)) if end.duration_since(t0).as_secs_f64() >= 0.5 => {
            let secs = end.duration_since(t0).as_secs_f64();
            round2(((final_bytes.saturating_sub(b0) as f64) * 8.0) / (secs * 1_000_000.0))
        }
        _ => {
            let secs = end.duration_since(start).as_secs_f64().max(0.1);
            round2(((final_bytes as f64) * 8.0) / (secs * 1_000_000.0))
        }
    };
    let loaded_latency = rtt_samples.lock().ok().and_then(|g| compute_iqm(&g));
    Ok(PhaseResult { mbps: steady_mbps, loaded_latency, range })
}

// ---------------------------------------------------------------------------
// Loopback benchmark of the transfer loops (`cellctl bench speedtest`)
// ---------------------------------------------------------------------------

const BENCH_LOOPBACK_PHASE: Duration = Duration::from_millis(1500);
const BENCH_LOOPBACK_BODY_BYTES: usize = 64 * 1024 * 1024;

/// CPU time used by the whole process so far.
fn process_cpu_time() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    if rc != 0 {
        return Duration::ZERO;
    }
    Duration::new(ts.tv_sec.max(0) as u64, ts.tv_nsec.clamp(0, 999_999_999) as u32)
}

/// A minimal stand-in for the measurement server: `GET /__down` answers with
/// a fixed-length body, `POST /__up` reads the announced body and acknowledges.
async fn bench_loopback_serve(mut sock: TcpStream) {
    let chunk = vec![0x5au8; 256 * 1024];
    let mut sink = vec![0u8; 256 * 1024];
    while let Ok((hdr, rest)) = read_tcp_http_headers(&mut sock).await {
        let first = hdr.lines().next().unwrap_or("");
        if first.starts_with("GET /__down") {
            let head =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {BENCH_LOOPBACK_BODY_BYTES}\r\nConnection: keep-alive\r\n\r\n");
            if sock.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let mut rem = BENCH_LOOPBACK_BODY_BYTES;
            while rem > 0 {
                let take = rem.min(chunk.len());
                if sock.write_all(&chunk[..take]).await.is_err() {
                    return;
                }
                rem -= take;
            }
        } else if first.starts_with("POST /__up") {
            let mut rem = parse_content_length(&hdr).unwrap_or(0).saturating_sub(rest.len());
            while rem > 0 {
                let take = rem.min(sink.len());
                match sock.read(&mut sink[..take]).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => rem -= n,
                }
            }
            if sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
                .await
                .is_err()
            {
                return;
            }
        } else {
            return;
        }
    }
}

/// Run the real download and upload workers against a server on 127.0.0.1
/// inside this process and report what the loops can move and what it costs.
///
/// Loopback has no radio and no NIC, and the stand-in server runs on the same
/// cores, so the rate is a floor for what the workers themselves can carry;
/// `cpu_ms_per_gbit` (process CPU, both ends) is the figure to compare
/// between builds. Refused while a real speed test or another benchmark is
/// running, and a real speed test is refused while this runs.
pub async fn bench_loopback() -> Result<String, String> {
    use std::fmt::Write;
    let _claim = BenchClaim::take()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| format!("local_addr: {e}"))?;
    let server = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            conns.spawn(bench_loopback_serve(sock));
        }
    });
    let payload: Arc<[u8]> = vec![0xa5u8; NATIVE_UL_PAYLOAD_BYTES].into();
    let mut out = String::new();
    for (name, upload, streams) in [
        ("speedtest_loopback_dl", false, 1usize),
        ("speedtest_loopback_dl", false, NATIVE_DL_STREAMS),
        ("speedtest_loopback_ul", true, 1),
        ("speedtest_loopback_ul", true, NATIVE_UL_STREAMS),
    ] {
        let bytes = Arc::new(AtomicU64::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut workers = JoinSet::new();
        let cpu0 = process_cpu_time();
        let t0 = Instant::now();
        for i in 0..streams {
            let (bytes, stop_rx) = (bytes.clone(), stop_rx.clone());
            if upload {
                workers.spawn(native_ul_worker(
                    addr,
                    "127.0.0.1".into(),
                    false,
                    None,
                    i as u64,
                    None,
                    payload.clone(),
                    ul_chunk_bytes_for_stream(i),
                    bytes,
                    None,
                    stop_rx,
                ));
            } else {
                workers.spawn(native_dl_worker(
                    addr,
                    "127.0.0.1".into(),
                    false,
                    None,
                    i as u64,
                    None,
                    bytes,
                    stop_rx,
                ));
            }
        }
        tokio::time::sleep(BENCH_LOOPBACK_PHASE).await;
        let moved = bytes.load(Ordering::Relaxed);
        let elapsed = t0.elapsed();
        let cpu = process_cpu_time().saturating_sub(cpu0);
        let _ = stop_tx.send(true);
        while workers.join_next().await.is_some() {}
        let gbit = moved as f64 * 8.0 / 1e9;
        let _ = writeln!(
            out,
            "{name} streams={streams} secs={:.2} mbit_per_s={:.0} cpu_ms={} cpu_ms_per_gbit={:.0}",
            elapsed.as_secs_f64(),
            gbit * 1000.0 / elapsed.as_secs_f64().max(1e-9),
            cpu.as_millis(),
            if gbit > 0.0 { cpu.as_secs_f64() * 1000.0 / gbit } else { 0.0 },
        );
    }
    server.abort();
    Ok(out)
}

pub async fn stop_speedtest(state: &AppState) -> Result<(), String> {
    {
        let mut pid_guard = state.speedtest_pid.lock().await;
        if let Some(cancel) = state.speedtest_cancel.lock().await.take() {
            let _ = cancel.send(true);
        }
        *pid_guard = None;
        SPEEDTEST_RUNNING.store(false, Ordering::Release);
        LAST_SPEEDTEST_END_MONO_MS.store(mono_ms(), Ordering::Release);
    }
    let mut live = state.speedtest_live.write().await;
    live.running = false;
    live.phase = "stopped".into();
    broadcast_speedtest(state, &live);
    Ok(())
}

fn broadcast_speedtest(state: &AppState, live: &SpeedtestLiveState) {
    if state.ws_tx.receiver_count() == 0 {
        return;
    }
    if let Ok(payload) = serde_json::to_value(live) {
        let mut obj = payload;
        if let Some(map) = obj.as_object_mut() {
            map.insert("channel".into(), serde_json::Value::String("speedtest".into()));
        }
        state.broadcast_json(&obj);
    }
}

pub fn capture_rf_snapshot(modem: &ModemSnapshot) -> Option<SpeedtestRfSnapshot> {
    let s = modem.serving.as_ref()?;
    let ca_bandwidth_mhz: f64 = modem
        .carriers
        .iter()
        .filter_map(|c| c.bandwidth_mhz.filter(|v| v.is_finite() && *v > 0.0))
        .sum();
    Some(SpeedtestRfSnapshot {
        rat: s.rat.clone(),
        band: s.band.clone(),
        pci: s.pci,
        ca_count: modem.carriers.len(),
        ca_bandwidth_mhz: round2(ca_bandwidth_mhz),
        rsrp: s.rsrp.filter(|v| v.is_finite()).map(|v| v.round() as i32),
        sinr: s.sinr.filter(|v| v.is_finite()).map(|v| v.round() as i32),
    })
}

fn round2(n: f64) -> f64 {
    (n * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_speed_test_and_the_loopback_benchmark_exclude_each_other() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (real, bench) = (AtomicBool::new(false), AtomicBool::new(false));
        // the benchmark runs: a real test is refused and leaves no claim behind
        assert!(super::claim_against(&bench, &real));
        assert!(!super::claim_against(&real, &bench));
        assert!(!real.load(Ordering::SeqCst));
        assert!(bench.load(Ordering::SeqCst));
        // the benchmark ended: the real test starts, and now the benchmark is refused
        bench.store(false, Ordering::SeqCst);
        assert!(super::claim_against(&real, &bench));
        assert!(!super::claim_against(&bench, &real));
        assert!(!bench.load(Ordering::SeqCst));
    }

    #[test]
    fn two_loopback_benchmarks_cannot_overlap() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (real, bench) = (AtomicBool::new(false), AtomicBool::new(false));
        assert_eq!(super::claim_bench(&bench, &real), Ok(()));
        assert_eq!(super::claim_bench(&bench, &real).err().as_deref(), Some("a throughput benchmark is already running"));
        assert!(bench.load(Ordering::SeqCst), "the refused second run does not release the first one's claim");
        // refused because of a real test: no claim is left behind
        bench.store(false, Ordering::SeqCst);
        real.store(true, Ordering::SeqCst);
        assert_eq!(super::claim_bench(&bench, &real).err().as_deref(), Some("a speed test is running"));
        assert!(!bench.load(Ordering::SeqCst));
    }

    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn computes_iqm_jitter_cf_headers_and_connection_close() {
        assert_eq!(compute_iqm(&[10.0, 20.0, 22.0, 24.0, 26.0, 28.0, 30.0, 500.0]), Some(25.0));
        assert_eq!(compute_iqm(&[]), None);
        assert_eq!(compute_jitter(&[20.0, 24.0, 22.0, 26.0]), Some(3.33));
        let hdr = "HTTP/1.1 200 OK\r\ncf-meta-ip: 203.0.113.42\r\ncf-ray: 8a1b2c3d4e5f-IAD\r\nConnection: close\r\n";
        assert_eq!(
            parse_cf_meta_headers(hdr),
            (Some("203.0.113.42".into()), Some("IAD".into()))
        );
        assert_eq!(
            parse_cf_trace_body("fl=123\nip=203.0.113.99\ncolo=ord\n"),
            (Some("203.0.113.99".into()), Some("ORD".into()))
        );
        assert!(header_requests_close(hdr));
        assert!(!header_requests_close("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n"));
    }

    #[tokio::test]
    async fn keepalive_eof_and_connection_close_do_not_report_false_packet_loss() {
        // Server closes the TCP connection after every single probe (simulating
        // Cloudflare edge keep-alive recycle / Connection: close).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut count = 0usize;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                count += 1;
                let announce_close = count % 2 == 1;
                tokio::spawn(async move {
                    if read_tcp_http_headers(&mut sock).await.is_ok() {
                        let resp = if announce_close {
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        } else {
                            // Claim keep-alive then close socket immediately (EOF on next probe)
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let mut stream_opt: Option<NativeStream> = None;
        for _ in 0..6 {
            let rtt = probe_once_with_keepalive_retry(
                &mut stream_opt,
                addr,
                "127.0.0.1",
                false,
                None,
                42,
                None,
                ProbePath::CfTrace,
            )
            .await
            .expect("keep-alive close/EOF must reconnect transparently without loss");
            assert!(rtt >= 0.0);
        }
        server.abort();
    }

    #[test]
    fn rate_range_requires_whole_post_warmup_windows_and_keeps_extrema() {
        let start = Instant::now();
        let ready = start + Duration::from_millis(250);
        let mark = Some((ready, 100));
        let mut range = None;
        record_rate_window(&mut range, None, start, 1.0, 999.0);
        record_rate_window(&mut range, mark, start, 1.0, 999.0);
        record_rate_window(&mut range, mark, ready, 0.899, 999.0);
        assert_eq!(range, None);
        record_rate_window(&mut range, mark, ready, 0.9, 20.0);
        assert_eq!(range, Some((20.0, 20.0)));
        for (i, rate) in [30.0, 10.0, 25.0].into_iter().enumerate() {
            let window = ready + Duration::from_secs(i as u64 + 1);
            record_rate_window(&mut range, mark, window, 1.0, rate);
        }
        assert_eq!(range, Some((10.0, 30.0)));
    }

    #[tokio::test]
    async fn native_speedtest_runs_end_to_end_against_local_http_server() {
        let _serial = TEST_SERIAL.lock().await;
        let env = crate::paths::TestSandbox::new("speedtest-native");
        let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
        let app = AppState::for_tests(env.root.clone(), auth);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let chunk = vec![b'A'; 65536];
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let chunk = chunk.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok((hdr, rest)) = read_tcp_http_headers(&mut sock).await else {
                            break;
                        };
                        let first = hdr.lines().next().unwrap_or("");
                        if first.starts_with("GET /cdn-cgi/trace") {
                            let body = "fl=999\nip=198.51.100.7\ncolo=IAD\n";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\ncf-ray: abcdef123456-IAD\r\nConnection: keep-alive\r\n\r\n{body}",
                                body.len()
                            );
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        } else if first.contains("bytes=0") {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\ncf-meta-ip: 198.51.100.7\r\ncf-ray: abcdef123456-IAD\r\nConnection: keep-alive\r\n\r\n";
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        } else if first.starts_with("GET /__down") {
                            let body_len = 512 * 1024;
                            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\nConnection: keep-alive\r\n\r\n");
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                            let mut rem = body_len;
                            while rem > 0 {
                                let take = rem.min(chunk.len());
                                if sock.write_all(&chunk[..take]).await.is_err() {
                                    return;
                                }
                                rem -= take;
                            }
                        } else if first.starts_with("POST /__up") {
                            let cl = parse_content_length(&hdr).unwrap_or(0);
                            let mut rem = cl.saturating_sub(rest.len());
                            while rem > 0 {
                                let take = rem.min(buf.len());
                                match sock.read(&mut buf[..take]).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => rem -= n,
                                }
                            }
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                });
            }
        });

        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let durs = NativePhaseDurations {
                    dl_secs: 2,
                    ul_secs: 1,
                    warmup_secs: 0.1,
                };
                start_native_speedtest(app.clone(), "127.0.0.1".into(), addr.port(), Some(durs))
                    .await
                    .unwrap();
                assert!(is_self_traffic_active());
                for _ in 0..160 {
                    if !app.speedtest_live.read().await.running && app.speedtest_pid.lock().await.is_none() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let live = app.speedtest_live.read().await.clone();
                assert_eq!(live.phase, "complete", "{live:?}");
                assert!(!live.running);
                assert_eq!(live.engine.as_deref(), Some("native"));
                assert_eq!(live.server_location.as_deref(), Some("PoP IAD"));
                assert_eq!(live.external_ip.as_deref(), Some("198.51.100.7"));
                assert_eq!(live.packet_loss, Some(0.0), "{live:?}");
                assert!(live.download_mbps.unwrap_or(0.0) > 1.0, "{live:?}");
                assert!(live.upload_mbps.unwrap_or(0.0) > 1.0, "{live:?}");
                assert!(live.samples.windows(2).all(|w| w[0].ts < w[1].ts), "each sample has its own time");
                let hist = app.speedtest_history.read().await;
                assert_eq!(hist.len(), 1);
                assert_eq!(hist[0].engine.as_deref(), Some("native"));
                // A busy executor can skip every eligible window in these short
                // phases. A range must still be paired and match actual samples.
                for (phase, bounds, saved) in [
                    ("download", (live.download_low_mbps, live.download_high_mbps), (hist[0].download_low_mbps, hist[0].download_high_mbps)),
                    ("upload", (live.upload_low_mbps, live.upload_high_mbps), (hist[0].upload_low_mbps, hist[0].upload_high_mbps)),
                ] {
                    let rates: Vec<_> = live.samples.iter().filter(|s| s.phase == phase).map(|s| s.mbps).collect();
                    assert!(rates.iter().any(|&rate| rate > 0.0), "{phase}: {live:?}");
                    assert_eq!(saved, bounds, "{phase}");
                    match bounds {
                        (Some(low), Some(high)) => {
                            assert!(low > 0.0 && low <= high, "{phase}: {live:?}");
                            assert!(rates.contains(&low) && rates.contains(&high), "{phase}: {live:?}");
                        }
                        (None, None) => {}
                        _ => panic!("partial {phase} range: {bounds:?}"),
                    }
                }
                // Immediately after completion, settle window keeps self-traffic active
                assert!(is_self_traffic_active());
            })
            .await;
        server.abort();
    }

    #[tokio::test]
    async fn stop_and_restart_run_id_prevents_stale_finish_from_clobbering_new_run() {
        let _serial = TEST_SERIAL.lock().await;
        let env = crate::paths::TestSandbox::new("speedtest-run-id-guard");
        let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
        let app = AppState::for_tests(env.root.clone(), auth);

        // Simulate run 1 acquiring the slot.
        let run1 = NEXT_SPEEDTEST_RUN_ID.fetch_add(1, Ordering::Relaxed);
        let (tx1, _rx1) = watch::channel(false);
        {
            let mut pid = app.speedtest_pid.lock().await;
            *pid = Some(run1);
            *app.speedtest_cancel.lock().await = Some(tx1);
            SPEEDTEST_RUNNING.store(true, Ordering::Release);
        }
        assert!(is_self_traffic_active());

        // Stop run 1, then immediately start run 2 before run 1 finishes cleanup.
        stop_speedtest(&app).await.unwrap();
        assert!(app.speedtest_pid.lock().await.is_none());

        let run2 = NEXT_SPEEDTEST_RUN_ID.fetch_add(1, Ordering::Relaxed);
        let (tx2, rx2) = watch::channel(false);
        {
            let mut pid = app.speedtest_pid.lock().await;
            *pid = Some(run2);
            *app.speedtest_cancel.lock().await = Some(tx2);
            SPEEDTEST_RUNNING.store(true, Ordering::Release);
        }

        // Late finish from run 1 MUST NOT clear run 2's slot, cancel channel, or running flag.
        assert!(!finish_speedtest_slot(&app, run1).await);
        assert_eq!(*app.speedtest_pid.lock().await, Some(run2));
        assert!(app.speedtest_cancel.lock().await.is_some());
        assert!(!*rx2.borrow());
        assert!(SPEEDTEST_RUNNING.load(Ordering::Acquire));

        // Finishing run 2 cleanly releases the slot.
        assert!(finish_speedtest_slot(&app, run2).await);
        assert!(app.speedtest_pid.lock().await.is_none());
        assert!(app.speedtest_cancel.lock().await.is_none());
        assert!(!SPEEDTEST_RUNNING.load(Ordering::Acquire));
    }

    #[test]
    fn captures_rf_snapshot_from_serving_and_ca_carriers() {
        let mut modem = ModemSnapshot::default();
        assert!(capture_rf_snapshot(&modem).is_none());

        modem.serving = Some(crate::parsers::ServingCellInfo {
            rat: "NR5G-SA".into(),
            band: "n41".into(),
            pci: Some(258),
            rsrp: Some(-94.6),
            sinr: Some(19.4),
            ..Default::default()
        });
        modem.carriers = vec![
            crate::parsers::CarrierComponent {
                role: "PCC".into(),
                band: "n41".into(),
                bandwidth_mhz: Some(100.0),
                ..Default::default()
            },
            crate::parsers::CarrierComponent {
                role: "SCC".into(),
                band: "n25".into(),
                bandwidth_mhz: Some(20.0),
                ..Default::default()
            },
        ];
        let rf = capture_rf_snapshot(&modem).expect("rf snapshot");
        assert_eq!(rf.rat, "NR5G-SA");
        assert_eq!(rf.band, "n41");
        assert_eq!(rf.pci, Some(258));
        assert_eq!(rf.ca_count, 2);
        assert_eq!(rf.ca_bandwidth_mhz, 120.0);
        assert_eq!(rf.rsrp, Some(-95));
        assert_eq!(rf.sinr, Some(19));
    }
    #[tokio::test]
    async fn download_discard_counts_every_byte_without_reading_it_and_lowat_is_set() {
        const TOTAL: usize = 300 * 1024 + 17;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let chunk = vec![0xA5u8; 8192];
            let mut left = TOTAL;
            while left > 0 {
                let n = left.min(chunk.len());
                s.write_all(&chunk[..n]).await.unwrap();
                left -= n;
            }
            let _ = s.shutdown().await;
        });

        // Download side: buffers stay autotuned (nothing pinned), payload is discarded in the kernel.
        let stream = connect_native_socket(addr, None, None).await.unwrap();
        let mut got = 0usize;
        loop {
            let n = discard_received(&stream, DL_DISCARD_MAX_BYTES.min(TOTAL + 1024 - got)).await.unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        assert_eq!(got, TOTAL);
        server.await.unwrap();

        // Upload side: the unsent backlog is bounded instead of the send buffer being pinned.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ul = connect_native_socket(addr, None, Some(128 * 1024)).await.unwrap();
        let mut lowat: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                ul.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NOTSENT_LOWAT,
                (&mut lowat as *mut i32).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(lowat, 128 * 1024);

        assert!(discard_unsupported(&std::io::Error::from_raw_os_error(libc::EINVAL)));
        assert!(!discard_unsupported(&std::io::Error::from_raw_os_error(libc::ECONNRESET)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_bench_moves_data_through_both_workers() {
        let _serial = TEST_SERIAL.lock().await;
        let out = bench_loopback().await.unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 4, "{out}");
        for (line, prefix) in lines.iter().zip([
            "speedtest_loopback_dl streams=1 ",
            "speedtest_loopback_dl streams=8 ",
            "speedtest_loopback_ul streams=1 ",
            "speedtest_loopback_ul streams=6 ",
        ]) {
            assert!(line.starts_with(prefix), "{line}");
            let rate: f64 = line.split("mbit_per_s=").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
            assert!(rate > 50.0, "{line}");
        }
    }

    #[test]
    fn multi_server_selection_defaults_to_cloudflare_https_443() {
        let servers = builtin_servers();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].id, SERVER_ID_CLOUDFLARE_HTTPS);
        assert_eq!(servers[0].port, 443);
        assert!(servers[0].tls);
        assert_eq!(servers[0].engine, "cloudflare");
        assert_eq!(servers[1].id, SERVER_ID_CLOUDFLARE_HTTP);
        assert_eq!(servers[1].port, 80);
        assert!(!servers[1].tls);
        assert_eq!(servers[1].engine, "cloudflare-http");

        assert_eq!(Engine::parse(Some("cloudflare")), Ok(Engine::Cloudflare));
        assert_eq!(Engine::parse(Some("https")), Ok(Engine::Cloudflare));
        assert_eq!(Engine::parse(Some("cloudflare-http")), Ok(Engine::CloudflareHttp));
        assert_eq!(Engine::parse(Some("http")), Ok(Engine::CloudflareHttp));

        assert_eq!(resolve_start_target(None, None), Ok(Engine::Cloudflare));
        assert_eq!(resolve_start_target(None, Some(SERVER_ID_CLOUDFLARE_HTTPS)), Ok(Engine::Cloudflare));
        assert_eq!(resolve_start_target(None, Some(SERVER_ID_CLOUDFLARE_HTTP)), Ok(Engine::CloudflareHttp));
        assert_eq!(resolve_start_target(None, Some(SERVER_ID_MLAB_BASE)), Ok(Engine::Mlab));
        assert!(resolve_start_target(None, Some(42)).is_err());
    }

    #[test]
    fn ul_chunk_sizes_are_staggered_and_under_cloudflare_body_limit() {
        let sizes: Vec<usize> = (0..NATIVE_UL_STREAMS).map(ul_chunk_bytes_for_stream).collect();
        assert_eq!(sizes.len(), 6);
        // Every stream gets a distinct size and stays under Cloudflare's 100 MB proxy cap.
        for (i, &sz) in sizes.iter().enumerate() {
            assert!(sz >= 64 * 1024 * 1024, "stream {i} chunk {sz}");
            assert!(sz < 100_000_000, "stream {i} chunk {sz} exceeds 100 MB cap");
            assert!(sizes[..i].iter().all(|&prev| prev != sz), "duplicate chunk size {sz}");
        }
        let total: usize = sizes.iter().sum();
        assert!(total >= 400 * 1024 * 1024, "total first-POST capacity {total} too small for 8 s UL");

        assert_eq!(fallback_ul_chunk_bytes(64 * 1024 * 1024), Some(32 * 1024 * 1024));
        assert_eq!(fallback_ul_chunk_bytes(32 * 1024 * 1024), Some(16 * 1024 * 1024));
        assert_eq!(fallback_ul_chunk_bytes(16 * 1024 * 1024), None);
    }

    #[tokio::test]
    async fn ul_worker_credits_tail_acks_during_slow_response_and_connection_close() {
        const CHUNK: usize = 512 * 1024;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (hdr, rest) = read_tcp_http_headers(&mut sock).await.unwrap();
            let cl = parse_content_length(&hdr).unwrap();
            assert_eq!(cl, CHUNK);
            let mut rem = cl.saturating_sub(rest.len());
            let mut buf = [0u8; 32 * 1024];
            while rem > 0 {
                let take = rem.min(buf.len());
                let n = sock.read(&mut buf[..take]).await.unwrap();
                assert!(n > 0);
                rem -= n;
            }
            // Hold response briefly so the worker's header-wait ACK ticker fires before close.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            sock.write_all(resp.as_bytes()).await.unwrap();
            let _ = done_tx.send(());
        });

        let payload: Arc<[u8]> = vec![0x5Au8; NATIVE_UL_PAYLOAD_BYTES].into();
        let bytes = Arc::new(AtomicU64::new(0));
        let stats = Arc::new(UlPhaseStats::default());
        let (stop_tx, stop_rx) = watch::channel(false);

        let worker = tokio::spawn(native_ul_worker(
            addr,
            "127.0.0.1".into(),
            false,
            None,
            7,
            None,
            payload,
            CHUNK,
            Arc::clone(&bytes),
            Some(Arc::clone(&stats)),
            stop_rx,
        ));

        // Wait until the server sent the response and the worker processed Connection: close.
        tokio::time::timeout(Duration::from_secs(5), &mut done_rx)
            .await
            .unwrap()
            .unwrap();
        for _ in 0..50 {
            if stats.chunks_done.load(Ordering::Relaxed) >= 1
                && stats.reconnects.load(Ordering::Relaxed) >= 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(3), worker).await.unwrap().unwrap();
        server.await.unwrap();

        assert!(
            bytes.load(Ordering::Relaxed) >= CHUNK as u64,
            "expected >= {CHUNK} acked bytes, got {}",
            bytes.load(Ordering::Relaxed)
        );
        assert_eq!(stats.chunks_done.load(Ordering::Relaxed), 1);
        assert!(stats.reconnects.load(Ordering::Relaxed) >= 1);
        assert_eq!(stats.http_429.load(Ordering::Relaxed), 0);
        assert_eq!(stats.http_other_err.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn ul_worker_adapts_on_413_and_tracks_429_and_503() {
        const INITIAL_CHUNK: usize = 32 * 1024 * 1024;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_lengths = Arc::new(Mutex::new(Vec::<usize>::new()));
        let seen_srv = Arc::clone(&seen_lengths);
        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let responses = [
                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
            ];
            let mut buf = vec![0u8; 256 * 1024];
            for (idx, resp) in responses.iter().enumerate() {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (hdr, rest) = read_tcp_http_headers(&mut sock).await.unwrap();
                let cl = parse_content_length(&hdr).unwrap();
                seen_srv.lock().unwrap().push(cl);
                let mut rem = cl.saturating_sub(rest.len());
                while rem > 0 {
                    let take = rem.min(buf.len());
                    let n = sock.read(&mut buf[..take]).await.unwrap();
                    assert!(n > 0, "step {idx} truncated");
                    rem -= n;
                }
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            let _ = done_tx.send(());
        });

        let payload: Arc<[u8]> = vec![0x5Au8; NATIVE_UL_PAYLOAD_BYTES].into();
        let bytes = Arc::new(AtomicU64::new(0));
        let stats = Arc::new(UlPhaseStats::default());
        let (stop_tx, stop_rx) = watch::channel(false);

        let worker = tokio::spawn(native_ul_worker(
            addr,
            "127.0.0.1".into(),
            false,
            None,
            99,
            None,
            payload,
            INITIAL_CHUNK,
            Arc::clone(&bytes),
            Some(Arc::clone(&stats)),
            stop_rx,
        ));

        tokio::time::timeout(Duration::from_secs(10), &mut done_rx)
            .await
            .unwrap()
            .unwrap();
        for _ in 0..50 {
            if stats.chunks_done.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(3), worker).await.unwrap().unwrap();
        server.await.unwrap();

        let lengths = seen_lengths.lock().unwrap().clone();
        assert_eq!(
            lengths,
            vec![
                32 * 1024 * 1024,
                16 * 1024 * 1024,
                16 * 1024 * 1024,
                16 * 1024 * 1024,
            ]
        );
        assert_eq!(stats.http_429.load(Ordering::Relaxed), 1);
        assert_eq!(stats.http_other_err.load(Ordering::Relaxed), 2); // 413 + 503
        assert_eq!(stats.chunks_done.load(Ordering::Relaxed), 1);
        assert!(stats.reconnects.load(Ordering::Relaxed) >= 3);
        let expected_min = (32 + 16 + 16 + 16) as u64 * 1024 * 1024;
        assert!(
            bytes.load(Ordering::Relaxed) >= expected_min,
            "expected >= {expected_min} acked bytes across retries, got {}",
            bytes.load(Ordering::Relaxed)
        );
    }
}
