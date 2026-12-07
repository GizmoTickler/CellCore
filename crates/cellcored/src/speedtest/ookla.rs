//! Ookla Speedtest servers, measured with the same multi-stream engine as the
//! Cloudflare test (no Ookla binary).
//!
//! The servers speak a line protocol on their host port (8080), checked
//! against live servers (HELLO 2.11, 2026-12):
//! - `HI` -> `HELLO <version> ...`
//! - `PING <ms>` -> `PONG <server ms>`
//! - `GETIP` -> `YOURIP <address>`
//! - `DOWNLOAD <n>` -> exactly `n` bytes (starting `DOWNLOAD `, ending `\n`)
//! - `UPLOAD <n> 0` followed by the rest of `n` bytes (the command line
//!   counts towards `n`, the last byte is `\n`) -> `OK <n> <server ms>`
//!
//! A server accepts many commands on one connection, and requests of 1 GB
//! down and 500 MB up.

use std::{
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde::Serialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    task::JoinSet,
};

use super::{
    DL_DISCARD_MAX_BYTES, NativePhaseDurations, Proto, RunSummary, broadcast_speedtest as broadcast, compute_iqm,
    compute_jitter, connect_native_socket, discard_received, discard_unsupported, read_tcp_bytes_acked, record_run,
    round2, run_native_transfer_phase,
};
use crate::state::AppState;

/// Nearby servers, nearest first, as Ookla's own web client asks for them.
/// Ookla sorts by distance from the address the request comes from, so the
/// request goes out over the cellular link (bound to rmnet under WARP).
const SERVER_LIST_URL: &str = "https://www.speedtest.net/api/js/servers?engine=js&limit=10";
const SERVER_LIST_MAX_BYTES: &str = "262144";
const SERVER_LIST_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_SERVERS: usize = 10;
/// How many of the nearest servers are pinged to pick one.
const AUTO_CANDIDATES: usize = 5;
const OOKLA_DL_CHUNK_BYTES: usize = 100_000_000;
const OOKLA_UL_CHUNK_BYTES: usize = 25_000_000;
const LINE_TIMEOUT: Duration = Duration::from_secs(5);
const UL_ACK_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OoklaServer {
    pub id: i64,
    /// `name:port`, as Ookla lists it.
    pub host: String,
    /// The server's city.
    pub name: String,
    pub sponsor: String,
    pub country: String,
    pub distance_km: Option<f64>,
}

static SERVER_CACHE: Mutex<Option<(Instant, Vec<OoklaServer>)>> = Mutex::new(None);

/// Remote text made safe to show: control characters (escape sequences,
/// newlines) dropped, trimmed, at most `max` characters.
pub(crate) fn printable(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(max).collect()
}

fn valid_host_port(hp: &str) -> bool {
    let Some((host, port)) = hp.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Parse Ookla's server list (a JSON array). Entries without a usable id or
/// `host:port` are skipped.
pub fn parse_server_list(body: &[u8]) -> Result<Vec<OoklaServer>, String> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("the Ookla server list is not JSON: {e}"))?;
    let arr = v.as_array().ok_or("the Ookla server list is not a JSON array")?;
    let text = |s: &serde_json::Value, k: &str| printable(s[k].as_str().unwrap_or(""), 80);
    let mut out = Vec::new();
    for s in arr {
        let id = match &s["id"] {
            serde_json::Value::String(x) => x.trim().parse::<i64>().ok(),
            serde_json::Value::Number(n) => n.as_i64(),
            _ => None,
        };
        let host = s["host"].as_str().unwrap_or("").trim();
        let Some(id) = id.filter(|i| *i > 0) else { continue };
        if !valid_host_port(host) {
            continue;
        }
        out.push(OoklaServer {
            id,
            host: host.to_string(),
            name: text(s, "name"),
            sponsor: text(s, "sponsor"),
            country: text(s, "country"),
            distance_km: s["distance"].as_f64().or_else(|| s["distance"].as_str().and_then(|d| d.parse().ok())),
        });
        if out.len() == MAX_SERVERS {
            break;
        }
    }
    Ok(out)
}

/// The nearest Ookla servers (cached for 10 minutes unless `refresh`).
pub async fn nearby_servers(refresh: bool) -> Result<Vec<OoklaServer>, String> {
    if !refresh
        && let Some((at, list)) = SERVER_CACHE.lock().ok().and_then(|g| g.clone())
        && at.elapsed() < SERVER_LIST_TTL
    {
        return Ok(list);
    }
    let bind = crate::vpn::bypass_iface();
    let mut args: Vec<&str> = vec![
        "-fsS",
        "--proto",
        "=https",
        "--max-time",
        "8",
        "--max-filesize",
        SERVER_LIST_MAX_BYTES,
    ];
    if let Some(dev) = bind.as_deref() {
        args.extend(["--interface", dev]);
    }
    args.push(SERVER_LIST_URL);
    let body = crate::uci::run_cmd("curl", &args, Duration::from_secs(10))
        .await
        .map_err(|e| format!("Couldn't fetch the Ookla server list: {e}"))?;
    let list = parse_server_list(body.as_bytes())?;
    if list.is_empty() {
        return Err("Ookla returned no servers".into());
    }
    if let Ok(mut g) = SERVER_CACHE.lock() {
        *g = Some((Instant::now(), list.clone()));
    }
    Ok(list)
}

/// One server per line: number, sponsor, city and distance (`cellctl`).
pub fn format_servers(list: &[OoklaServer]) -> String {
    let mut out = String::new();
    for s in list {
        let km = s.distance_km.map(|d| format!(" ({} km)", d.round())).unwrap_or_default();
        out.push_str(&format!("{:>7}  {} · {}{km}\n", s.id, s.sponsor, s.name));
    }
    out
}

// ── protocol ───────────────────────────────────────────────────────────────

async fn read_line(stream: &mut TcpStream, timeout: Duration) -> Result<String, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = Vec::with_capacity(64);
    let mut tmp = [0u8; 256];
    loop {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
            .await
            .map_err(|_| "the server did not answer in time".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("the server closed the connection".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            buf.truncate(pos);
            return Ok(String::from_utf8_lossy(&buf).trim().to_string());
        }
        if buf.len() > 512 {
            return Err("the server sent an overlong line".into());
        }
    }
}

async fn command(stream: &mut TcpStream, cmd: &str, timeout: Duration) -> Result<String, String> {
    stream
        .write_all(format!("{cmd}\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    read_line(stream, timeout).await
}

/// One application-level round trip, in ms.
async fn ping(stream: &mut TcpStream) -> Result<f64, String> {
    let t = Instant::now();
    let r = command(stream, &format!("PING {}", crate::auth::now_secs() * 1000), Duration::from_secs(3)).await?;
    if !r.starts_with("PONG") {
        return Err(format!("unexpected answer to PING: {}", printable(&r, 40)));
    }
    Ok(round2(t.elapsed().as_secs_f64() * 1000.0))
}

/// Connect and greet; anything but `HELLO` is not an Ookla server.
async fn open(addr: SocketAddr, dev: Option<&str>, notsent_lowat: Option<i32>) -> Result<TcpStream, String> {
    let mut s = connect_native_socket(addr, dev, notsent_lowat).await?;
    let hello = command(&mut s, "HI", LINE_TIMEOUT).await?;
    if !hello.starts_with("HELLO") {
        return Err(format!("not an Ookla server (answered {})", printable(&hello, 40)));
    }
    Ok(s)
}

async fn resolve(host_port: &str) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(host_port))
        .await
        .map_err(|_| format!("DNS lookup timed out for {host_port}"))?
        .map_err(|e| format!("DNS lookup failed for {host_port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No IP address resolved for {host_port}"));
    }
    Ok(addrs)
}

fn bind_for(addr: SocketAddr, dev: &Option<String>) -> Option<String> {
    if addr.ip().is_loopback() { None } else { dev.clone() }
}

/// Connect to a server and take the best of three pings.
async fn probe_server(server: &OoklaServer, dev: Option<String>) -> Result<(SocketAddr, TcpStream, f64), String> {
    let mut last = format!("{} did not answer", server.host);
    for addr in resolve(&server.host).await? {
        let bind = bind_for(addr, &dev);
        let mut s = match open(addr, bind.as_deref(), None).await {
            Ok(s) => s,
            Err(e) => {
                last = format!("{}: {e}", server.host);
                continue;
            }
        };
        let mut best: Option<f64> = None;
        for _ in 0..3 {
            if let Ok(rtt) = ping(&mut s).await {
                best = Some(best.map_or(rtt, |b: f64| b.min(rtt)));
            }
        }
        if let Some(rtt) = best {
            return Ok((addr, s, rtt));
        }
        last = format!("{}: no answer to PING", server.host);
    }
    Err(last)
}

struct Chosen {
    server: OoklaServer,
    addr: SocketAddr,
    control: TcpStream,
}

/// The requested server, or the lowest-latency one of the nearest few.
async fn choose_server(list: &[OoklaServer], server_id: Option<i64>, dev: Option<String>) -> Result<Chosen, String> {
    let candidates: Vec<OoklaServer> = match server_id {
        Some(id) => vec![
            list.iter()
                .find(|s| s.id == id)
                .cloned()
                .ok_or_else(|| format!("Ookla server {id} is not among the nearby servers"))?,
        ],
        None => list.iter().take(AUTO_CANDIDATES).cloned().collect(),
    };
    let mut set = JoinSet::new();
    for (i, s) in candidates.into_iter().enumerate() {
        let dev = dev.clone();
        set.spawn(async move {
            let r = tokio::time::timeout(Duration::from_secs(8), probe_server(&s, dev))
                .await
                .unwrap_or_else(|_| Err(format!("{} timed out", s.host)));
            (i, s, r)
        });
    }
    let mut best: Option<(f64, usize, Chosen)> = None;
    let mut errors = Vec::new();
    while let Some(Ok((i, server, r))) = set.join_next().await {
        match r {
            Ok((addr, control, rtt)) => {
                if best.as_ref().is_none_or(|(b, bi, _)| rtt < *b || (rtt == *b && i < *bi)) {
                    best = Some((rtt, i, Chosen { server, addr, control }));
                }
            }
            Err(e) => errors.push(e),
        }
    }
    best.map(|(_, _, c)| c).ok_or_else(|| {
        format!("No Ookla server answered ({})", errors.join("; "))
    })
}

// ── transfer workers ───────────────────────────────────────────────────────

pub(super) async fn dl_worker(
    addr: SocketAddr,
    dev: Option<String>,
    bytes_total: Arc<AtomicU64>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let cmd = format!("DOWNLOAD {OOKLA_DL_CHUNK_BYTES}\n");
    let mut buf = vec![0u8; 64 * 1024];
    let mut discard_in_kernel = true;
    while !*stop_rx.borrow() {
        let conn = tokio::select! {
            _ = stop_rx.changed() => break,
            res = open(addr, dev.as_deref(), None) => res,
        };
        let Ok(mut stream) = conn else {
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis(120)) => continue,
            }
        };
        'conn: while !*stop_rx.borrow() {
            let w = tokio::select! {
                _ = stop_rx.changed() => break,
                res = stream.write_all(cmd.as_bytes()) => res,
            };
            if w.is_err() {
                break;
            }
            let mut got = 0usize;
            while got < OOKLA_DL_CHUNK_BYTES {
                tokio::select! {
                    _ = stop_rx.changed() => break 'conn,
                    res = async {
                        if discard_in_kernel {
                            discard_received(&stream, DL_DISCARD_MAX_BYTES.min(OOKLA_DL_CHUNK_BYTES - got)).await
                        } else {
                            let take = buf.len().min(OOKLA_DL_CHUNK_BYTES - got);
                            stream.read(&mut buf[..take]).await
                        }
                    } => match res {
                        Err(ref e) if discard_in_kernel && discard_unsupported(e) => discard_in_kernel = false,
                        Ok(0) | Err(_) => break 'conn,
                        Ok(n) => {
                            got += n;
                            bytes_total.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }
}

/// Counts upload bytes the peer acknowledged (TCP_INFO), or bytes handed to
/// the kernel where TCP_INFO is not available.
struct AckedCounter {
    last: u64,
    tcp_info: bool,
}

impl AckedCounter {
    fn new(stream: &TcpStream) -> Self {
        let start = read_tcp_bytes_acked(stream.as_raw_fd());
        Self { last: start.unwrap_or(0), tcp_info: start.is_some() }
    }

    fn account(&mut self, stream: &TcpStream, just_sent: usize, total: &AtomicU64) {
        if self.tcp_info {
            if let Some(acked) = read_tcp_bytes_acked(stream.as_raw_fd()) {
                let delta = acked.saturating_sub(self.last);
                if delta > 0 {
                    total.fetch_add(delta, Ordering::Relaxed);
                    self.last = acked;
                }
                return;
            }
            self.tcp_info = false;
        }
        total.fetch_add(just_sent as u64, Ordering::Relaxed);
    }
}

pub(super) async fn ul_worker(
    addr: SocketAddr,
    dev: Option<String>,
    payload: Arc<[u8]>,
    bytes_total: Arc<AtomicU64>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let header = format!("UPLOAD {OOKLA_UL_CHUNK_BYTES} 0\n");
    // The command line counts towards the size; the last byte is a newline.
    let filler = OOKLA_UL_CHUNK_BYTES - header.len() - 1;
    while !*stop_rx.borrow() {
        let conn = tokio::select! {
            _ = stop_rx.changed() => break,
            res = open(addr, dev.as_deref(), Some(128 * 1024)) => res,
        };
        let Ok(mut stream) = conn else {
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis(120)) => continue,
            }
        };
        let mut counter = AckedCounter::new(&stream);
        'conn: while !*stop_rx.borrow() {
            let w = tokio::select! {
                _ = stop_rx.changed() => break,
                res = stream.write_all(header.as_bytes()) => res,
            };
            if w.is_err() {
                break;
            }
            let mut sent = 0usize;
            while sent < filler {
                let n = (filler - sent).min(payload.len());
                tokio::select! {
                    _ = stop_rx.changed() => break 'conn,
                    res = stream.write_all(&payload[..n]) => {
                        if res.is_err() {
                            break 'conn;
                        }
                        sent += n;
                        counter.account(&stream, n, &bytes_total);
                    }
                }
            }
            if stream.write_all(b"\n").await.is_err() {
                break;
            }
            let ack = tokio::select! {
                _ = stop_rx.changed() => break,
                res = read_line(&mut stream, UL_ACK_TIMEOUT) => res,
            };
            counter.account(&stream, 1, &bytes_total);
            if !ack.is_ok_and(|l| l.starts_with("OK")) {
                break;
            }
        }
    }
}

pub(super) async fn loaded_ping_worker(
    addr: SocketAddr,
    dev: Option<String>,
    samples: Arc<Mutex<Vec<f64>>>,
    probes_sent: Arc<AtomicU64>,
    probes_failed: Arc<AtomicU64>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut control: Option<TcpStream> = None;
    while !*stop_rx.borrow() {
        let res = tokio::select! {
            _ = stop_rx.changed() => break,
            r = async {
                if control.is_none() {
                    control = Some(open(addr, dev.as_deref(), None).await?);
                }
                ping(control.as_mut().expect("control connection")).await
            } => r,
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
            Err(_) => {
                probes_failed.fetch_add(1, Ordering::Relaxed);
                control = None;
            }
        }
        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    }
}

// ── pipeline ───────────────────────────────────────────────────────────────

pub(super) async fn run_pipeline(
    state: &AppState,
    servers: Option<Vec<OoklaServer>>,
    server_id: Option<i64>,
    hist_path: &str,
    durs: NativePhaseDurations,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let dev = crate::vpn::bypass_iface();
    let list = match servers {
        Some(v) => v,
        None => tokio::select! {
            _ = cancel_rx.changed() => return Ok(()),
            r = nearby_servers(false) => r?,
        },
    };
    let chosen = tokio::select! {
        _ = cancel_rx.changed() => return Ok(()),
        r = choose_server(&list, server_id, dev.clone()) => r?,
    };
    let Chosen { server, addr, mut control } = chosen;
    let dev = bind_for(addr, &dev);
    let ext_ip = command(&mut control, "GETIP", Duration::from_secs(3))
        .await
        .ok()
        .and_then(|l| l.strip_prefix("YOURIP").map(|s| s.trim().to_string()))
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string());
    let server_name = if server.sponsor.is_empty() { format!("Ookla server {}", server.id) } else { server.sponsor.clone() };
    let server_loc = Some(server.name.clone()).filter(|n| !n.is_empty());
    {
        let mut live = state.speedtest_live.write().await;
        live.phase = "ping".into();
        live.progress = 8;
        live.server_name = Some(server_name.clone());
        live.server_location = server_loc.clone();
        live.external_ip = ext_ip.clone();
        broadcast(state, &live);
    }

    // Idle latency on the control connection.
    let probes_sent = Arc::new(AtomicU64::new(0));
    let probes_failed = Arc::new(AtomicU64::new(0));
    let mut idle_rtts: Vec<f64> = Vec::with_capacity(9);
    let mut control = Some(control);
    for i in 0..9u8 {
        if *cancel_rx.borrow() {
            return Ok(());
        }
        probes_sent.fetch_add(1, Ordering::Relaxed);
        let r = match control.as_mut() {
            Some(c) => ping(c).await,
            None => match open(addr, dev.as_deref(), None).await {
                Ok(mut c) => {
                    let r = ping(&mut c).await;
                    control = Some(c);
                    r
                }
                Err(e) => Err(e),
            },
        };
        match r {
            Ok(rtt) => idle_rtts.push(rtt),
            Err(_) => {
                probes_failed.fetch_add(1, Ordering::Relaxed);
                control = None;
            }
        }
        let mut live = state.speedtest_live.write().await;
        live.ping_ms = compute_iqm(&idle_rtts);
        live.jitter_ms = compute_jitter(&idle_rtts);
        live.progress = 8 + ((f64::from(i + 1) / 9.0) * 12.0).round() as u8;
        broadcast(state, &live);
        drop(live);
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    drop(control);
    if idle_rtts.is_empty() {
        return Err(format!("{server_name} stopped answering"));
    }

    let (dl_mbps, dl_iqm) = run_native_transfer_phase(
        state,
        addr,
        &Proto::Ookla,
        dev.clone(),
        "download",
        20,
        40,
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
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (ul_mbps, ul_iqm) = run_native_transfer_phase(
        state,
        addr,
        &Proto::Ookla,
        dev,
        "upload",
        60,
        38,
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

    record_run(
        state,
        hist_path,
        RunSummary {
            engine: "ookla",
            idle_ping: compute_iqm(&idle_rtts),
            idle_jitter: compute_jitter(&idle_rtts),
            dl_mbps,
            ul_mbps,
            dl_iqm,
            ul_iqm,
            probes_sent: probes_sent.load(Ordering::Relaxed),
            probes_failed: probes_failed.load(Ordering::Relaxed),
            isp: None,
            server_id: Some(server.id),
            server_name: Some(server_name),
            server_location: server_loc,
            external_ip: ext_ip,
        },
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_server_list_and_skips_unusable_entries() {
        let body = br#"[
          {"url":"http://a.example:8080/speedtest/upload.php","name":"Columbus, OH","country":"United States","cc":"US","sponsor":"Spectrum","id":"63372","host":"a.example:8080","distance":22},
          {"id":"x","host":"b.example:8080"},
          {"id":"5","host":"no-port.example"},
          {"id":"6","host":"bad host:8080"},
          {"id":7,"host":"c.example:8080","name":"Ashburn, VA","sponsor":"Frontier","distance":"309.5"}
        ]"#;
        let list = parse_server_list(body).unwrap();
        assert_eq!(list.len(), 2, "{list:?}");
        assert_eq!(list[0].id, 63372);
        assert_eq!(list[0].sponsor, "Spectrum");
        assert_eq!(list[0].distance_km, Some(22.0));
        assert_eq!(list[1].id, 7);
        assert_eq!(list[1].distance_km, Some(309.5));
        let evil = br#"[{"id":"9","host":"d.example:8080","sponsor":"Evil\u001b[2J\nengine=fake","name":"X\r"}]"#;
        let list = parse_server_list(evil).unwrap();
        assert_eq!(list[0].sponsor, "Evil[2Jengine=fake");
        assert_eq!(list[0].name, "X");
        assert!(parse_server_list(b"{}").is_err());
        assert!(parse_server_list(b"<html>").is_err());
    }

    /// A stand-in Ookla server: the line protocol as the live servers speak it.
    async fn fake_ookla_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (rd, mut wr) = sock.into_split();
                    let mut rd = tokio::io::BufReader::new(rd);
                    let mut line = String::new();
                    let chunk = vec![b'A'; 64 * 1024];
                    let mut sink = vec![0u8; 64 * 1024];
                    loop {
                        line.clear();
                        use tokio::io::AsyncBufReadExt;
                        if rd.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let words: Vec<&str> = line.split_whitespace().collect();
                        let reply = match words.as_slice() {
                            ["HI"] => "HELLO 2.11 (2.11.7) test\n".to_string(),
                            ["PING", ts] => format!("PONG {ts}\n"),
                            ["GETIP"] => "YOURIP 198.51.100.9\n".to_string(),
                            ["DOWNLOAD", n] => {
                                let n: usize = n.parse().unwrap();
                                let mut rem = n;
                                let head = b"DOWNLOAD ";
                                if wr.write_all(head).await.is_err() {
                                    return;
                                }
                                rem -= head.len();
                                while rem > 1 {
                                    let take = (rem - 1).min(chunk.len());
                                    if wr.write_all(&chunk[..take]).await.is_err() {
                                        return;
                                    }
                                    rem -= take;
                                }
                                "\n".to_string()
                            }
                            ["UPLOAD", n, "0"] => {
                                let n: usize = n.parse().unwrap();
                                let mut rem = n - line.len();
                                while rem > 0 {
                                    let take = rem.min(sink.len());
                                    match rd.read(&mut sink[..take]).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(k) => rem -= k,
                                    }
                                }
                                format!("OK {n} 1796601145881\n")
                            }
                            _ => return,
                        };
                        if wr.write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, task)
    }

    fn server_at(addr: SocketAddr, id: i64) -> OoklaServer {
        OoklaServer {
            id,
            host: format!("127.0.0.1:{}", addr.port()),
            name: "Columbus, OH".into(),
            sponsor: "Test ISP".into(),
            country: "United States".into(),
            distance_km: Some(22.0),
        }
    }

    async fn wait_done(app: &AppState) -> crate::state::SpeedtestLiveState {
        for _ in 0..200 {
            if !app.speedtest_live.read().await.running && app.speedtest_pid.lock().await.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        app.speedtest_live.read().await.clone()
    }

    #[tokio::test]
    async fn ookla_speedtest_runs_end_to_end_against_a_local_server() {
        let _serial = super::super::TEST_SERIAL.lock().await;
        let env = crate::paths::TestSandbox::new("speedtest-ookla");
        let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
        let app = AppState::for_tests(env.root.clone(), auth);
        let (addr, server) = fake_ookla_server().await;
        // A dead entry first: auto-selection skips servers that do not answer.
        let dead = OoklaServer { host: "127.0.0.1:1".into(), ..server_at(addr, 1) };
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let durs = NativePhaseDurations { dl_secs: 1, ul_secs: 1, warmup_secs: 0.1 };
                super::super::start_run(
                    app.clone(),
                    super::super::RunPlan::Ookla { server_id: None, servers: Some(vec![dead, server_at(addr, 4242)]) },
                    Some(durs),
                )
                .await
                .unwrap();
                let live = wait_done(&app).await;
                assert_eq!(live.phase, "complete", "{live:?}");
                assert_eq!(live.engine.as_deref(), Some("ookla"));
                assert_eq!(live.server_name.as_deref(), Some("Test ISP"));
                assert_eq!(live.server_location.as_deref(), Some("Columbus, OH"));
                assert_eq!(live.external_ip.as_deref(), Some("198.51.100.9"));
                assert_eq!(live.packet_loss, Some(0.0), "{live:?}");
                assert!(live.ping_ms.is_some_and(|p| p > 0.0), "{live:?}");
                assert!(live.download_mbps.unwrap_or(0.0) > 1.0, "{live:?}");
                assert!(live.upload_mbps.unwrap_or(0.0) > 1.0, "{live:?}");
                let hist = app.speedtest_history.read().await;
                assert_eq!(hist.len(), 1);
                assert_eq!(hist[0].engine.as_deref(), Some("ookla"));
                assert_eq!(hist[0].server_id, Some(4242));
            })
            .await;
        server.abort();
    }

    #[tokio::test]
    async fn ookla_rejects_an_unknown_server_and_a_server_that_is_not_ookla() {
        let _serial = super::super::TEST_SERIAL.lock().await;
        let env = crate::paths::TestSandbox::new("speedtest-ookla-reject");
        let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
        let app = AppState::for_tests(env.root.clone(), auth);
        // An HTTP server, not an Ookla one.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let http = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
            }
        });
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let plan = |id| super::super::RunPlan::Ookla { server_id: id, servers: Some(vec![server_at(addr, 7)]) };
                super::super::start_run(app.clone(), plan(Some(8)), None).await.unwrap();
                let live = wait_done(&app).await;
                assert_eq!(live.phase, "error");
                assert!(live.error.as_deref().unwrap_or("").contains("not among the nearby servers"), "{live:?}");

                super::super::start_run(app.clone(), plan(Some(7)), None).await.unwrap();
                let live = wait_done(&app).await;
                assert_eq!(live.phase, "error");
                assert!(live.error.as_deref().unwrap_or("").contains("not an Ookla server"), "{live:?}");
                assert!(app.speedtest_history.read().await.is_empty());
            })
            .await;
        http.abort();
    }

    #[test]
    fn engine_names() {
        use super::super::Engine;
        assert_eq!(Engine::parse(None), Ok(Engine::Cloudflare));
        for n in ["", "auto", "native", "cloudflare"] {
            assert_eq!(Engine::parse(Some(n)), Ok(Engine::Cloudflare));
        }
        assert_eq!(Engine::parse(Some("ookla")), Ok(Engine::Ookla));
        assert!(Engine::parse(Some("speedtest-cli")).is_err());
    }
}

#[cfg(test)]
mod live {
    use super::*;

    /// Against the real Ookla network: `cargo test -p cellcored live_ookla -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn live_ookla() {
        let _serial = super::super::TEST_SERIAL.lock().await;
        let list = nearby_servers(true).await.unwrap();
        eprintln!("servers: {:?}", list.iter().map(|s| (s.id, &s.sponsor, &s.name, s.distance_km)).collect::<Vec<_>>());
        let env = crate::paths::TestSandbox::new("speedtest-ookla-live");
        let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
        let app = AppState::for_tests(env.root.clone(), auth);
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                super::super::start_run(app.clone(), super::super::RunPlan::Ookla { server_id: None, servers: Some(list) }, None)
                    .await
                    .unwrap();
                for _ in 0..800 {
                    if !app.speedtest_live.read().await.running && app.speedtest_pid.lock().await.is_none() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let l = app.speedtest_live.read().await.clone();
                eprintln!(
                    "RESULT phase={} server={:?} {:?} ping={:?} jitter={:?} dl={:?} ul={:?} dl_iqm={:?} ul_iqm={:?} loss={:?} grade={:?} err={:?}",
                    l.phase, l.server_name, l.server_location, l.ping_ms, l.jitter_ms, l.download_mbps, l.upload_mbps,
                    l.dl_latency_iqm, l.ul_latency_iqm, l.packet_loss, l.bufferbloat_grade, l.error
                );
                assert_eq!(l.phase, "complete");
            })
            .await;
    }
}
