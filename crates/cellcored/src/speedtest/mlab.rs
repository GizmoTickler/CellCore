//! M-Lab NDT7 (Measurement Lab), measured with the speed test's transfer
//! loop and recorded like the Cloudflare test.
//!
//! Protocol (`m-lab/ndt-server` spec/ndt7-protocol.md): one WebSocket per
//! direction, subprotocol `net.measurementlab.ndt.v7`, at most ~10 s from
//! the handshake. Download: the server sends binary messages and textual
//! JSON measurements (`TCPInfo.RTT`/`MinRTT`/`RTTVar` in µs,
//! `ConnectionInfo.Client`), then closes. Upload: the client sends binary
//! messages of random data, starting at 8 KiB and doubling once 16 times the
//! message size has been sent. The server is found through the locate API,
//! which hands out short-lived access-token URLs for the nearest machine.
//!
//! M-Lab policy (measurementlab.net/aup, /privacy): every test's results,
//! including the public IP address, are published as open data; no
//! identifying metadata may be sent (only `client_name`/`client_version`);
//! interactive clients run at most 40 tests a day.

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::{SinkExt, StreamExt};
use tokio::{net::TcpStream, sync::watch};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        http::{HeaderValue, header},
        protocol::WebSocketConfig,
    },
};

use super::{
    NativePhaseDurations, Proto, RunSummary, broadcast_speedtest as broadcast, compute_iqm, connect_native_socket,
    read_tcp_bytes_acked, read_tcp_rtt_us, record_run, round2, run_native_transfer_phase,
};
use crate::state::AppState;

const LOCATE_URL: &str = "https://locate.measurementlab.net/v2/nearest/ndt/ndt7";
const SUBPROTOCOL: &str = "net.measurementlab.ndt.v7";
const CLIENT_NAME: &str = "cellcore";
/// M-Lab's limit for interactive clients.
pub const MAX_TESTS_PER_DAY: usize = 40;
const DAY: Duration = Duration::from_secs(24 * 3600);
/// The server ends a test ~10 s after the handshake; this covers the
/// handshake and the spec's 13 s upper bound.
const PHASE_SECS: u64 = 13;
const UL_INITIAL_MESSAGE: usize = 1 << 13;
const UL_MAX_MESSAGE: usize = 1 << 20;
const UL_SCALING_FRACTION: u64 = 16;

static RECENT_RUNS: Mutex<VecDeque<Instant>> = Mutex::new(VecDeque::new());

/// Count a run against the daily limit, or refuse it.
pub(super) fn claim_daily_slot() -> Result<(), String> {
    let mut g = RECENT_RUNS.lock().map_err(|_| "rate limiter poisoned".to_string())?;
    let now = Instant::now();
    while g.front().is_some_and(|t| now.duration_since(*t) >= DAY) {
        g.pop_front();
    }
    if g.len() >= MAX_TESTS_PER_DAY {
        return Err(format!(
            "M-Lab allows {MAX_TESTS_PER_DAY} tests a day from one client; use the Cloudflare test or try again later"
        ));
    }
    g.push_back(now);
    Ok(())
}

#[cfg(test)]
pub(super) fn reset_daily_slots() {
    RECENT_RUNS.lock().unwrap().clear();
}

/// Remote text made safe to show: control characters dropped, trimmed, at
/// most `max` characters.
pub(crate) fn printable(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(max).collect()
}

/// One machine from the locate API.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub machine: String,
    pub city: String,
    pub country: String,
    /// `ws://` URLs carrying the access token.
    pub download_url: String,
    pub upload_url: String,
}

impl Target {
    /// `host:port` to connect to.
    fn host_port(&self) -> Result<String, String> {
        let rest = self.download_url.strip_prefix("ws://").ok_or("not a ws:// URL")?;
        let authority = rest.split('/').next().unwrap_or("");
        Ok(if authority.contains(':') { authority.to_string() } else { format!("{authority}:80") })
    }
}

fn valid_ws_url(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("ws://") else { return false };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority.split(':').next().unwrap_or("");
    !host.is_empty()
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && authority.split(':').nth(1).is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p > 0))
        && path.starts_with("ndt/v7/")
        && u.len() <= 4096
        && !u.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Parse the locate API answer: machines with usable `ws://` URLs, nearest first.
pub fn parse_locate(body: &[u8]) -> Result<Vec<Target>, String> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("the M-Lab locate answer is not JSON: {e}"))?;
    let results = v["results"].as_array().ok_or("the M-Lab locate answer has no results")?;
    let mut out = Vec::new();
    for r in results {
        let url = |k: &str| r["urls"][k].as_str().unwrap_or("").to_string();
        let (dl, ul) = (url("ws:///ndt/v7/download"), url("ws:///ndt/v7/upload"));
        if !valid_ws_url(&dl) || !valid_ws_url(&ul) {
            continue;
        }
        out.push(Target {
            machine: printable(r["machine"].as_str().unwrap_or(""), 120),
            city: printable(r["location"]["city"].as_str().unwrap_or(""), 60),
            country: printable(r["location"]["country"].as_str().unwrap_or(""), 8),
            download_url: dl,
            upload_url: ul,
        });
    }
    Ok(out)
}

async fn locate() -> Result<Vec<Target>, String> {
    // Ask from the cellular side, so the machine is near the carrier's exit.
    let bind = crate::vpn::bypass_iface();
    let url = format!("{LOCATE_URL}?client_name={CLIENT_NAME}&client_version={}", env!("CARGO_PKG_VERSION"));
    let mut args: Vec<&str> = vec!["-fsS", "--proto", "=https", "--max-time", "8", "--max-filesize", "65536"];
    if let Some(dev) = bind.as_deref() {
        args.extend(["--interface", dev]);
    }
    args.push(&url);
    let body = crate::proc_exec::run_cmd("curl", &args, Duration::from_secs(10))
        .await
        .map_err(|e| format!("Couldn't reach the M-Lab locate service: {e}"))?;
    let list = parse_locate(body.as_bytes())?;
    if list.is_empty() {
        return Err("M-Lab offered no test server".into());
    }
    Ok(list)
}

/// What the server reported, for latency, jitter and the external address.
#[derive(Debug, Default)]
pub(super) struct Stats {
    min_rtt_us: Option<u64>,
    rttvar_ms: Vec<f64>,
    client_ip: Option<String>,
    /// Why a test connection could not be opened.
    open_error: Option<String>,
}

pub(super) struct Session {
    pub target: Target,
    pub stats: Mutex<Stats>,
}

async fn open(
    url: &str,
    addr: SocketAddr,
    dev: Option<&str>,
    notsent_lowat: Option<i32>,
) -> Result<WebSocketStream<TcpStream>, String> {
    let stream = connect_native_socket(addr, dev, notsent_lowat).await?;
    let mut req = url.into_client_request().map_err(|e| format!("bad test URL: {e}"))?;
    req.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(SUBPROTOCOL));
    let ua = format!("{CLIENT_NAME}/{} ndt7", env!("CARGO_PKG_VERSION"));
    if let Ok(v) = HeaderValue::from_str(&ua) {
        req.headers_mut().insert(header::USER_AGENT, v);
    }
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(1 << 25))
        .max_frame_size(Some(1 << 25));
    let (ws, resp) = tokio::time::timeout(
        Duration::from_secs(8),
        tokio_tungstenite::client_async_with_config(req, stream, Some(cfg)),
    )
    .await
    .map_err(|_| "the M-Lab server did not answer the WebSocket handshake".to_string())?
    .map_err(|e| format!("M-Lab WebSocket handshake failed: {}", printable(&e.to_string(), 120)))?;
    let proto = resp.headers().get(header::SEC_WEBSOCKET_PROTOCOL).and_then(|v| v.to_str().ok());
    if proto != Some(SUBPROTOCOL) {
        return Err("the server did not accept the ndt7 protocol".into());
    }
    Ok(ws)
}

/// Take what we use from a server measurement message.
fn absorb_measurement(text: &str, stats: &Mutex<Stats>, rtt_samples: Option<&Mutex<Vec<f64>>>) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return };
    let tcp = &v["TCPInfo"];
    let Ok(mut st) = stats.lock() else { return };
    if let Some(min) = tcp["MinRTT"].as_u64().filter(|m| *m > 0) {
        st.min_rtt_us = Some(st.min_rtt_us.map_or(min, |m| m.min(min)));
    }
    if let Some(var) = tcp["RTTVar"].as_u64() {
        st.rttvar_ms.push(var as f64 / 1000.0);
    }
    if st.client_ip.is_none()
        && let Some(c) = v["ConnectionInfo"]["Client"].as_str()
    {
        let host = c.rsplit_once(':').map_or(c, |(h, _)| h).trim_matches(|ch| ch == '[' || ch == ']');
        st.client_ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_string());
    }
    drop(st);
    if let (Some(samples), Some(rtt)) = (rtt_samples, tcp["RTT"].as_u64().filter(|r| *r > 0))
        && let Ok(mut g) = samples.lock()
    {
        g.push(round2(rtt as f64 / 1000.0));
    }
}

pub(super) async fn dl_worker(
    session: Arc<Session>,
    addr: SocketAddr,
    dev: Option<String>,
    bytes_total: Arc<AtomicU64>,
    rtt_samples: Arc<Mutex<Vec<f64>>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut ws = match open(&session.target.download_url, addr, dev.as_deref(), None).await {
        Ok(ws) => ws,
        Err(e) => {
            if let Ok(mut st) = session.stats.lock() {
                st.open_error = Some(e);
            }
            return;
        }
    };
    loop {
        let msg = tokio::select! {
            _ = stop_rx.changed() => break,
            m = ws.next() => m,
        };
        match msg {
            Some(Ok(Message::Binary(b))) => {
                bytes_total.fetch_add(b.len() as u64, Ordering::Relaxed);
            }
            Some(Ok(Message::Text(t))) => absorb_measurement(t.as_str(), &session.stats, Some(&rtt_samples)),
            Some(Ok(_)) => {}
            Some(Err(_)) | None => return,
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), ws.close(None)).await;
}

pub(super) async fn ul_worker(
    session: Arc<Session>,
    addr: SocketAddr,
    dev: Option<String>,
    bytes_total: Arc<AtomicU64>,
    rtt_samples: Arc<Mutex<Vec<f64>>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let Ok(ws) = open(&session.target.upload_url, addr, dev.as_deref(), Some(128 * 1024)).await else {
        return;
    };
    let fd = ws.get_ref().as_raw_fd();
    let start_acked = read_tcp_bytes_acked(fd);
    let (mut tx, mut rx) = ws.split();
    // Server measurements: read (and answered pings) while uploading.
    let stats_session = Arc::clone(&session);
    let reader = tokio::spawn(async move {
        while let Some(Ok(m)) = rx.next().await {
            if let Message::Text(t) = m {
                absorb_measurement(t.as_str(), &stats_session.stats, None);
            }
        }
    });
    let mut random = vec![0u8; UL_MAX_MESSAGE];
    let _ = getrandom::getrandom(&mut random);
    let random: bytes::Bytes = random.into();
    let mut size = UL_INITIAL_MESSAGE;
    let mut sent: u64 = 0;
    let mut last_acked = start_acked.unwrap_or(0);
    let mut last_rtt_sample = Instant::now();
    loop {
        let msg = Message::Binary(random.slice(..size));
        let res = tokio::select! {
            _ = stop_rx.changed() => break,
            r = tx.send(msg) => r,
        };
        if res.is_err() {
            break;
        }
        sent += size as u64;
        match (start_acked, read_tcp_bytes_acked(fd)) {
            (Some(_), Some(acked)) => {
                bytes_total.fetch_add(acked.saturating_sub(last_acked), Ordering::Relaxed);
                last_acked = acked.max(last_acked);
            }
            _ => {
                bytes_total.fetch_add(size as u64, Ordering::Relaxed);
            }
        }
        if last_rtt_sample.elapsed() >= Duration::from_millis(250)
            && let Some(rtt) = read_tcp_rtt_us(fd).filter(|r| *r > 0)
        {
            last_rtt_sample = Instant::now();
            if let Ok(mut g) = rtt_samples.lock() {
                g.push(round2(f64::from(rtt) / 1000.0));
            }
        }
        if size < UL_MAX_MESSAGE && sent >= UL_SCALING_FRACTION * size as u64 {
            size *= 2;
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), tx.close()).await;
    reader.abort();
}

pub(super) async fn run_pipeline(
    state: &AppState,
    targets: Option<Vec<Target>>,
    hist_path: &str,
    durs: Option<NativePhaseDurations>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let dev = crate::vpn::bypass_iface();
    let list = match targets {
        Some(v) => v,
        None => tokio::select! {
            _ = cancel_rx.changed() => return Ok(()),
            r = locate() => r?,
        },
    };
    let target = list.into_iter().next().ok_or("M-Lab offered no test server")?;
    let host_port = target.host_port()?;
    let addrs: Vec<SocketAddr> = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(host_port.as_str()))
        .await
        .map_err(|_| format!("DNS lookup timed out for {host_port}"))?
        .map_err(|e| format!("DNS lookup failed for {host_port}: {e}"))?
        .collect();
    let addr = *addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).ok_or(format!("No address for {host_port}"))?;
    let dev = if addr.ip().is_loopback() { None } else { dev };
    let server_name = "M-Lab".to_string();
    let server_loc = Some([target.city.as_str(), target.country.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(", "))
        .filter(|s| !s.is_empty());
    {
        let mut live = state.speedtest_live.write().await;
        live.phase = "download".into();
        live.progress = 10;
        live.server_name = Some(server_name.clone());
        live.server_location = server_loc.clone();
        broadcast(state, &live);
    }

    let session = Arc::new(Session { target, stats: Mutex::new(Stats::default()) });
    let durs = durs.unwrap_or(NativePhaseDurations { dl_secs: PHASE_SECS, ul_secs: PHASE_SECS, warmup_secs: 2.0 });
    let probes = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let proto = Proto::Mlab(Arc::clone(&session));
    let (dl_mbps, dl_iqm) = run_native_transfer_phase(
        state, addr, &proto, dev.clone(), "download", 10, 45, durs.dl_secs, durs.warmup_secs,
        Arc::clone(&probes.0), Arc::clone(&probes.1), cancel_rx.clone(),
    )
    .await?;
    if *cancel_rx.borrow() {
        return Ok(());
    }
    let (ping, jitter, ext_ip, open_error) = {
        let st = session.stats.lock().map_err(|_| "stats poisoned".to_string())?;
        (
            st.min_rtt_us.map(|m| round2(m as f64 / 1000.0)),
            compute_iqm(&st.rttvar_ms),
            st.client_ip.clone(),
            st.open_error.clone(),
        )
    };
    if dl_mbps <= 0.0 {
        return Err(match open_error {
            Some(e) => format!("M-Lab server {}: {e}", session.target.machine),
            None => format!("The M-Lab server ({}) sent no data", session.target.machine),
        });
    }
    {
        let mut live = state.speedtest_live.write().await;
        live.ping_ms = ping;
        live.jitter_ms = jitter;
        live.external_ip = ext_ip.clone();
        broadcast(state, &live);
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (ul_mbps, ul_iqm) = run_native_transfer_phase(
        state, addr, &proto, dev, "upload", 58, 40, durs.ul_secs, durs.warmup_secs,
        Arc::clone(&probes.0), Arc::clone(&probes.1), cancel_rx.clone(),
    )
    .await?;
    if *cancel_rx.borrow() {
        return Ok(());
    }

    record_run(
        state,
        hist_path,
        RunSummary {
            engine: "mlab",
            idle_ping: ping,
            idle_jitter: jitter,
            dl_mbps,
            ul_mbps,
            dl_iqm,
            ul_iqm,
            probes_sent: 0,
            probes_failed: 0,
            isp: None,
            server_id: None,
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
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

    fn locate_body(host: &str) -> String {
        format!(
            r#"{{"results":[
              {{"machine":"bad","location":{{"city":"Nowhere","country":"US"}},"urls":{{"ws:///ndt/v7/download":"http://evil/","ws:///ndt/v7/upload":"ws://x/ndt/v7/upload"}}}},
              {{"machine":"mlab1-cmh03.mlab-oti.measurement-lab.org","location":{{"city":"Columbus\u001b[2J","country":"US"}},
                "urls":{{"ws:///ndt/v7/download":"ws://{host}/ndt/v7/download?access_token=t1&index=0",
                         "ws:///ndt/v7/upload":"ws://{host}/ndt/v7/upload?access_token=t2&index=0",
                         "wss:///ndt/v7/download":"wss://{host}/ndt/v7/download?access_token=t3"}}}}
            ]}}"#
        )
    }

    #[test]
    fn parses_locate_and_skips_unusable_machines() {
        let list = parse_locate(locate_body("ndt.example:8080").as_bytes()).unwrap();
        assert_eq!(list.len(), 1, "{list:?}");
        assert_eq!(list[0].city, "Columbus[2J");
        assert_eq!(list[0].country, "US");
        assert_eq!(list[0].host_port().unwrap(), "ndt.example:8080");
        assert!(list[0].upload_url.contains("access_token=t2"));
        let plain = parse_locate(locate_body("ndt.example").as_bytes()).unwrap();
        assert_eq!(plain[0].host_port().unwrap(), "ndt.example:80");
        assert!(parse_locate(b"{}").is_err());
        assert!(parse_locate(b"<html>").is_err());
        assert!(!valid_ws_url("ws://a b/ndt/v7/download"));
        assert!(!valid_ws_url("ws://host/other"));
    }

    #[test]
    fn daily_limit_is_m_labs_forty() {
        let _g = TEST_LIMIT.lock().unwrap();
        reset_daily_slots();
        for _ in 0..MAX_TESTS_PER_DAY {
            claim_daily_slot().unwrap();
        }
        assert!(claim_daily_slot().unwrap_err().contains("40 tests a day"));
        reset_daily_slots();
    }

    static TEST_LIMIT: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A stand-in NDT7 server: checks the subprotocol, then runs the test
    /// the URL asks for and ends it itself, as M-Lab's servers do.
    // The handshake callback's error type is tungstenite's (an HTTP response).
    #[allow(clippy::result_large_err)]
    async fn fake_ndt7_server(dl_ms: u64) -> (SocketAddr, tokio::task::JoinHandle<()>, Arc<AtomicU64>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uploaded = Arc::new(AtomicU64::new(0));
        let up = Arc::clone(&uploaded);
        let task = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let up = Arc::clone(&up);
                tokio::spawn(async move {
                    let mut path = String::new();
                    let cb = |req: &Request, mut resp: Response| {
                        path = req.uri().to_string();
                        let ok = req
                            .headers()
                            .get(header::SEC_WEBSOCKET_PROTOCOL)
                            .is_some_and(|v| v == SUBPROTOCOL);
                        assert!(ok, "client must ask for the ndt7 subprotocol");
                        assert!(req.headers().get(header::USER_AGENT).is_some_and(|v| v.to_str().unwrap().starts_with("cellcore/")));
                        resp.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(SUBPROTOCOL));
                        Ok(resp)
                    };
                    let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(sock, cb).await else { return };
                    let m = |rtt: u64| {
                        Message::text(format!(
                            r#"{{"ConnectionInfo":{{"Client":"198.51.100.20:51000","Server":"127.0.0.1:80"}},"TCPInfo":{{"MinRTT":12000,"RTT":{rtt},"RTTVar":1500}}}}"#
                        ))
                    };
                    if path.starts_with("/ndt/v7/download") {
                        assert!(path.contains("access_token=t1"), "{path}");
                        let chunk: bytes::Bytes = vec![7u8; 1 << 16].into();
                        let end = Instant::now() + Duration::from_millis(dl_ms);
                        let mut n = 0u64;
                        while Instant::now() < end {
                            if ws.send(Message::Binary(chunk.clone())).await.is_err() {
                                return;
                            }
                            n += 1;
                            if n.is_multiple_of(64) && ws.send(m(30_000)).await.is_err() {
                                return;
                            }
                        }
                        let _ = ws.close(None).await;
                    } else {
                        assert!(path.contains("access_token=t2"), "{path}");
                        let _ = ws.send(m(40_000)).await;
                        while let Some(Ok(msg)) = ws.next().await {
                            if let Message::Binary(b) = msg {
                                up.fetch_add(b.len() as u64, Ordering::Relaxed);
                            }
                        }
                    }
                });
            }
        });
        (addr, task, uploaded)
    }

    fn target_at(addr: SocketAddr) -> Target {
        let host = format!("127.0.0.1:{}", addr.port());
        Target {
            machine: "mlab1-test".into(),
            city: "Columbus".into(),
            country: "US".into(),
            download_url: format!("ws://{host}/ndt/v7/download?access_token=t1"),
            upload_url: format!("ws://{host}/ndt/v7/upload?access_token=t2"),
        }
    }

    async fn wait_done(app: &AppState) -> crate::state::SpeedtestLiveState {
        for _ in 0..300 {
            if !app.speedtest_live.read().await.running && app.speedtest_pid.lock().await.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        app.speedtest_live.read().await.clone()
    }

    #[tokio::test]
    async fn mlab_speedtest_runs_end_to_end_against_a_local_ndt7_server() {
        let _serial = super::super::TEST_SERIAL.lock().await;
        {
            let _g = TEST_LIMIT.lock().unwrap();
            reset_daily_slots();
        }
        let env = crate::paths::TestSandbox::new("speedtest-mlab");
        let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
        let app = AppState::for_tests(env.root.clone(), auth);
        // The server ends the download after 800 ms, well before the phase
        // limit: the run must follow it rather than idle to the limit.
        let (addr, server, uploaded) = fake_ndt7_server(800).await;
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let started = Instant::now();
                let durs = NativePhaseDurations { dl_secs: 6, ul_secs: 1, warmup_secs: 0.1 };
                super::super::start_run(
                    app.clone(),
                    super::super::RunPlan::Mlab { targets: Some(vec![target_at(addr)]) },
                    Some(durs),
                )
                .await
                .unwrap();
                let live = wait_done(&app).await;
                assert_eq!(live.phase, "complete", "{live:?}");
                assert!(started.elapsed() < Duration::from_secs(5), "download did not end with the server");
                assert_eq!(live.engine.as_deref(), Some("mlab"));
                assert_eq!(live.server_name.as_deref(), Some("M-Lab"));
                assert_eq!(live.server_location.as_deref(), Some("Columbus, US"));
                assert_eq!(live.external_ip.as_deref(), Some("198.51.100.20"));
                assert_eq!(live.ping_ms, Some(12.0), "MinRTT is the idle latency");
                assert_eq!(live.jitter_ms, Some(1.5));
                assert_eq!(live.dl_latency_iqm, Some(30.0), "server RTT under load");
                assert!(live.download_mbps.unwrap_or(0.0) > 1.0, "{live:?}");
                assert!(live.upload_mbps.unwrap_or(0.0) > 1.0, "{live:?}");
                assert!(live.ul_latency_iqm.is_some(), "own TCP RTT during upload");
                assert_eq!(live.packet_loss, None, "NDT7 does not measure loss");
                assert!(uploaded.load(Ordering::Relaxed) > 0);
                let hist = app.speedtest_history.read().await;
                assert_eq!(hist.len(), 1);
                assert_eq!(hist[0].engine.as_deref(), Some("mlab"));
            })
            .await;
        server.abort();
    }

    #[tokio::test]
    async fn mlab_refuses_a_server_without_the_ndt7_protocol() {
        let _serial = super::super::TEST_SERIAL.lock().await;
        {
            let _g = TEST_LIMIT.lock().unwrap();
            reset_daily_slots();
        }
        let env = crate::paths::TestSandbox::new("speedtest-mlab-reject");
        let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
        let app = AppState::for_tests(env.root.clone(), auth);
        // A WebSocket server that does not select the ndt7 subprotocol.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(sock).await {
                        let _ = ws.send(Message::Binary(vec![0u8; 4096].into())).await;
                    }
                });
            }
        });
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let durs = NativePhaseDurations { dl_secs: 2, ul_secs: 1, warmup_secs: 0.1 };
                super::super::start_run(
                    app.clone(),
                    super::super::RunPlan::Mlab { targets: Some(vec![target_at(addr)]) },
                    Some(durs),
                )
                .await
                .unwrap();
                let live = wait_done(&app).await;
                assert_eq!(live.phase, "error", "{live:?}");
                assert!(live.error.as_deref().unwrap_or("").to_ascii_lowercase().contains("subprotocol"), "{live:?}");
                assert!(app.speedtest_history.read().await.is_empty());
            })
            .await;
        srv.abort();
    }

    #[test]
    fn engine_names() {
        use super::super::{Engine, parse_start};
        assert_eq!(Engine::parse(None), Ok(Engine::Cloudflare));
        for n in ["", "auto", "native", "cloudflare"] {
            assert_eq!(Engine::parse(Some(n)), Ok(Engine::Cloudflare));
        }
        for n in ["mlab", "m-lab", "ndt7"] {
            assert_eq!(Engine::parse(Some(n)), Ok(Engine::Mlab));
        }
        assert!(Engine::parse(Some("ookla")).unwrap_err().contains("no longer offered"));
        assert!(Engine::parse(Some("fast")).is_err());
        assert!(parse_start(Some("mlab"), Some(3)).is_err());
    }
}

#[cfg(test)]
mod live {
    use super::*;

    /// Against the real M-Lab platform: `cargo test -p cellcored live_mlab -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "needs the internet; counts as an M-Lab test"]
    async fn live_mlab() {
        let _serial = super::super::TEST_SERIAL.lock().await;
        let env = crate::paths::TestSandbox::new("speedtest-mlab-live");
        let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
        let app = AppState::for_tests(env.root.clone(), auth);
        // Outside the sandbox: the sandbox maps programs (curl) to test stand-ins.
        let out = std::process::Command::new("curl")
            .args(["-fsS", "--max-time", "8", &format!("{LOCATE_URL}?client_name={CLIENT_NAME}&client_version=test")])
            .output()
            .unwrap();
        let targets = parse_locate(&out.stdout).unwrap();
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                super::super::start_run(app.clone(), super::super::RunPlan::Mlab { targets: Some(targets) }, None)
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
                    "RESULT phase={} server={:?} {:?} ping={:?} jitter={:?} dl={:?} ul={:?} dl_iqm={:?} ul_iqm={:?} grade={:?} ip_seen={} err={:?} samples={}",
                    l.phase, l.server_name, l.server_location, l.ping_ms, l.jitter_ms, l.download_mbps, l.upload_mbps,
                    l.dl_latency_iqm, l.ul_latency_iqm, l.bufferbloat_grade, l.external_ip.is_some(), l.error, l.samples.len()
                );
                assert_eq!(l.phase, "complete");
            })
            .await;
    }
}
