//! Keeps the clock right and, if wanted, tells the LAN the time (SNTP, RFC 4330 / RFC 5905).
//!
//! OpenWrt's `sysntpd` starts busybox `ntpd` in a sandbox this modem's kernel cannot create, so
//! it never runs here. Another time service the owner installed (`chronyd`) is left alone.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsRawFd,
    path::Path,
    sync::{LazyLock, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tokio::{net::UdpSocket, sync::watch, time::timeout};

use crate::{
    admin::{
        exec::{ExecOpts, KIB, run},
        system::{SystemConfig, load_system_config},
    },
    state::AppState,
};

const PORT: u16 = 123;
const SYSNTPD_INIT: &str = "/etc/init.d/sysntpd";
/// There while `sysntpd` is switched off because of us.
const SYSNTPD_MARKER: &str = "/etc/cellcore/sysntpd-replaced";

/// 1970-01-01 in NTP seconds.
const NTP_UNIX: u64 = 2_208_988_800;
const REPLY_TIMEOUT: Duration = Duration::from_secs(2);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Questions to each server at the first try; the quickest answer is the most exact.
const FIRST_SAMPLES: usize = 3;
const POLL: Duration = Duration::from_secs(1024);
const RETRY_FIRST: Duration = Duration::from_secs(8);
/// Smaller errors are corrected by running the clock slightly faster or slower.
const STEP_SECS: f64 = 0.4;
/// A clock that was right does not jump this far: ask twice before believing it.
const SUSPICIOUS_SECS: f64 = 10.0;
/// Do not answer the LAN with a clock nobody checked for this long.
const SERVE_MAX_AGE_SECS: u64 = 6 * 3600;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// `cellcore`, the name of the other time service, or `None` when time sync is off.
    pub keeper: Option<String>,
    pub synced: bool,
    pub last_sync: Option<u64>,
    /// How far the clock was off at the last check, before the correction.
    pub offset_ms: Option<f64>,
    pub source: Option<String>,
    pub stratum: Option<u8>,
    pub last_error: Option<String>,
    /// The LAN gets answers.
    pub serving: bool,
    #[serde(skip)]
    root_delay: f64,
    #[serde(skip)]
    root_dispersion: f64,
    #[serde(skip)]
    reference: [u8; 4],
}

static STATUS: LazyLock<Mutex<Status>> = LazyLock::new(Mutex::default);
static SETTINGS: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::channel(0).0);

pub fn status() -> Status {
    STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn update(f: impl FnOnce(&mut Status)) {
    f(&mut STATUS.lock().unwrap_or_else(|e| e.into_inner()));
}

/// New time settings were saved: use them now.
pub fn settings_changed() {
    SETTINGS.send_modify(|n| *n += 1);
}

// ── Packets ──────────────────────────────────────────────────────────────────

/// NTP timestamp: seconds since 1900 in 32.32 fixed point.
type Ts = u64;

fn now_ts() -> Ts {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    ((d.as_secs() + NTP_UNIX) << 32) | ((u64::from(d.subsec_nanos()) << 32) / 1_000_000_000)
}

/// `a - b` in seconds; right across the 2036 roll-over.
fn diff(a: Ts, b: Ts) -> f64 {
    a.wrapping_sub(b) as i64 as f64 / 4_294_967_296.0
}

fn be32(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

fn be64(p: &[u8], at: usize) -> u64 {
    (u64::from(be32(p, at)) << 32) | u64::from(be32(p, at + 4))
}

fn short(p: &[u8], at: usize) -> f64 {
    f64::from(be32(p, at)) / 65536.0
}

fn to_short(secs: f64) -> [u8; 4] {
    ((secs.clamp(0.0, 65535.0) * 65536.0) as u32).to_be_bytes()
}

#[derive(Debug, Clone, PartialEq)]
struct Sample {
    server: String,
    offset: f64,
    delay: f64,
    stratum: u8,
    root_delay: f64,
    root_dispersion: f64,
    reference: [u8; 4],
}

impl Sample {
    /// The true offset lies within this distance of `offset`.
    fn margin(&self) -> f64 {
        (self.delay + self.root_delay) / 2.0 + self.root_dispersion + 0.02
    }
}

/// Client request. The transmit time is a random number: it only has to come back unchanged,
/// and a number nobody can guess keeps out forged replies.
fn request(nonce: u64) -> [u8; 48] {
    let mut p = [0u8; 48];
    p[0] = (4 << 3) | 3;
    p[40..].copy_from_slice(&nonce.to_be_bytes());
    p
}

fn parse_reply(p: &[u8], nonce: u64, sent: Ts, received: Ts) -> Result<Sample, &'static str> {
    if p.len() < 48 || p[0] & 7 != 4 {
        return Err("not a time server's reply");
    }
    if be64(p, 24) != nonce {
        return Err("reply to another question");
    }
    let stratum = p[1];
    if stratum == 0 {
        return Err("the server asks not to be used");
    }
    if p[0] >> 6 == 3 || stratum > 15 || be64(p, 40) == 0 {
        return Err("the server's own clock is not set");
    }
    let (at_server, left_server) = (be64(p, 32), be64(p, 40));
    let delay = diff(received, sent) - diff(left_server, at_server);
    Ok(Sample {
        server: String::new(),
        offset: (diff(at_server, sent) + diff(left_server, received)) / 2.0,
        delay: delay.max(0.0),
        stratum,
        root_delay: short(p, 4),
        root_dispersion: short(p, 8),
        reference: [0; 4],
    })
}

/// Answer to a LAN client, or `None` when it is not a question.
fn answer(req: &[u8], received: Ts, st: &Status, age_secs: u64) -> Option<[u8; 48]> {
    if req.len() < 48 || req[0] & 7 != 3 {
        return None;
    }
    let mut p = [0u8; 48];
    p[0] = (req[0] & 0x38) | 4;
    p[1] = st.stratum.unwrap_or(15).saturating_add(1).min(15);
    p[2] = req[2];
    p[3] = 0xEC; // about a microsecond
    p[4..8].copy_from_slice(&to_short(st.root_delay));
    p[8..12].copy_from_slice(&to_short(st.root_dispersion + age_secs as f64 * 15e-6 + 0.01));
    p[12..16].copy_from_slice(&st.reference);
    p[16..24].copy_from_slice(&((st.last_sync.unwrap_or(0) + NTP_UNIX) << 32).to_be_bytes());
    p[24..32].copy_from_slice(&req[40..48]);
    p[32..40].copy_from_slice(&received.to_be_bytes());
    p[40..48].copy_from_slice(&now_ts().to_be_bytes());
    Some(p)
}

// ── Asking servers ───────────────────────────────────────────────────────────

fn reference_id(ip: IpAddr) -> [u8; 4] {
    use sha2::{Digest, Sha256};
    match ip {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(v6) => {
            let h = Sha256::digest(v6.octets());
            [h[0], h[1], h[2], h[3]]
        }
    }
}

async fn ask(addr: SocketAddr, samples: usize) -> Result<Sample, String> {
    let local: SocketAddr = if addr.is_ipv4() { ([0u8; 4], 0).into() } else { ([0u16; 8], 0).into() };
    let sock = UdpSocket::bind(local).await.map_err(|e| e.to_string())?;
    sock.connect(addr).await.map_err(|e| e.to_string())?;
    let mut best: Option<Sample> = None;
    let mut last = "no answer".to_string();
    for n in 0..samples {
        if n > 0 {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
        let nonce = u64::from_ne_bytes(nonce);
        let sent = now_ts();
        if let Err(e) = sock.send(&request(nonce)).await {
            last = e.to_string();
            continue;
        }
        let mut buf = [0u8; 512];
        match timeout(REPLY_TIMEOUT, sock.recv(&mut buf)).await {
            Ok(Ok(len)) => match parse_reply(&buf[..len], nonce, sent, now_ts()) {
                Ok(s) if best.as_ref().is_none_or(|b| s.delay < b.delay) => best = Some(s),
                Ok(_) => {}
                Err(e) => last = e.into(),
            },
            Ok(Err(e)) => last = e.to_string(),
            // A server that says nothing once is not worth another two seconds.
            Err(_) if best.is_none() => break,
            Err(_) => {}
        }
    }
    let mut s = best.ok_or(last)?;
    s.reference = reference_id(addr.ip());
    Ok(s)
}

async fn ask_server(name: String, samples: usize) -> Result<Sample, String> {
    let addrs = match timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name.as_str(), PORT))).await {
        Ok(Ok(a)) => a.take(3).collect::<Vec<_>>(),
        Ok(Err(_)) => return Err(format!("{name}: name not found")),
        Err(_) => return Err(format!("{name}: name lookup timed out")),
    };
    let mut last = "no address".to_string();
    for addr in addrs {
        match ask(addr, samples).await {
            Ok(s) => return Ok(Sample { server: name, ..s }),
            Err(e) => last = e,
        }
    }
    Err(format!("{name}: {last}"))
}

/// The answer to go by: the most exact one among those that agree with the most others.
fn choose(samples: &[Sample]) -> Result<&Sample, &'static str> {
    let friends = |a: &Sample| {
        samples.iter().filter(|b| (a.offset - b.offset).abs() <= a.margin() + b.margin()).count()
    };
    let best = samples
        .iter()
        .map(|s| (friends(s), s))
        .max_by(|(n, a), (m, b)| n.cmp(m).then(b.margin().total_cmp(&a.margin())))
        .ok_or("no time server answered")?;
    if samples.len() > 1 && best.0 * 2 <= samples.len() {
        return Err("the time servers do not agree");
    }
    Ok(best.1)
}

async fn poll(servers: &[String], samples: usize) -> Result<Sample, String> {
    let tasks: Vec<_> = servers.iter().take(8).map(|s| tokio::spawn(ask_server(s.clone(), samples))).collect();
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    for t in tasks {
        match t.await {
            Ok(Ok(s)) => good.push(s),
            Ok(Err(e)) => bad.push(e),
            Err(_) => {}
        }
    }
    match choose(&good) {
        Ok(s) => Ok(s.clone()),
        Err(_) if good.is_empty() && !bad.is_empty() => Err(bad.join("; ")),
        Err(e) => Err(e.into()),
    }
}

// ── The clock ────────────────────────────────────────────────────────────────

/// Correct the clock by `offset` seconds. `true` when it jumped.
fn adjust(offset: f64) -> Result<bool, String> {
    let err = || std::io::Error::last_os_error().to_string();
    if offset.abs() < STEP_SECS {
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        tx.modes = libc::ADJ_OFFSET_SINGLESHOT;
        tx.offset = (offset * 1e6) as _;
        return if unsafe { libc::adjtimex(&mut tx) } < 0 { Err(err()) } else { Ok(false) };
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64() + offset;
    if now < crate::state::MIN_VALID_WALL_CLOCK_SECS as f64 {
        return Err("the time servers name a date in the past".into());
    }
    let ts = libc::timespec { tv_sec: now as _, tv_nsec: (now.fract() * 1e9) as _ };
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 { Err(err()) } else { Ok(true) }
}

// ── sysntpd ──────────────────────────────────────────────────────────────────

fn sysntpd_enabled() -> bool {
    std::fs::read_dir(crate::paths::p("/etc/rc.d"))
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().strip_prefix('S').is_some_and(|n| n.ends_with("sysntpd")))
}

/// Switch OpenWrt's own time service off, so that two do not steer one clock.
async fn replace_sysntpd() -> bool {
    if !Path::new(&crate::paths::p(SYSNTPD_INIT)).exists() || !sysntpd_enabled() {
        return false;
    }
    // Written first: a crash in between must not leave it off for good.
    if crate::state::atomic_write(Path::new(&crate::paths::p(SYSNTPD_MARKER)), b"1\n", 0o600).is_err() {
        return false;
    }
    for action in ["disable", "stop"] {
        let _ = run(SYSNTPD_INIT, &[action], ExecOpts::new(10, 16 * KIB)).await;
    }
    true
}

/// Give the clock back, when CellCore is removed.
pub async fn restore_sysntpd() -> bool {
    let marker = crate::paths::p(SYSNTPD_MARKER);
    if !Path::new(&marker).exists() {
        return false;
    }
    for action in ["enable", "start"] {
        let _ = run(SYSNTPD_INIT, &[action], ExecOpts::new(10, 16 * KIB)).await;
    }
    std::fs::remove_file(&marker).is_ok()
}

// ── Tasks ────────────────────────────────────────────────────────────────────

pub fn spawn(app: AppState) {
    tokio::spawn(keep_time(app.clone()));
    tokio::spawn(serve_lan(app));
}

async fn keep_time(app: AppState) {
    let mut changed = SETTINGS.subscribe();
    let mut retry = RETRY_FIRST;
    let mut doubted = false;
    loop {
        changed.mark_unchanged();
        let cfg = load_system_config();
        if replace_sysntpd().await {
            app.push_daemon_log("time: CellCore keeps the clock now, sysntpd is off");
        }
        let wait = if !cfg.ntp_enabled {
            update(|s| *s = Status { serving: s.serving, ..Status::default() });
            None
        } else {
            let other = tokio::task::spawn_blocking(crate::admin::system::other_time_service).await.ok().flatten();
            if let Some((name, _)) = other {
                update(|s| *s = Status { keeper: Some(name), serving: s.serving, ..Status::default() });
                Some(POLL)
            } else {
                update(|s| s.keeper = Some("cellcore".into()));
                match check_clock(&app, &cfg, &mut doubted).await {
                    Ok(()) => {
                        retry = RETRY_FIRST;
                        Some(POLL)
                    }
                    Err(e) => {
                        update(|s| s.last_error = Some(e));
                        let w = retry;
                        retry = (retry * 2).min(POLL);
                        Some(w)
                    }
                }
            }
        };
        let new_settings = match wait {
            Some(w) => timeout(w, changed.changed()).await.is_ok(),
            None => changed.changed().await.is_ok(),
        };
        if new_settings {
            retry = RETRY_FIRST;
        }
    }
}

async fn check_clock(app: &AppState, cfg: &SystemConfig, doubted: &mut bool) -> Result<(), String> {
    let synced = status().synced;
    let s = poll(&cfg.ntp_servers, if synced { 1 } else { FIRST_SAMPLES }).await?;
    if synced && s.offset.abs() > SUSPICIOUS_SECS && !std::mem::replace(doubted, true) {
        return Err(format!("{} says the clock is {:.0} s off; asking again", s.server, s.offset));
    }
    *doubted = false;
    let jumped = adjust(s.offset).map_err(|e| format!("the clock could not be set: {e}"))?;
    if jumped {
        app.push_daemon_log(format!("time: clock corrected by {:+.2} s ({})", s.offset, s.server));
    } else if !synced {
        app.push_daemon_log(format!("time: clock checked, {:+.0} ms off ({})", s.offset * 1000.0, s.server));
    }
    update(|st| {
        st.synced = true;
        st.last_sync = Some(crate::auth::now_secs());
        st.offset_ms = Some((s.offset * 1e5).round() / 100.0);
        st.stratum = Some(s.stratum);
        st.last_error = None;
        st.root_delay = s.root_delay + s.delay;
        st.root_dispersion = s.root_dispersion;
        st.reference = s.reference;
        st.source = Some(s.server);
    });
    Ok(())
}

fn bind_lan(iface: &str) -> Result<UdpSocket, String> {
    let sock = std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT)).map_err(|e| e.to_string())?;
    let name = std::ffi::CString::new(iface).map_err(|_| "invalid interface")?;
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    UdpSocket::from_std(sock).map_err(|e| e.to_string())
}

async fn serve_lan(app: AppState) {
    let mut changed = SETTINGS.subscribe();
    loop {
        changed.mark_unchanged();
        let cfg = load_system_config();
        if !(cfg.ntp_enabled && cfg.ntp_server) {
            let _ = changed.changed().await;
            continue;
        }
        let iface = crate::dataplane::dhcp_lan::load_network_config().lan_iface;
        // Another time service has the port, or the LAN is not up yet: try again later.
        let sock = match bind_lan(&iface) {
            Ok(s) => s,
            Err(_) => {
                let _ = timeout(Duration::from_secs(60), changed.changed()).await;
                continue;
            }
        };
        app.push_daemon_log(format!("time: answering time requests on {iface}"));
        update(|s| s.serving = true);
        let mut buf = [0u8; 512];
        loop {
            let (len, from) = tokio::select! {
                _ = changed.changed() => break,
                r = sock.recv_from(&mut buf) => match r {
                    Ok(r) => r,
                    Err(_) => break,
                },
            };
            let received = now_ts();
            let st = status();
            let age = st.last_sync.map_or(u64::MAX, |t| crate::auth::now_secs().saturating_sub(t));
            if st.synced && age <= SERVE_MAX_AGE_SECS
                && let Some(p) = answer(&buf[..len], received, &st, age)
            {
                let _ = sock.send_to(&p, from).await;
            }
        }
        update(|s| s.serving = false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1 << 32;

    fn sample(offset: f64, delay: f64) -> Sample {
        Sample {
            server: "a".into(),
            offset,
            delay,
            stratum: 2,
            root_delay: 0.01,
            root_dispersion: 0.005,
            reference: [1, 2, 3, 4],
        }
    }

    fn reply(nonce: u64, at: Ts, left: Ts) -> [u8; 48] {
        let mut p = [0u8; 48];
        p[0] = (4 << 3) | 4;
        p[1] = 2;
        p[24..32].copy_from_slice(&nonce.to_be_bytes());
        p[32..40].copy_from_slice(&at.to_be_bytes());
        p[40..48].copy_from_slice(&left.to_be_bytes());
        p
    }

    #[test]
    fn offset_and_delay_follow_the_standard() {
        // The server's clock is 2 s ahead, 0.25 s each way, 0.5 s at the server.
        let sent = 4_000_000_000 * S;
        let p = reply(7, sent + 2 * S + S / 4, sent + 2 * S + 3 * (S / 4));
        let s = parse_reply(&p, 7, sent, sent + S).unwrap();
        assert!((s.offset - 2.0).abs() < 1e-6 && (s.delay - 0.5).abs() < 1e-6, "{s:?}");
        // Over the roll-over of 2036, and from a clock that starts in 1970.
        let p = reply(7, 5 * S, 5 * S);
        assert!((parse_reply(&p, 7, 0u64.wrapping_sub(S), 0u64.wrapping_sub(S)).unwrap().offset - 6.0).abs() < 1e-6);
        let (then, now) = (NTP_UNIX * S, (NTP_UNIX + 1_798_035_782) * S);
        assert!((parse_reply(&reply(7, now, now), 7, then, then).unwrap().offset - 1_798_035_782.0).abs() < 1.0);
    }

    #[test]
    fn useless_replies_are_refused() {
        let ok = reply(7, 9 * S, 9 * S);
        assert!(parse_reply(&ok, 7, 9 * S, 9 * S).is_ok());
        assert!(parse_reply(&ok, 8, 9 * S, 9 * S).is_err(), "not our question");
        assert!(parse_reply(&ok[..47], 7, 0, 0).is_err());
        for (at, v) in [(0, (4 << 3) | 3u8), (0, 0xC0 | (4 << 3) | 4), (1, 0), (1, 16)] {
            let mut p = ok;
            p[at] = v;
            assert!(parse_reply(&p, 7, 9 * S, 9 * S).is_err(), "byte {at} = {v:#x}");
        }
    }

    #[test]
    fn one_wrong_server_is_outvoted() {
        let good = [sample(0.010, 0.05), sample(0.012, 0.02), sample(3600.0, 0.001)];
        assert_eq!(choose(&good).unwrap().offset, 0.012, "the quicker of the two that agree");
        assert!(choose(&[sample(0.0, 0.01), sample(50.0, 0.01)]).is_err());
        assert!(choose(&[]).is_err());
        assert_eq!(choose(&[sample(5.0, 0.1)]).unwrap().offset, 5.0);
    }

    #[test]
    fn lan_clients_get_a_usable_answer() {
        let st = Status {
            synced: true,
            last_sync: Some(1_798_035_782),
            stratum: Some(2),
            root_delay: 0.03,
            root_dispersion: 0.01,
            reference: [1, 2, 3, 4],
            ..Status::default()
        };
        let q = request(0xABCD);
        let got = now_ts();
        let a = answer(&q, got, &st, 60).unwrap();
        let s = parse_reply(&a, 0xABCD, got, now_ts()).unwrap();
        assert_eq!(s.stratum, 3);
        assert!(s.offset.abs() < 0.1 && (s.root_delay - 0.03).abs() < 0.001);
        // Answers are never answered, so two servers cannot keep each other busy.
        assert!(answer(&a, got, &st, 0).is_none());
        assert!(answer(&q[..40], got, &st, 0).is_none());
    }

    #[tokio::test]
    async fn asks_a_server_and_takes_the_quickest_answer() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            for slow in [true, false] {
                let (_, from) = server.recv_from(&mut buf).await.unwrap();
                let at = now_ts() + 100 * S;
                if slow {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                server.send_to(&reply(be64(&buf, 40), at, at), from).await.unwrap();
            }
        });
        let s = ask(addr, 2).await.unwrap();
        task.await.unwrap();
        assert!((s.offset - 100.0).abs() < 0.03, "{s:?}");
        assert_eq!(s.reference, [127, 0, 0, 1]);
    }

    #[tokio::test]
    async fn sysntpd_is_replaced_once_and_given_back() {
        let sbx = crate::paths::TestSandbox::new("timesync_sysntpd");
        let log = sbx.root.join("calls.log");
        let rc = sbx.root.join("etc/rc.d/S98sysntpd");
        sbx.write_exec(
            SYSNTPD_INIT,
            &format!(
                "#!/bin/sh\necho \"$1\" >> {0}\ncase \"$1\" in disable) rm -f {1};; enable) : > {1};; esac\n",
                log.display(),
                rc.display()
            ),
        );
        sbx.write("/etc/rc.d/S98sysntpd", "");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                assert!(replace_sysntpd().await);
                assert!(!replace_sysntpd().await, "already off");
                assert!(restore_sysntpd().await);
                assert!(!restore_sysntpd().await);
            })
            .await;
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "disable\nstop\nenable\nstart\n");
        assert!(rc.exists());
    }
}
