//! SSH into the gateway, served by the daemon itself.
//!
//! `dropbear` stays installed and enabled: it serves from early boot until
//! the daemon is ready, whenever a setting or key needs something this server
//! does not do, and again as soon as this server stops answering. The last
//! part is the job of a separate process (`cellcored ssh-watchdog`), because
//! a broken daemon cannot be trusted to notice.

mod keys;
mod session;
mod sftp;

use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use russh::{MethodKind, MethodSet, server};
use serde::Serialize;
use tokio::{net::TcpListener, sync::Notify};

use crate::{
    admin::{
        access::{DropbearCfg, load_ssh_config},
        exec::{ExecOpts, KIB, run},
    },
    state::AppState,
};

const DROPBEAR_INIT: &str = "/etc/init.d/dropbear";
const DAEMON: &str = "/usr/sbin/cellcored";
const WATCHDOG_INIT: &str = "/etc/init.d/dropbear-lan-watchdog";
/// Holds the port while this server is supposed to answer on it.
const SERVING_FILE: &str = "/tmp/cellcore/ssh-serving";
const MAX_CONNECTIONS: usize = 32;
const MAX_UNKNOWN: usize = 10;
const MAX_UNKNOWN_PER_HOST: usize = 4;
const LOGIN_GRACE: Duration = Duration::from_secs(30);
/// How long a program may keep running for a client that is gone.
const DRAIN_LIMIT: Duration = Duration::from_secs(900);
const WATCH_INTERVAL: Duration = Duration::from_secs(5);
/// A restart of the daemon takes less than this many checks.
const WATCH_FAILURES: u32 = 4;

static WAKE: Notify = Notify::const_new();
static STOPPING: AtomicBool = AtomicBool::new(false);
static SERVING: AtomicBool = AtomicBool::new(false);
static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static LOGINS: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static WHY_NOT: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// This server answers; otherwise it is `dropbear`'s turn.
    pub serving: bool,
    pub connections: usize,
    pub programs: usize,
    pub logins: u64,
    pub refused: u64,
    pub dropbear_kept_because: Vec<String>,
}

pub fn status() -> Status {
    Status {
        serving: serving(),
        connections: CONNECTIONS.load(Ordering::Relaxed),
        programs: session::open_programs(),
        logins: LOGINS.load(Ordering::Relaxed),
        refused: REFUSED.load(Ordering::Relaxed),
        dropbear_kept_because: WHY_NOT.lock().unwrap_or_else(|e| e.into_inner()).clone(),
    }
}

pub fn serving() -> bool {
    SERVING.load(Ordering::Acquire)
}

/// Not this time: the watchdog looks after `dropbear` alone.
pub fn stand_down() {
    let _ = fs::remove_file(crate::paths::p(SERVING_FILE));
}

/// Settings or keys changed.
pub fn reload() {
    WAKE.notify_one();
}

fn exists(p: &str) -> bool {
    Path::new(&crate::paths::p(p)).exists()
}

/// What keeps `dropbear` in charge. Empty: this server can do the same job.
fn blockers(cfg: &DropbearCfg) -> Vec<String> {
    let mut why = Vec::new();
    if cfg.password_auth {
        why.push("password login is on".to_string());
    }
    if !cfg.interface.trim().is_empty() {
        why.push(format!("SSH is limited to interface {}", cfg.interface.trim()));
    }
    let (entries, bad) = keys::load_authorized();
    why.extend(bad.into_iter().map(|b| format!("authorized_keys {b}")));
    if !entries.iter().any(|e| e.grant.command.is_none()) {
        why.push("no key can open a shell".into());
    }
    if !exists(DROPBEAR_INIT) && exists("/etc/init.d/sshd") {
        why.push("another SSH server is installed".into());
    }
    why
}

fn set_why(v: Vec<String>) {
    let mut w = WHY_NOT.lock().unwrap_or_else(|e| e.into_inner());
    if *w != v && !v.is_empty() {
        eprintln!("cellcored: ssh: dropbear keeps serving SSH: {}", v.join("; "));
    }
    *w = v;
}

async fn init(script: &str, verb: &str) -> bool {
    exists(script) && run(script, &[verb], ExecOpts::new(15, 16 * KIB)).await.is_ok_and(|o| o.ok())
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        while !STOPPING.load(Ordering::Acquire) {
            let cfg = load_ssh_config();
            let why = if cfg.enabled && !cfg.use_dropbear { crate::paths::spawn_blocking({
                let c = cfg.clone();
                move || blockers(&c)
            })
            .await
            .unwrap_or_else(|_| vec!["keys could not be checked".into()]) } else { Vec::new() };
            let free = why.is_empty();
            set_why(why);
            let mut pause = Duration::from_secs(60);
            if cfg.enabled && !cfg.use_dropbear && free {
                match serve(&state, &cfg).await {
                    Ok(()) => pause = Duration::ZERO,
                    Err(e) => {
                        state.push_daemon_log(format!("ssh: {e}; dropbear serves SSH"));
                        set_why(vec![e]);
                        pause = Duration::from_secs(300);
                    }
                }
                if !STOPPING.load(Ordering::Acquire) && load_ssh_config().enabled {
                    init(DROPBEAR_INIT, "start").await;
                }
            }
            if !pause.is_zero() {
                let _ = tokio::time::timeout(pause, WAKE.notified()).await;
            }
        }
    });
}

struct Serving(tokio::task::JoinHandle<()>);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = fs::remove_file(crate::paths::p(SERVING_FILE));
        SERVING.store(false, Ordering::Release);
        self.0.abort();
    }
}

async fn bind(port: u16) -> Result<TcpListener, String> {
    let mut last = String::new();
    // `dropbear` lets go of the port a moment after it was told to stop.
    for _ in 0..30 {
        for addr in [SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)), SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))] {
            let sock = if addr.is_ipv6() { tokio::net::TcpSocket::new_v6() } else { tokio::net::TcpSocket::new_v4() };
            match sock.and_then(|s| {
                s.set_reuseaddr(true)?;
                s.bind(addr)?;
                s.listen(64)
            }) {
                Ok(l) => return Ok(l),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    last = e.to_string();
                    break;
                }
                Err(e) => last = e.to_string(),
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("port {port}: {last}"))
}

/// Serve until settings change or the daemon stops. `Err`: could not.
async fn serve(state: &AppState, cfg: &DropbearCfg) -> Result<(), String> {
    let key = crate::paths::spawn_blocking(keys::load_host_key).await.map_err(|e| e.to_string())??;
    let config = Arc::new(server_config(key, cfg));
    if exists(DROPBEAR_INIT) {
        // No watchdog, no take-over.
        init(WATCHDOG_INIT, "enable").await;
        if !init(WATCHDOG_INIT, "start").await {
            return Err("the SSH watchdog could not be started".into());
        }
        init(DROPBEAR_INIT, "stop").await;
    }
    let listener = bind(cfg.port).await?;
    let log: Arc<dyn Fn(String) + Send + Sync> = {
        let st = state.clone();
        Arc::new(move |l: String| {
            // Machines log in with their one command every few seconds.
            if !l.contains("(one command only)") {
                st.audit.event("ssh", "ssh", l.clone());
            }
            st.push_daemon_log(l);
        })
    };
    let task = Serving(tokio::spawn(accept_loop(listener, config, log)));
    let port = cfg.port;
    if !tokio::task::spawn_blocking(move || answers(port)).await.unwrap_or(false) {
        return Err("the built-in SSH server did not answer its own check".into());
    }
    SERVING.store(true, Ordering::Release);
    crate::state::atomic_write(Path::new(&crate::paths::p(SERVING_FILE)), port.to_string().as_bytes(), 0o600)?;
    state.push_daemon_log(format!("ssh: serving on port {port}"));
    loop {
        // Keys can also be edited by hand.
        let _ = tokio::time::timeout(Duration::from_secs(60), WAKE.notified()).await;
        let now = load_ssh_config();
        if STOPPING.load(Ordering::Acquire) || task.0.is_finished() {
            return Ok(());
        }
        let stays = now.enabled && !now.use_dropbear && now.port == cfg.port && now.max_auth_tries == cfg.max_auth_tries;
        if !stays || !crate::paths::spawn_blocking(move || blockers(&now)).await.unwrap_or_default().is_empty() {
            return Ok(());
        }
    }
}

fn server_config(key: russh::keys::PrivateKey, cfg: &DropbearCfg) -> server::Config {
    server::Config {
        server_id: russh::SshId::Standard("SSH-2.0-CellCore".into()),
        methods: MethodSet::from(&[MethodKind::PublicKey][..]),
        auth_rejection_time: Duration::from_millis(300),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![key],
        window_size: session::WINDOW,
        max_auth_attempts: cfg.max_auth_tries.as_deref().and_then(|m| m.trim().parse().ok()).unwrap_or(10).clamp(1, 20),
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(60)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    }
}

/// Connections that have not logged in, by address.
type Unknown = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// One connection, counted for as long as it exists.
struct Slot {
    unknown: Unknown,
    ip: IpAddr,
    logged_in: bool,
}

impl Slot {
    fn take(unknown: &Unknown, ip: IpAddr) -> Option<Self> {
        let mut u = unknown.lock().unwrap_or_else(|e| e.into_inner());
        // The watchdog must get through whatever strangers do.
        if !ip.is_loopback()
            && (CONNECTIONS.load(Ordering::Relaxed) >= MAX_CONNECTIONS
                || u.values().sum::<usize>() >= MAX_UNKNOWN
                || u.get(&ip).is_some_and(|n| *n >= MAX_UNKNOWN_PER_HOST))
        {
            return None;
        }
        *u.entry(ip).or_default() += 1;
        CONNECTIONS.fetch_add(1, Ordering::Relaxed);
        Some(Self { unknown: Arc::clone(unknown), ip, logged_in: false })
    }

    fn logged_in(&mut self) {
        if std::mem::replace(&mut self.logged_in, true) {
            return;
        }
        let mut u = self.unknown.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = u.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                u.remove(&self.ip);
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.logged_in();
        CONNECTIONS.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn accept_loop(listener: TcpListener, config: Arc<server::Config>, log: Arc<dyn Fn(String) + Send + Sync>) {
    let unknown = Unknown::default();
    let last_refusal = Arc::new(Mutex::new(None::<Instant>));
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let ip = peer.ip().to_canonical();
        let Some(mut slot) = Slot::take(&unknown, ip) else {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let (config, log, last_refusal) = (Arc::clone(&config), Arc::clone(&log), Arc::clone(&last_refusal));
        tokio::spawn(async move {
            let authed = Arc::new(AtomicBool::new(false));
            let local = tcp.local_addr().unwrap_or(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
            let conn = session::Conn::new(peer, local, Arc::clone(&authed), Arc::clone(&log));
            let work = async {
                // Dropping the session future closes the connection.
                if let Ok((_, s)) = server::start_stream(config, tcp, conn).await {
                    let _ = s.await;
                }
            };
            let entry = async {
                let start = Instant::now();
                while !authed.load(Ordering::Acquire) {
                    if start.elapsed() > LOGIN_GRACE {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                slot.logged_in();
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = work => {}
                () = entry => {}
            }
            if !authed.load(Ordering::Acquire) {
                REFUSED.fetch_add(u64::from(!ip.is_loopback()), Ordering::Relaxed);
                let mut last = last_refusal.lock().unwrap_or_else(|e| e.into_inner());
                if !ip.is_loopback() && last.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
                    *last = Some(Instant::now());
                    log(format!("ssh: {ip} connected but did not log in"));
                }
            }
        });
    }
}

/// The daemon is stopping: no new connections; sessions end with the process.
pub async fn stop(give_back: bool) {
    STOPPING.store(true, Ordering::Release);
    WAKE.notify_one();
    for _ in 0..20 {
        if !serving() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if give_back && load_ssh_config().enabled {
        init(DROPBEAR_INIT, "start").await;
    }
}

/// Very last act: leave a reader behind for programs started over SSH, so
/// that an upgrade does not die with the connection it was started from.
pub fn leave_running() {
    let fds = session::take_running();
    if !fds.is_empty()
        && let Err(e) = spawn_drain(&fds)
    {
        eprintln!("cellcored: ssh: running programs lose their output: {e}");
    }
}

fn spawn_drain(fds: &[OwnedFd]) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    let raw: Vec<i32> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    #[cfg(not(test))]
    let exe = "/proc/self/exe";
    #[cfg(test)]
    let exe = std::env::var("CELLCORE_BIN").unwrap_or_default();
    let mut c = std::process::Command::new(exe);
    c.arg("ssh-drain").args(raw.iter().map(ToString::to_string));
    c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    // SAFETY: async-signal-safe calls only.
    unsafe {
        c.pre_exec(move || {
            libc::setsid();
            for fd in &raw {
                libc::fcntl(*fd, libc::F_SETFD, 0);
            }
            Ok(())
        });
    }
    c.spawn().map(drop)
}

/// `cellcored ssh-drain <fd>...`: read and forget until everything closed.
pub fn run_drain(args: &[String]) -> i32 {
    let mut fds: Vec<libc::pollfd> = args
        .iter()
        .filter_map(|a| a.parse::<i32>().ok())
        .filter(|f| *f > 2)
        .map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 })
        .collect();
    let end = Instant::now() + DRAIN_LIMIT;
    let mut buf = [0u8; 16 * 1024];
    while !fds.is_empty() && Instant::now() < end {
        // SAFETY: a live array of pollfd, and reads into a live buffer.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 5_000) } <= 0 {
            continue;
        }
        fds.retain(|f| {
            f.revents == 0 || {
                let n = unsafe { libc::read(f.fd, buf.as_mut_ptr().cast(), buf.len()) };
                let again = n < 0
                    && matches!(std::io::Error::last_os_error().kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted);
                if n <= 0 && !again {
                    unsafe { libc::close(f.fd) };
                }
                n > 0 || again
            }
        });
    }
    0
}

/// Does an SSH server introduce itself on this machine's `port`?
fn answers(port: u16) -> bool {
    let t = Duration::from_secs(3);
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), t) else {
        return false;
    };
    let _ = (s.set_read_timeout(Some(t)), s.set_write_timeout(Some(t)));
    let mut b = [0u8; 4];
    let ok = s.write_all(b"SSH-2.0-check\r\n").is_ok() && s.read_exact(&mut b).is_ok() && &b == b"SSH-";
    let _ = s.shutdown(std::net::Shutdown::Both);
    ok
}

/// One look by the watchdog. `true`: somebody answers, or nobody should.
fn watch_once() -> bool {
    let cfg = load_ssh_config();
    if !cfg.enabled || !exists(DROPBEAR_INIT) {
        return true;
    }
    match fs::read_to_string(crate::paths::p(SERVING_FILE)).ok().and_then(|s| s.trim().parse().ok()) {
        Some(port) => answers(port),
        // `dropbear`'s turn: it logs every connection, so only look.
        None => crate::hardening::probe_tcp_port_listener(cfg.port).is_none_or(|(l, _)| l),
    }
}

/// Notices that an upgrade replaced the program this process runs from.
struct Replaced {
    path: std::path::PathBuf,
    started_as: Option<(u64, u64, i64)>,
    last: Option<(u64, u64, i64)>,
}

impl Replaced {
    fn new(path: std::path::PathBuf) -> Self {
        let now = Self::look(&path);
        Self { path, started_as: now, last: now }
    }

    fn look(path: &Path) -> Option<(u64, u64, i64)> {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).ok().filter(|m| m.len() > 0).map(|m| (m.ino(), m.len(), m.mtime()))
    }

    /// A new file, and no longer being written. A missing one does not count:
    /// then this process is the only one left to look after SSH.
    fn check(&mut self) -> bool {
        let now = Self::look(&self.path);
        now.is_some() && now != self.started_as && std::mem::replace(&mut self.last, now) == now
    }
}

/// `cellcored ssh-watchdog`: small, no runtime, nothing shared with the daemon.
pub fn run_watchdog() -> i32 {
    let mut failures = 0;
    let mut replaced = Replaced::new(crate::paths::p(DAEMON).into());
    loop {
        std::thread::sleep(WATCH_INTERVAL);
        // procd starts the new one; the old would keep its flash space in use.
        if failures == 0 && replaced.check() {
            return 0;
        }
        if watch_once() {
            failures = 0;
            continue;
        }
        failures += 1;
        if failures >= WATCH_FAILURES {
            eprintln!("cellcored: ssh: nothing answers SSH; starting dropbear");
            let _ = fs::remove_file(crate::paths::p(SERVING_FILE));
            let _ = std::process::Command::new(crate::paths::p(DROPBEAR_INIT)).arg("start").status();
            failures = 0;
        }
    }
}

#[cfg(test)]
mod tests;
