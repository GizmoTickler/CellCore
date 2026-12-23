//! VPN management: Cloudflare WARP (consumer Free / WARP+ through `wgcf`,
//! Zero Trust through the client registration API) as a native OpenWrt
//! `proto wireguard` interface with backup-WAN-safe policy routing, and a
//! full Tailscale manager for the `tailscale-tiny` package.
//!
//! Ground rules (same as `admin/`): argv-only exec with timeouts, validated
//! inputs, uci with revert-on-error, one mutation lock, typed confirmations
//! (HTTP 428) for anything that can cut the owner off or move Route10's
//! failover traffic, crash-safe 0600 writes for secrets, and every secret
//! write-only: no GET returns a key, token, license or auth key.

pub mod parse;
pub mod policy;
pub mod teams;
pub mod validate;
pub mod wg_netlink;
pub mod wireguard;

pub(crate) mod cloudflared;
mod pkg;
pub(crate) mod tailscale;
mod warp;

pub use tailscale::exit_node_in_use as tailscale_exit_node_in_use;
pub use warp::connection as warp_connection;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::{
        Mutex, OnceLock, RwLock,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    body::Bytes,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};

use crate::{http::HttpCtx, state::AppState};

/// The first of a server's addresses this gateway has a route to, else simply the first. A
/// connection often has only one of IPv4 and IPv6, and DNS names both. `fwmark` is the tunnel's
/// own mark, so that the route looked at is the one outside the tunnel.
pub(crate) fn first_reachable(addrs: impl Iterator<Item = SocketAddr>, fwmark: u32) -> Option<SocketAddr> {
    let mut addrs: Vec<SocketAddr> = addrs.collect();
    // In passthrough an IPv4 route is there, but no answer finds its way back to the gateway.
    addrs.sort_by_key(|a| crate::dataplane::passthrough() && a.is_ipv4());
    addrs.iter().copied().find(|a| has_route(*a, fwmark)).or_else(|| addrs.first().copied())
}

/// Connecting a UDP socket sends nothing; it only looks the route up.
fn has_route(to: SocketAddr, fwmark: u32) -> bool {
    let any: IpAddr = if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let Ok(sock) = UdpSocket::bind((any, 0)) else {
        return false;
    };
    if fwmark != 0 {
        let mark = fwmark as libc::c_int;
        // SAFETY: `sock` is open and `mark` outlives the call. A failure leaves the plain route.
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mark as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    sock.connect(to).is_ok()
}

pub(crate) fn parse_optional_json<T: serde::de::DeserializeOwned + Default>(
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<T, Box<Response>> {
    if body.is_empty() {
        return Ok(T::default());
    }
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mime = ct.split(';').next().unwrap_or("").trim();
    if !mime.eq_ignore_ascii_case("application/json")
        && !mime.to_ascii_lowercase().ends_with("+json")
    {
        return Err(Box::new(
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(serde_json::json!({
                    "status": "error",
                    "error": "Content-Type must be application/json",
                })),
            )
                .into_response(),
        ));
    }
    serde_json::from_slice::<T>(body)
        .map_err(|e| Box::new(crate::admin::bad(format!("Invalid JSON body: {e}"))))
}

pub use policy::{BYPASS_MARK, Mode};
pub use tailscale::cached_pulse as cached_tailscale_pulse;

/// `/api/v1/vpn/...`; merged into the protected router in `http.rs`.
/// (Kept above every test-only item: the route-enumeration test scans
/// this file's non-test prefix.)
pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/vpn/warp", get(warp::get_warp))
        .route("/api/v1/vpn/warp/account", get(warp::get_account))
        .route("/api/v1/vpn/warp/register", post(warp::post_register))
        .route("/api/v1/vpn/warp/license", post(warp::post_license))
        .route("/api/v1/vpn/warp/teams", post(warp::post_teams))
        .route("/api/v1/vpn/warp/install", post(warp::post_install))
        .route("/api/v1/vpn/warp/connection", post(warp::post_connection))
        .route("/api/v1/vpn/warp/policy", post(warp::post_policy))
        .route("/api/v1/vpn/warp/remove", post(warp::post_remove))
        .route("/api/v1/vpn/tailscale", get(tailscale::get_tailscale))
        .route("/api/v1/vpn/tailscale/service", post(tailscale::post_service))
        .route("/api/v1/vpn/tailscale/login", post(tailscale::post_login))
        .route("/api/v1/vpn/tailscale/logout", post(tailscale::post_logout))
        .route("/api/v1/vpn/tailscale/settings", post(tailscale::post_settings))
        .route("/api/v1/vpn/cloudflared", get(cloudflared::get_cloudflared))
        .route("/api/v1/vpn/cloudflared/config", post(cloudflared::post_config))
        .route("/api/v1/vpn/cloudflared/service", post(cloudflared::post_service))
        .route("/api/v1/vpn/cloudflared/install", post(cloudflared::post_install))
        .route("/api/v1/vpn/cloudflared/remove", post(cloudflared::post_remove))
        .route("/api/v1/vpn/packages", get(pkg::get_packages).post(pkg::post_package))
        .merge(wireguard::routes())
}

/// Filesystem roots. Overridable in tests only.
#[derive(Debug, Clone)]
pub struct Paths {
    /// Persistent state (0700 dir, 0600 files): wgcf account, profile, warp.json.
    pub state: PathBuf,
    /// Volatile job files and logs.
    pub run: PathBuf,
    pub sys_net: PathBuf,
    pub sys_module: PathBuf,
    pub proc_sys: PathBuf,
    /// Where programs are looked up for "is it installed" checks.
    pub bin_dirs: Vec<PathBuf>,
    /// opkg configuration, read before any package install.
    pub opkg_conf: PathBuf,
    pub custom_feeds: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            state: PathBuf::from("/etc/cellcore/vpn"),
            run: PathBuf::from("/tmp/cellcore/vpn"),
            sys_net: PathBuf::from("/sys/class/net"),
            sys_module: PathBuf::from("/sys/module"),
            proc_sys: PathBuf::from("/proc/sys"),
            bin_dirs: ["/usr/bin", "/usr/sbin", "/bin", "/sbin"].iter().map(PathBuf::from).collect(),
            opkg_conf: PathBuf::from(crate::ota::OPKG_CONF),
            custom_feeds: PathBuf::from(crate::ota::CUSTOM_FEEDS),
        }
    }
}

static PATHS: RwLock<Option<Paths>> = RwLock::new(None);

pub fn paths() -> Paths {
    PATHS.read().ok().and_then(|g| g.clone()).unwrap_or_default()
}

/// Resolve `/etc/cellcore/<file>`, honoring `vpn::set_paths` in tests when active,
/// otherwise falling back to `crate::paths::p("/etc/cellcore/<file>")`.
pub(super) fn etc_cellcore_path(file: &str) -> String {
    if let Ok(g) = PATHS.read()
        && let Some(ref p) = *g
        && let Some(parent) = p.state.parent()
    {
        return parent.join("etc_cellcore").join(file).display().to_string();
    }
    crate::paths::p(&format!("/etc/cellcore/{file}"))
}

#[cfg(test)]
pub fn set_paths(p: Option<Paths>) {
    if let Ok(mut g) = PATHS.write() {
        *g = p;
    }
    if let Ok(mut g) = warp_state_cache().write() {
        *g = None;
    }
}

/// Is `prog` installed (by file, not by running it)?
pub fn have(prog: &str) -> bool {
    if prog.starts_with('/') {
        #[cfg(test)]
        if let Some(d) = crate::admin::exec::BIN_OVERRIDE.read().ok().and_then(|g| g.clone()) {
            return d.join(crate::admin::exec::mock_name(prog)).is_file();
        }
        return Path::new(prog).is_file();
    }
    paths().bin_dirs.iter().any(|d| d.join(prog).is_file())
}

/// WireGuard interface / device name.
pub const WG_IF: &str = "warp";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WarpKind {
    /// Free or WARP+ through wgcf.
    Consumer,
    /// Cloudflare Zero Trust device.
    Teams,
}

/// `warp.json` (0600). Holds the Zero Trust secrets too.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct WarpState {
    pub kind: Option<WarpKind>,
    pub policy: Mode,
    pub policy_changed_at: u64,
    pub installed: bool,
    pub autostart: bool,
    pub mtu: u16,
    pub keepalive: u16,
    /// `host:port` override for the peer endpoint.
    pub endpoint: Option<String>,
    pub pref: u32,
    pub table: u32,
    pub lan_dev: String,
    pub teams: Option<teams::TeamsDevice>,
    /// Zero Trust WireGuard private key (secret).
    pub teams_private_key: String,
}

impl Default for WarpState {
    fn default() -> Self {
        Self {
            kind: None,
            policy: Mode::Off,
            policy_changed_at: 0,
            installed: false,
            autostart: true,
            mtu: 1280,
            keepalive: 25,
            endpoint: None,
            pref: policy::DEFAULT_PREF,
            table: policy::DEFAULT_TABLE,
            lan_dev: "br-lan".into(),
            teams: None,
            teams_private_key: String::new(),
        }
    }
}

impl WarpState {
    pub fn plan(&self) -> policy::Plan {
        policy::Plan { mode: self.policy, pref: self.pref, table: self.table, lan_dev: self.lan_dev.clone() }
    }
}

static WARP_STATE_CACHE: OnceLock<RwLock<Option<(PathBuf, WarpState)>>> = OnceLock::new();

fn warp_state_cache() -> &'static RwLock<Option<(PathBuf, WarpState)>> {
    WARP_STATE_CACHE.get_or_init(|| RwLock::new(None))
}

pub fn state_file() -> PathBuf {
    paths().state.join("warp.json")
}

pub fn load_state() -> WarpState {
    let p = state_file();
    if let Ok(g) = warp_state_cache().read()
        && let Some((cached_path, cached_state)) = g.as_ref()
        && *cached_path == p
    {
        return cached_state.clone();
    }
    let st: WarpState = std::fs::read(&p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    MODE.store(mode_code(st.policy), Ordering::Relaxed);
    if let Ok(mut g) = warp_state_cache().write() {
        *g = Some((p, st.clone()));
    }
    st
}

pub fn save_state(st: &WarpState) -> Result<(), String> {
    ensure_state_dir()?;
    let p = state_file();
    let json = serde_json::to_vec_pretty(st).map_err(|e| e.to_string())?;
    crate::state::atomic_write(&p, &json, 0o600)?;
    MODE.store(mode_code(st.policy), Ordering::Relaxed);
    if let Ok(mut g) = warp_state_cache().write() {
        *g = Some((p, st.clone()));
    }
    Ok(())
}

pub fn ensure_state_dir() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let d = paths().state;
    std::fs::create_dir_all(&d).map_err(|e| format!("create {}: {e}", d.display()))?;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}

/// Write a secret file 0600 (crash-safe).
pub fn write_secret(path: &Path, data: &[u8]) -> Result<(), String> {
    crate::state::atomic_write(path, data, 0o600)
}

/// Force a file wgcf wrote to 0600.
pub fn chmod_600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

/// Replace every occurrence of each secret in tool output before it is
/// returned or logged.
pub fn redact(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for s in secrets.iter().filter(|s| s.len() >= 6) {
        out = out.replace(*s, "<redacted>");
    }
    out
}

/// Tunnels that are set up, with the packet size each was given.
pub fn tunnel_mtus() -> Vec<(String, u16)> {
    let mut out: Vec<(String, u16)> =
        wireguard::load_store().tunnels.into_iter().filter(|t| t.enabled).map(|t| (t.id, t.mtu)).collect();
    let warp = load_state();
    if warp.installed {
        out.push((WG_IF.into(), warp.mtu));
    }
    if tailscale::installed() {
        out.push(("tailscale0".into(), 1280));
    }
    out
}

// ── policy mode cache for other modules ────────────────────────────────────

static MODE: AtomicU8 = AtomicU8::new(0);

fn mode_code(m: Mode) -> u8 {
    match m {
        Mode::Off => 0,
        Mode::Modem => 1,
        Mode::Lan => 2,
    }
}

pub fn current_mode() -> Mode {
    match MODE.load(Ordering::Relaxed) {
        1 => Mode::Modem,
        2 => Mode::Lan,
        _ => Mode::Off,
    }
}

/// Mark for sockets that must measure the cellular path (LinkWatch /
/// latency ICMP) while WARP steers modem traffic. `None` when WARP steering
/// is off, so nothing changes for anyone not using WARP.
pub fn bypass_mark() -> Option<u32> {
    (current_mode() != Mode::Off).then_some(BYPASS_MARK)
}

/// Cellular device to bind tools that cannot set a mark (e.g. curl for the
/// public IP, native speedtest sockets) while WARP steering is on.
pub fn bypass_iface() -> Option<String> {
    if current_mode() == Mode::Off {
        return None;
    }
    let dev = crate::ipc::detect_first_up_rmnet();
    (dev != "none").then_some(dev)
}

// ── runtime (monitor) ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Runtime {
    pub usable: bool,
    pub route_installed: bool,
    pub device_present: bool,
    pub handshake_age: Option<u64>,
    pub last_transition: u64,
    pub failbacks: u64,
    pub last_error: Option<String>,
}

pub static RUNTIME: Mutex<Runtime> = Mutex::new(Runtime {
    usable: false,
    route_installed: false,
    device_present: false,
    handshake_age: None,
    last_transition: 0,
    failbacks: 0,
    last_error: None,
});

pub fn runtime() -> Runtime {
    crate::obs::lock(&RUNTIME).clone()
}

/// Seconds between monitor ticks.
pub const TICK_SECS: u64 = 5;

/// Boot reconcile and the fail-back monitor. Called once from `main`.
pub fn start(state: &AppState) {
    let st = load_state();
    MODE.store(mode_code(st.policy), Ordering::Relaxed);
    let app = state.clone();
    let cf_app = state.clone();
    tokio::spawn(async move {
        // A tunnel set up by an older build runs as root: move it to its own account.
        match cloudflared::upgrade_init_script_privileges().await {
            Ok(true) => cf_app.push_daemon_log("vpn: cloudflared init script rewritten to run the tunnel as the unprivileged cloudflared user".to_string()),
            Ok(false) => {}
            Err(e) => cf_app.push_daemon_log(format!("vpn: could not rewrite the cloudflared init script: {e}")),
        }
    });
    tokio::spawn(async move {
        if let Err(e) = warp::reconcile_rules(&load_state()).await {
            app.push_daemon_log(format!("vpn: boot rule reconcile failed: {e}"));
        }
        let mut n: u64 = 0;
        let mut boot_done = false;
        loop {
            if !boot_done && n.is_multiple_of(3) {
                boot_done = warp::connect_at_boot().await;
            }
            warp::tick(crate::auth::now_secs()).await;
            n = n.wrapping_add(1);
            // Rules are re-asserted every minute (another tool may flush them).
            if n.is_multiple_of(12)
                && current_mode() != Mode::Off
                && let Err(e) = warp::reconcile_rules(&load_state()).await
            {
                crate::obs::lock(&RUNTIME).last_error = Some(e);
            }
            tokio::time::sleep(Duration::from_secs(TICK_SECS)).await;
        }
    });
}

#[cfg(test)]
mod tests;
