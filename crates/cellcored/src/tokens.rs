//! Long-lived API tokens for automation, in two types.
//!
//! Format: `qmt_<16 hex id>_<64 hex secret>` (85 chars). The `qmt_` prefix and
//! the `_` separators make a token impossible to confuse with a session token
//! (32..64 plain hex), so the auth middleware picks exactly one path.
//! Only `sha256(token)` is stored; the plaintext is returned once on creation.
//!
//! Both types are default-deny: a route a token may use is listed here, and
//! a route nobody classified is refused (and fails the route-scan test).
//!
//! * `read` (monitoring): only the GET routes in [`READ_ALLOW`] — status,
//!   telemetry, metrics. No identifiers, no household inventory (LAN
//!   clients, DHCP leases), no logs, no secrets, no mutations, no WebSocket.
//! * `rw` (operations): every GET a session can make except the
//!   session-only ones, plus the mutations in [`RW_MUTATE`] — radio,
//!   network, firewall, services, reboot, VPN service start/stop, the AT console for
//!   non-dangerous lines. Typed confirmations and the failover gate's
//!   `force:true` apply exactly as for a browser.
//!
//! Everything that controls credentials or runs code as root stays with an
//! interactive login session for every token ([`SESSION_ONLY`] and
//! [`SESSION_ONLY_MUTATE`]): the root password, token management, SSH
//! access, crontab, rc.local, package feeds/installs, firmware and OTA
//! installs, the /etc backup archive and its restore, the IMEI edit (a
//! password prompt), hardening, and Tailscale login/settings (Tailscale
//! SSH). A leaked token therefore cannot turn into root or outlive its
//! revocation.
//!
//! Tokens stored by earlier builds with `scopes` are migrated on load, failing
//! closed: any recognised legacy scope becomes `read`. Read-write access is
//! never granted by migration; the owner issues an `rw` token deliberately.

use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::http::Method;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::auth::{constant_time_eq, now_secs};

pub const TOKENS_PATH: &str = "/etc/cellcore/api_tokens.json";
pub const TOKEN_USAGE_TMP_PATH: &str = "/tmp/cellcore/token_usage.json";
pub const TOKEN_PREFIX: &str = "qmt_";
const ID_HEX: usize = 16;
const SECRET_HEX: usize = 64;
pub const TOKEN_LEN: usize = TOKEN_PREFIX.len() + ID_HEX + 1 + SECRET_HEX;
pub const MAX_TOKENS: usize = 16;
pub const MAX_NAME_LEN: usize = 40;
pub const MAX_EXPIRY_DAYS: u32 = 3650;
/// Default expiry applied to new `rw` tokens when the caller omits expiry.
pub const DEFAULT_RW_EXPIRY_DAYS: u32 = 90;
pub const MAX_FAILURE_PEERS: usize = 256;
const FAIL_WINDOW_SECS: u64 = 60;
const FAIL_MAX: u32 = 10;
/// last-used is flushed to volatile tmpfs at most every 5 minutes (never `/etc` on normal reads).
const LAST_USED_TMP_PERSIST_SECS: u64 = 300;

/// Browser-session-only for every token type and every method (the route
/// itself or anything below it). Checked before anything else and never
/// relaxed by the type rules below.
pub const SESSION_ONLY: &[&str] = &[
    "/api/v1/auth/totp",
    "/api/v1/system/password",
    "/api/v1/security/tokens",
    // root SSH: dropbear settings and authorized keys
    "/api/v1/admin/access",
];

/// Routes whose mutations are session-only (their GET, where one exists, is
/// classified by the read lists like any other). Each of these runs code as
/// root, installs software, or handles the root password.
pub const SESSION_ONLY_MUTATE: &[&str] = &[
    "/api/v1/auth/logout",
    "/api/v1/modem/imei",
    "/api/v1/system/ota",
    "/api/v1/system/ota/bundle",
    "/api/v1/system/firmware-ab/upload",
    "/api/v1/system/firmware-ab/staged",
    "/api/v1/system/firmware-ab/inspect",
    "/api/v1/system/firmware-ab/flash",
    "/api/v1/system/firmware-ab/switch",
    "/api/v1/system/firmware-ab/confirm",
    // the first-run guide belongs to the owner at the browser
    "/api/v1/system/setup/complete",
    "/api/v1/security/harden",
    "/api/v1/vpn/packages",
    "/api/v1/vpn/warp/install",
    "/api/v1/vpn/cloudflared/install",
    // Tailscale SSH can be switched on here, and login picks the tailnet
    "/api/v1/vpn/tailscale/login",
    "/api/v1/vpn/tailscale/settings",
    // Remote-access enrolment: these pick whose tunnel or Zero Trust
    // organisation the gateway joins. Access granted this way survives the
    // revocation of the token that set it up, so a token may not do it.
    "/api/v1/vpn/cloudflared/config",
    "/api/v1/vpn/warp/register",
    "/api/v1/vpn/warp/license",
    "/api/v1/vpn/warp/teams",
    // where WARP carries traffic (modem only, or the whole LAN)
    "/api/v1/vpn/warp/policy",
    // Generic WireGuard tunnel peer/key enrollment and lifecycle
    "/api/v1/vpn/wireguard",
    "/api/v1/vpn/wireguard/{id}/toggle",
    "/api/v1/vpn/wireguard/{id}",
];

/// The WebSocket authenticates with the session cookie and is re-validated
/// against the session store; it is not offered to tokens.
const NO_TOKEN_TRANSPORT: &[&str] = &["/api/v1/ws"];

/// Every mutation an `rw` token may make (matched route templates).
pub const RW_MUTATE: &[&str] = &[
    "/api/v1/modem/refresh",
    "/api/v1/modem/at",
    "/api/v1/cellular/profiles",
    "/api/v1/cellular/profiles/pause",
    "/api/v1/cellular/mbn",
    "/api/v1/cellular/bands",
    "/api/v1/cellular/mode",
    "/api/v1/cellular/cell-lock",
    "/api/v1/cellular/revert/confirm",
    "/api/v1/cellular/revert/cancel",
    "/api/v1/cellular/scan",
    "/api/v1/cellular/align",
    "/api/v1/cellular/tower-finder",
    "/api/v1/cellular/tower-finder/lookup",
    "/api/v1/cellular/tuning",
    "/api/v1/cellular/esim/download",
    "/api/v1/cellular/esim/enable",
    "/api/v1/cellular/esim/disable",
    "/api/v1/cellular/esim/nickname",
    "/api/v1/cellular/esim/notifications",
    "/api/v1/cellular/esim/profiles/{iccid}",
    "/api/v1/cellular/gnss",
    "/api/v1/cellular/ussd",
    "/api/v1/network/lan",
    "/api/v1/network/data-usage",
    "/api/v1/network/data-usage/alerts",
    "/api/v1/diagnostics/linkwatch",
    "/api/v1/diagnostics/quecwatch",
    "/api/v1/diagnostics/latency",
    "/api/v1/speedtest/start",
    "/api/v1/speedtest/stop",
    "/api/v1/speedtest/history",
    "/api/v1/sms",
    "/api/v1/system/usb-gadget",
    "/api/v1/system/reconcile",
    "/api/v1/system/maintenance",
    "/api/v1/system/reboot",
    "/api/v1/system/safe-mode/exit",
    "/api/v1/system/settings",
    "/api/v1/system/acme",
    "/api/v1/system/acme/issue",
    "/api/v1/system/config-backup/preview",
    "/api/v1/system/config-backup/apply",
    "/api/v1/failover/config",
    "/api/v1/failover/role",
    "/api/v1/failover/recovery",
    "/api/v1/notify",
    "/api/v1/notify/test",
    "/api/v1/dataplane/config",
    "/api/v1/dataplane/profiles",
    "/api/v1/dataplane/profiles/{index}",
    "/api/v1/dataplane/reconnect",
    "/api/v1/dataplane/rrc-wake",
    "/api/v1/dataplane/shaper",
    "/api/v1/dataplane/clat",
    "/api/v1/dataplane/slices",
    "/api/v1/dataplane/slices/{id}",
    "/api/v1/dataplane/firewall",
    "/api/v1/dataplane/firewall/port-forwards",
    "/api/v1/dataplane/firewall/port-forwards/{id}",
    "/api/v1/dataplane/firewall/rules",
    "/api/v1/dataplane/firewall/rules/{id}",
    "/api/v1/dataplane/firewall/confirm",
    "/api/v1/dataplane/firewall/revert",
    "/api/v1/dataplane/lan",
    "/api/v1/dataplane/lan/static-routes",
    "/api/v1/dataplane/lan/static-routes/{id}",
    "/api/v1/dataplane/lan/reservations",
    "/api/v1/dataplane/lan/reservations/{id}",
    "/api/v1/dataplane/lan/leases/promote",
    "/api/v1/dataplane/lan/ippt/reset-mac",
    "/api/v1/admin/system",
    "/api/v1/admin/processes/signal",
    "/api/v1/admin/network/interfaces/action",
    "/api/v1/admin/network/static-route",
    "/api/v1/admin/diag/run",
    "/api/v1/admin/diag/jobs/{id}",
    "/api/v1/vpn/warp/connection",
    "/api/v1/vpn/warp/remove",
    "/api/v1/vpn/tailscale/service",
    "/api/v1/vpn/tailscale/logout",
    "/api/v1/vpn/cloudflared/service",
    "/api/v1/vpn/cloudflared/remove",
];

pub const REPORTER_ONLY_MUTATE: &[&str] = &["/api/v1/assurance/observations"];

/// Every GET a `read` token may make: status and telemetry for monitoring
/// (Prometheus `/api/v1/metrics`, bootstrap, failover, cellular, dataplane
/// and VPN status). Shared payloads are redacted for read tokens by their
/// handlers: bootstrap masks the phone number, network/lan omits the LAN
/// client list and the Tailscale login link, cellular/capabilities masks the
/// IMEI, and tower-finder omits everything that gives away where the gateway is.
pub const READ_ALLOW: &[&str] = &[
    "/api/v1/metrics",
    "/api/v1/assurance",
    "/api/v1/assurance/incidents",
    "/api/v1/assurance/router",
    "/api/v1/bootstrap",
    "/api/v1/overview/pulse",
    "/api/v1/failover",
    "/api/v1/cellular/capabilities",
    "/api/v1/cellular/bands",
    "/api/v1/cellular/mode",
    "/api/v1/cellular/cell-lock",
    "/api/v1/cellular/revert",
    "/api/v1/cellular/scan",
    "/api/v1/cellular/align",
    "/api/v1/cellular/tower-finder",
    "/api/v1/cellular/tuning",
    "/api/v1/cellular/dsp",
    "/api/v1/network/lan",
    "/api/v1/network/data-usage",
    "/api/v1/network/data-usage/cycle",
    "/api/v1/diagnostics/health",
    "/api/v1/diagnostics/linkwatch",
    "/api/v1/diagnostics/quecwatch",
    "/api/v1/diagnostics/latency",
    "/api/v1/speedtest/servers",
    "/api/v1/speedtest/history",
    "/api/v1/system/internals",
    "/api/v1/system/safe-mode",
    "/api/v1/system/firmware-ab",
    "/api/v1/system/firmware-ab/staged",
    "/api/v1/system/settings",
    "/api/v1/system/usb-gadget",
    "/api/v1/modem/at/classify",
    "/api/v1/dataplane/status",
    "/api/v1/dataplane/phy-capacity",
    "/api/v1/dataplane/phy-capacity/stream",
    "/api/v1/dataplane/shaper",
    "/api/v1/dataplane/clat",
    "/api/v1/dataplane/slices",
    "/api/v1/vpn/warp",
    "/api/v1/vpn/warp/account",
    "/api/v1/vpn/wireguard",
    "/api/v1/vpn/tailscale",
    "/api/v1/vpn/cloudflared",
    "/api/v1/vpn/packages",
    "/api/v1/admin/system",
    "/api/v1/admin/system/timezones",
    "/api/v1/admin/network/interfaces",
    "/api/v1/admin/network/routes",
    "/api/v1/admin/network/static-routes",
];

/// GETs deliberately closed to `read` tokens: secrets, identifiers, logs,
/// household inventory, other callers' job output. Listed (not just absent
/// from [`READ_ALLOW`]) so the route-scan test can tell "decided" from
/// "forgotten".
pub const READ_DENY: &[&str] = &[
    "/api/v1/audit",
    "/api/v1/modem/secrets",
    "/api/v1/admin/processes",
    "/api/v1/admin/network/connections",
    "/api/v1/admin/network/neighbours",
    "/api/v1/admin/diag/jobs/{id}",
    "/api/v1/dataplane/profiles",
    "/api/v1/dataplane/firewall",
    "/api/v1/dataplane/lan",
    "/api/v1/sms",
    "/api/v1/events",
    "/api/v1/notify",
    "/api/v1/system/ota",
    "/api/v1/system/logs",
    "/api/v1/system/maintenance",
    "/api/v1/system/acme",
    "/api/v1/system/config-backup/export",
    "/api/v1/cellular/profiles",
    "/api/v1/cellular/esim",
    "/api/v1/cellular/gnss",
    "/api/v1/cellular/ussd",
    "/api/v1/security/audit",
    "/api/v1/diagnostics/snapshot",
];

pub fn is_session_only(route: &str) -> bool {
    SESSION_ONLY
        .iter()
        .any(|p| route == *p || route.strip_prefix(p).is_some_and(|rest| rest.starts_with('/')))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenKind {
    /// Monitoring: the GETs in [`READ_ALLOW`], nothing else.
    Read,
    /// Operations: reads plus the mutations in [`RW_MUTATE`].
    Rw,
    /// Paired downstream router observer: may only read `/api/v1/assurance/router`
    /// and post `/api/v1/assurance/observations`.
    Reporter,
}

impl TokenKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TokenKind::Read => "read",
            TokenKind::Rw => "rw",
            TokenKind::Reporter => "reporter",
        }
    }
}

/// Whether a token of `kind` may call `method route` (route = matched template).
/// Default deny: an unlisted route is refused for every token type.
pub fn token_may_access(kind: TokenKind, method: &Method, route: &str, _query: Option<&str>) -> Result<(), &'static str> {
    if is_session_only(route) {
        return Err("This route requires an interactive login session (credentials and root access are not available to API tokens)");
    }
    if NO_TOKEN_TRANSPORT.contains(&route) {
        return Err("The WebSocket needs a login session; poll the REST API instead");
    }
    let reading = *method == Method::GET || *method == Method::HEAD;
    match kind {
        TokenKind::Rw => {
            if reading || RW_MUTATE.contains(&route) {
                Ok(())
            } else if REPORTER_ONLY_MUTATE.contains(&route) {
                Err("Downstream assurance observations require a paired reporter token")
            } else if SESSION_ONLY_MUTATE.contains(&route) {
                Err("This change requires an interactive login session (it controls credentials or runs code as root)")
            } else {
                Err("This route is not available to API tokens")
            }
        }
        TokenKind::Read => {
            if !reading {
                return Err("Read-only token: changes need a read-write token");
            }
            if READ_DENY.contains(&route) {
                return Err("Read-only tokens can read status and telemetry only (no secrets, identifiers, logs or client lists)");
            }
            if !READ_ALLOW.contains(&route) {
                return Err("This route is not available to read-only tokens");
            }
            Ok(())
        }
        TokenKind::Reporter => {
            if (reading && route == "/api/v1/assurance/router")
                || (*method == Method::POST && REPORTER_ONLY_MUTATE.contains(&route))
            {
                Ok(())
            } else {
                Err("Reporter tokens may only read /api/v1/assurance/router and post /api/v1/assurance/observations")
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TokenRecord {
    pub id: String,
    pub name: String,
    /// hex(sha256(full token))
    pub hash: String,
    pub kind: TokenKind,
    pub created_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub last_used_at: Option<u64>,
    #[serde(default)]
    pub last_used_ip: Option<String>,
}

/// On-disk shape across versions (`scopes` = first release, `kind` = now).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredRecord {
    id: String,
    name: String,
    hash: String,
    #[serde(default)]
    kind: Option<TokenKind>,
    #[serde(default)]
    scopes: Vec<String>,
    created_at: u64,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    last_used_at: Option<u64>,
    #[serde(default)]
    last_used_ip: Option<String>,
}

/// Legacy scoped records fail closed: `read`/`metrics`/`ops`/`rw` scopes all
/// become `read`; anything unrecognised is dropped. Returns the record and
/// whether it was migrated.
fn migrate(r: StoredRecord) -> Option<(TokenRecord, bool)> {
    let (kind, migrated) = match r.kind {
        Some(k) => (k, false),
        None if r.scopes.iter().any(|s| matches!(s.as_str(), "read" | "metrics" | "ops" | "rw")) => (TokenKind::Read, true),
        None => return None,
    };
    Some((
        TokenRecord {
            id: r.id,
            name: r.name,
            hash: r.hash,
            kind,
            created_at: r.created_at,
            expires_at: r.expires_at,
            last_used_at: r.last_used_at,
            last_used_ip: r.last_used_ip,
        },
        migrated,
    ))
}

/// What the API returns about a token (never the hash).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenInfo {
    pub id: String,
    pub name: String,
    pub kind: TokenKind,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub expired: bool,
    pub last_used_at: Option<u64>,
    pub last_used_ip: Option<String>,
}

impl TokenRecord {
    fn info(&self, now: u64) -> TokenInfo {
        TokenInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: self.kind,
            created_at: self.created_at,
            expires_at: self.expires_at,
            expired: self.expires_at.is_some_and(|e| now >= e),
            last_used_at: self.last_used_at,
            last_used_ip: self.last_used_ip.clone(),
        }
    }
}

/// An authenticated API token, as seen by the middleware and handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenAuth {
    pub id: String,
    pub name: String,
    pub kind: TokenKind,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    RateLimited,
    Invalid,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct TokenUsageOverlay {
    last_used_at: Option<u64>,
    last_used_ip: Option<String>,
}

#[derive(Default)]
struct Inner {
    tokens: Vec<TokenRecord>,
    failures: HashMap<IpAddr, (Instant, u32)>,
    last_tmp_flush: Option<Instant>,
    usage_dirty: bool,
}

#[derive(Clone)]
pub struct TokenStore {
    path: Option<Arc<PathBuf>>,
    inner: Arc<Mutex<Inner>>,
    revocations: Arc<watch::Sender<u64>>,
}

/// Outcome of [`TokenStore::revoke_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedAll {
    /// Tokens that stopped working.
    pub count: usize,
    /// Set when the token file could be neither rewritten nor removed: the
    /// tokens are dead in this process, but a restart would load them again.
    pub persist_error: Option<String>,
}

fn lock(m: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Strict syntax check; also returns the id part.
pub fn parse_token(token: &str) -> Option<&str> {
    let rest = token.strip_prefix(TOKEN_PREFIX)?;
    if token.len() != TOKEN_LEN {
        return None;
    }
    let (id, secret) = rest.split_once('_')?;
    let hex_lower = |s: &str| s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (id.len() == ID_HEX && secret.len() == SECRET_HEX && hex_lower(id) && hex_lower(secret)).then_some(id)
}

pub fn validate_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() || n.len() > MAX_NAME_LEN {
        return Err(format!("Name must be 1-{MAX_NAME_LEN} characters"));
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')) {
        return Err("Name may contain letters, digits, space, '-', '_' and '.' only".into());
    }
    Ok(n.to_string())
}

/// The time token expiry is checked against.
///
/// The modem has no battery-backed clock: until NTP has synced (no SIM
/// service, cellular down at boot), the wall clock is whatever OpenWrt
/// restored at boot, or 1970. A clock that is behind would keep an expired
/// token working, which fails open. So expiry is judged against the later of
/// the current clock and the latest time this store has itself recorded
/// with a valid clock (any token's creation or last use): time never runs
/// backwards for expiry. A clock that is ahead can only make a token expire
/// early, which fails closed. Tokens with an expiry cannot be created while
/// the clock is unset (see [`TokenStore::create`]).
fn expiry_clock(now: u64, tokens: &[TokenRecord]) -> u64 {
    tokens
        .iter()
        .flat_map(|t| [Some(t.created_at), t.last_used_at])
        .flatten()
        .filter(|&t| t >= crate::state::MIN_VALID_WALL_CLOCK_SECS)
        .fold(now, u64::max)
}

impl TokenStore {
    /// `path = None` keeps tokens in RAM only (tests).
    pub fn new(path: Option<PathBuf>) -> Self {
        let stored: Vec<StoredRecord> = path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let total = stored.len();
        let mut changed = false;
        let mut tokens: Vec<TokenRecord> = stored
            .into_iter()
            .filter_map(migrate)
            .filter(|(t, _)| parse_token(&format!("{TOKEN_PREFIX}{}_{}", t.id, "0".repeat(SECRET_HEX))).is_some() && t.hash.len() == 64)
            .map(|(t, m)| {
                changed |= m;
                t
            })
            .collect();
        changed |= tokens.len() != total;
        if path.is_some()
            && let Ok(raw_usage) = std::fs::read(crate::paths::p(TOKEN_USAGE_TMP_PATH))
            && let Ok(usage_map) = serde_json::from_slice::<HashMap<String, TokenUsageOverlay>>(&raw_usage)
        {
            for tok in &mut tokens {
                if let Some(ov) = usage_map.get(&tok.id)
                    && ov.last_used_at.unwrap_or(0) >= tok.last_used_at.unwrap_or(0)
                    && ov.last_used_at.is_some()
                {
                    tok.last_used_at = ov.last_used_at;
                    if ov.last_used_ip.is_some() {
                        tok.last_used_ip = ov.last_used_ip.clone();
                    }
                }
            }
        }
        let store = Self {
            path: path.map(Arc::new),
            inner: Arc::new(Mutex::new(Inner { tokens, ..Default::default() })),
            revocations: Arc::new(watch::channel(0).0),
        };
        if changed {
            let g = lock(&store.inner);
            let _ = store.persist(&g.tokens);
        }
        store
    }

    #[cfg(test)]
    pub fn ram_only() -> Self {
        Self::new(None)
    }

    fn persist(&self, tokens: &[TokenRecord]) -> Result<(), String> {
        let Some(p) = self.path.as_deref() else { return Ok(()) };
        let json = serde_json::to_vec_pretty(tokens).map_err(|e| e.to_string())?;
        crate::state::atomic_write(p, &json, 0o600)
    }

    fn build_tmp_usage_json(tokens: &[TokenRecord]) -> Option<Vec<u8>> {
        let mut map = HashMap::with_capacity(tokens.len());
        for t in tokens {
            if t.last_used_at.is_some() || t.last_used_ip.is_some() {
                map.insert(
                    t.id.clone(),
                    TokenUsageOverlay {
                        last_used_at: t.last_used_at,
                        last_used_ip: t.last_used_ip.clone(),
                    },
                );
            }
        }
        serde_json::to_vec(&map).ok()
    }

    fn persist_tmp_usage(&self, tokens: &[TokenRecord]) {
        if self.path.is_none() {
            return;
        }
        if let Some(json) = Self::build_tmp_usage_json(tokens) {
            let tmp_p = crate::paths::p(TOKEN_USAGE_TMP_PATH);
            let _ = crate::state::atomic_write_tmpfs(Path::new(&tmp_p), &json, 0o600);
        }
    }

    /// Flush in-memory `last_used_at` / `last_used_ip` metadata to `/etc/cellcore/api_tokens.json`
    /// on clean shutdown (`SIGTERM` / reboot).
    pub fn flush_tokens_usage(&self) {
        if self.path.is_none() {
            return;
        }
        let snapshot = {
            let g = lock(&self.inner);
            if !g.usage_dirty {
                return;
            }
            g.tokens.clone()
        };
        if self.persist(&snapshot).is_ok() {
            let mut g = lock(&self.inner);
            g.usage_dirty = false;
        }
        self.persist_tmp_usage(&snapshot);
    }

    pub fn list(&self) -> Vec<TokenInfo> {
        let g = lock(&self.inner);
        let now = expiry_clock(now_secs(), &g.tokens);
        g.tokens.iter().map(|t| t.info(now)).collect()
    }

    /// Create a token. Returns its info and the plaintext (shown once).
    /// New `rw` tokens default to expiring in [`DEFAULT_RW_EXPIRY_DAYS`] (90 days)
    /// when `expires_in_days` is omitted.
    pub fn create(&self, name: &str, kind: TokenKind, expires_in_days: Option<u32>) -> Result<(TokenInfo, String), String> {
        let name = validate_name(name)?;
        if let Some(d) = expires_in_days
            && !(1..=MAX_EXPIRY_DAYS).contains(&d)
        {
            return Err(format!("Expiry must be 1-{MAX_EXPIRY_DAYS} days"));
        }
        let effective_days = match (kind, expires_in_days) {
            (TokenKind::Rw, None) => Some(DEFAULT_RW_EXPIRY_DAYS),
            (_, days) => days,
        };
        if effective_days.is_some() && now_secs() < crate::state::MIN_VALID_WALL_CLOCK_SECS {
            return Err("The clock is not set yet (no time sync), so an expiry date cannot be computed. \
                        Try again once the modem has synced its time."
                .into());
        }
        let id = crate::auth::random_hex(ID_HEX / 2)?;
        let secret = crate::auth::random_hex(SECRET_HEX / 2)?;
        let token = format!("{TOKEN_PREFIX}{id}_{secret}");
        let now = now_secs();
        let rec = TokenRecord {
            id,
            name,
            hash: hash_token(&token),
            kind,
            created_at: now,
            expires_at: effective_days.map(|d| now + u64::from(d) * 86_400),
            last_used_at: None,
            last_used_ip: None,
        };
        let mut g = lock(&self.inner);
        if g.tokens.len() >= MAX_TOKENS {
            return Err(format!("At most {MAX_TOKENS} tokens; revoke one first"));
        }
        if g.tokens.iter().any(|t| t.name.eq_ignore_ascii_case(&rec.name)) {
            return Err("A token with this name already exists".into());
        }
        g.tokens.push(rec.clone());
        if let Err(e) = self.persist(&g.tokens) {
            g.tokens.pop();
            return Err(e);
        }
        g.usage_dirty = false;
        Ok((rec.info(now), token))
    }

    pub fn revoke(&self, id: &str) -> Result<Option<String>, String> {
        let (removed_name, tmp_json) = {
            let mut g = lock(&self.inner);
            let Some(pos) = g.tokens.iter().position(|t| t.id == id) else { return Ok(None) };
            let removed = g.tokens.remove(pos);
            if let Err(e) = self.persist(&g.tokens) {
                g.tokens.insert(pos, removed);
                return Err(e);
            }
            g.usage_dirty = false;
            let tmp_json = self.path.is_some().then(|| Self::build_tmp_usage_json(&g.tokens)).flatten();
            (removed.name, tmp_json)
        };
        if let Some(json) = tmp_json {
            let tmp_p = crate::paths::p(TOKEN_USAGE_TMP_PATH);
            let _ = crate::state::atomic_write_tmpfs(Path::new(&tmp_p), &json, 0o600);
        }
        self.revocations.send_modify(|n| *n = n.wrapping_add(1));
        crate::dataplane::ul_shaper::invalidate_router_reporter(id);
        Ok(Some(removed_name))
    }

    /// Bumped whenever a token is revoked; long-lived streams re-check
    /// [`Self::is_active`] then.
    pub fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.revocations.subscribe()
    }

    /// Whether the token with this id still exists and has not expired.
    /// No side effects: nothing is counted and last-used does not move.
    pub fn is_active(&self, id: &str) -> bool {
        let g = lock(&self.inner);
        let now = expiry_clock(now_secs(), &g.tokens);
        g.tokens.iter().any(|t| t.id == id && t.expires_at.is_none_or(|e| now < e))
    }

    /// Revoke every stored API token (e.g. on root password reset).
    ///
    /// The tokens stop working at once whatever happens on disk. When the file
    /// cannot be rewritten (full flash) it is removed instead; when that fails
    /// too the outcome says so, and clean shutdown or the next call retries.
    pub fn revoke_all(&self) -> RevokedAll {
        let (count, revoked_ids, persist_error, tmp_json) = {
            let mut g = lock(&self.inner);
            let count = g.tokens.len();
            if count == 0 && !g.usage_dirty {
                return RevokedAll { count: 0, persist_error: None };
            }
            let revoked_ids: Vec<String> = g.tokens.iter().map(|t| t.id.clone()).collect();
            g.tokens.clear();
            let persist_error = self.persist(&g.tokens).err().filter(|_| {
                !self.path.as_deref().is_some_and(|p| match std::fs::remove_file(p) {
                    Ok(()) => true,
                    Err(e) => e.kind() == std::io::ErrorKind::NotFound,
                })
            });
            g.usage_dirty = persist_error.is_some();
            let tmp_json = self.path.is_some().then(|| Self::build_tmp_usage_json(&g.tokens)).flatten();
            (count, revoked_ids, persist_error, tmp_json)
        };
        if let Some(json) = tmp_json {
            let tmp_p = crate::paths::p(TOKEN_USAGE_TMP_PATH);
            let _ = crate::state::atomic_write_tmpfs(Path::new(&tmp_p), &json, 0o600);
        }
        for id in &revoked_ids {
            crate::dataplane::ul_shaper::invalidate_router_reporter(id);
        }
        self.revocations.send_modify(|n| *n = n.wrapping_add(1));
        RevokedAll { count, persist_error }
    }

    /// Authenticate a bearer value that starts with the token prefix.
    /// Failed attempts are counted per IP *before* any lookup.
    pub fn authenticate(&self, presented: &str, ip: IpAddr) -> Result<TokenAuth, TokenError> {
        let now = now_secs();
        let now_mono = Instant::now();
        let win = Duration::from_secs(FAIL_WINDOW_SECS);
        let mut g = lock(&self.inner);
        g.failures.retain(|_, (start, _)| now_mono.saturating_duration_since(*start) <= win);
        if g.failures.get(&ip).is_some_and(|(_, n)| *n >= FAIL_MAX) {
            return Err(TokenError::RateLimited);
        }
        let fail = |g: &mut Inner| {
            if !g.failures.contains_key(&ip) && g.failures.len() >= MAX_FAILURE_PEERS {
                // Evict the oldest window entry (preferring non-locked entries first
                // so source-IP cycling cannot evict an actively rate-limited peer).
                let evict_ip = g
                    .failures
                    .iter()
                    .min_by_key(|(_, (start, count))| (*count >= FAIL_MAX, *start))
                    .map(|(k, _)| *k);
                if let Some(oldest_ip) = evict_ip {
                    g.failures.remove(&oldest_ip);
                }
            }
            let e = g.failures.entry(ip).or_insert((now_mono, 0));
            e.1 += 1;
        };
        let Some(id) = parse_token(presented) else {
            fail(&mut g);
            return Err(TokenError::Invalid);
        };
        let want = hash_token(presented);
        let Some(idx) = g.tokens.iter().position(|t| t.id == id) else {
            fail(&mut g);
            return Err(TokenError::Invalid);
        };
        if !constant_time_eq(&g.tokens[idx].hash, &want) {
            fail(&mut g);
            return Err(TokenError::Invalid);
        }
        if g.tokens[idx].expires_at.is_some_and(|e| expiry_clock(now, &g.tokens) >= e) {
            return Err(TokenError::Expired);
        }
        let ip_s = ip.to_string();
        let t = &mut g.tokens[idx];
        // A clock that has not been set yet must not move the floor back.
        if now >= crate::state::MIN_VALID_WALL_CLOCK_SECS || t.last_used_at.is_none() {
            t.last_used_at = Some(now);
        }
        t.last_used_ip = Some(ip_s);
        let auth = TokenAuth {
            id: t.id.clone(),
            name: t.name.clone(),
            kind: t.kind,
        };
        g.usage_dirty = true;
        let tmp_json = if g.last_tmp_flush
            .is_none_or(|l| now_mono.saturating_duration_since(l) >= Duration::from_secs(LAST_USED_TMP_PERSIST_SECS))
        {
            g.last_tmp_flush = Some(now_mono);
            self.path.is_some().then(|| Self::build_tmp_usage_json(&g.tokens)).flatten()
        } else {
            None
        };
        drop(g);
        if let Some(json) = tmp_json {
            let tmp_p = crate::paths::p(TOKEN_USAGE_TMP_PATH);
            let _ = crate::state::atomic_write_tmpfs(Path::new(&tmp_p), &json, 0o600);
        }
        Ok(auth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn create_hashes_and_authenticates() {
        let dir = std::env::temp_dir().join(format!("qm-tok-{}-{}", std::process::id(), now_secs()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("api_tokens.json");
        let st = TokenStore::new(Some(path.clone()));
        let (info, tok) = st.create("ci bot", TokenKind::Rw, Some(30)).unwrap();
        assert_eq!(tok.len(), TOKEN_LEN);
        assert!(tok.starts_with("qmt_"));
        assert_eq!(info.kind, TokenKind::Rw);
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains(&tok[21..]), "plaintext secret persisted");
        assert!(on_disk.contains(&hash_token(&tok)));
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        }
        let a = st.authenticate(&tok, ip("192.0.2.5")).unwrap();
        assert_eq!(a.name, "ci bot");
        let l = st.list();
        assert_eq!(l[0].last_used_ip.as_deref(), Some("192.0.2.5"));
        // reload from disk
        let st2 = TokenStore::new(Some(path.clone()));
        assert!(st2.authenticate(&tok, ip("192.0.2.5")).is_ok());
        // revoke
        assert_eq!(st2.revoke(&info.id).unwrap().as_deref(), Some("ci bot"));
        assert_eq!(st2.authenticate(&tok, ip("192.0.2.5")), Err(TokenError::Invalid));
        assert!(TokenStore::new(Some(path)).list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_secret_and_session_tokens_are_rejected() {
        let st = TokenStore::ram_only();
        let (_, tok) = st.create("a", TokenKind::Read, None).unwrap();
        let mut forged = tok.clone();
        forged.replace_range(TOKEN_LEN - 1.., if tok.ends_with('0') { "1" } else { "0" });
        assert_eq!(st.authenticate(&forged, ip("192.0.2.1")), Err(TokenError::Invalid));
        // a session token is never an API token
        let session = crate::auth::random_hex(32).unwrap();
        assert!(parse_token(&session).is_none());
        assert!(parse_token(&tok.to_uppercase()).is_none());
        assert!(!crate::auth::is_valid_token_syntax(&tok));
        assert!(parse_token(&format!("{tok}0")).is_none());
        assert!(parse_token("qmt_0123456789abcdef_").is_none());
    }

    #[test]
    fn expiry_is_enforced() {
        let st = TokenStore::ram_only();
        let (info, tok) = st.create("short", TokenKind::Read, Some(1)).unwrap();
        lock(&st.inner).tokens[0].expires_at = Some(now_secs() - 1);
        assert_eq!(st.authenticate(&tok, ip("192.0.2.2")), Err(TokenError::Expired));
        assert!(st.list().iter().any(|t| t.id == info.id && t.expired));
        assert!(st.create("bad", TokenKind::Read, Some(0)).is_err());
        assert!(st.create("bad", TokenKind::Read, Some(MAX_EXPIRY_DAYS + 1)).is_err());
        assert!(st.create("bad\nname", TokenKind::Read, None).is_err());
        assert!(st.create("short", TokenKind::Read, None).is_err(), "duplicate name");
    }

    #[test]
    fn expiry_is_judged_against_a_clock_that_never_runs_backwards() {
        let min = crate::state::MIN_VALID_WALL_CLOCK_SECS;
        let st = TokenStore::ram_only();
        let (_, tok) = st.create("rw", TokenKind::Rw, None).unwrap();
        let created = lock(&st.inner).tokens[0].created_at;
        // The token expired yesterday by the time it was last used (valid clock).
        {
            let mut g = lock(&st.inner);
            g.tokens[0].expires_at = Some(created + 86_400);
            g.tokens[0].last_used_at = Some(created + 2 * 86_400);
        }
        let g = lock(&st.inner);
        // After a reboot without time sync the clock reads 1970, or a stale
        // restored date before the expiry: the token stays expired either way.
        for unsynced in [0, 42, min - 1, created + 3600] {
            assert!(expiry_clock(unsynced, &g.tokens) >= g.tokens[0].expires_at.unwrap(), "{unsynced}");
        }
        // A later, synced clock is used as is.
        assert_eq!(expiry_clock(created + 10 * 86_400, &g.tokens), created + 10 * 86_400);
        // Times recorded while the clock was unset never raise the floor.
        let bogus = vec![TokenRecord { created_at: 5, last_used_at: Some(7), ..g.tokens[0].clone() }];
        assert_eq!(expiry_clock(3, &bogus), 3);
        drop(g);
        assert_eq!(st.authenticate(&tok, ip("192.0.2.9")), Err(TokenError::Expired));
        assert!(st.list()[0].expired);
    }

    #[test]
    fn failed_attempts_are_rate_limited_per_ip() {
        let st = TokenStore::ram_only();
        let (_, tok) = st.create("a", TokenKind::Read, None).unwrap();
        let bad = format!("qmt_{}_{}", "0".repeat(16), "0".repeat(64));
        for _ in 0..FAIL_MAX {
            assert_eq!(st.authenticate(&bad, ip("192.0.2.66")), Err(TokenError::Invalid));
        }
        assert_eq!(st.authenticate(&bad, ip("192.0.2.66")), Err(TokenError::RateLimited));
        // even the right token is refused from that IP during the window
        assert_eq!(st.authenticate(&tok, ip("192.0.2.66")), Err(TokenError::RateLimited));
        assert!(st.authenticate(&tok, ip("192.0.2.67")).is_ok());
    }

    #[test]
    fn type_matrix() {
        let (r, w) = (TokenKind::Read, TokenKind::Rw);
        let (get, post, del, put, head) = (Method::GET, Method::POST, Method::DELETE, Method::PUT, Method::HEAD);
        // read: GET only
        assert!(token_may_access(r, &get, "/api/v1/bootstrap", None).is_ok());
        assert!(token_may_access(r, &head, "/api/v1/bootstrap", None).is_ok());
        assert!(token_may_access(r, &get, "/api/v1/metrics", None).is_ok());
        assert!(token_may_access(r, &get, "/api/v1/admin/processes", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/admin/network/connections", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/admin/network/neighbours", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/dataplane/profiles", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/dataplane/firewall", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/dataplane/lan", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/admin/access/subpath", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/sms/123", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/cellular/capabilities", None).is_ok());
        assert!(token_may_access(r, &get, "/api/v1/cellular/bands", None).is_ok());
        assert!(token_may_access(r, &get, "/api/v1/cellular/tower-finder", None).is_ok());
        assert!(token_may_access(r, &get, "/api/v1/vpn/cloudflared", None).is_ok());
        assert!(token_may_access(r, &get, "/api/v1/system/ota", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/events", None).is_err());
        assert!(token_may_access(r, &get, "/api/v1/notify", None).is_err());
        assert!(token_may_access(r, &post, "/api/v1/cellular/bands", None).is_err());
        assert!(token_may_access(r, &del, "/api/v1/cellular/cell-lock", None).is_err());
        assert!(token_may_access(r, &put, "/api/v1/dataplane/lan", None).is_err());
        // A/B firmware status is readable; installing firmware needs a login session.
        assert!(token_may_access(r, &get, "/api/v1/system/firmware-ab", None).is_ok());
        assert!(token_may_access(r, &get, "/api/v1/system/firmware-ab/staged", None).is_ok());
        for p in READ_ALLOW {
            assert!(token_may_access(r, &get, p, None).is_ok(), "{p}");
            assert!(!READ_DENY.contains(p), "{p} is both allowed and denied");
        }
        // default deny: a GET nobody classified is closed to read tokens
        assert!(token_may_access(r, &get, "/api/v1/brand/new", None).is_err());
        for p in READ_DENY {
            assert!(token_may_access(r, &get, p, None).is_err(), "{p}");
            assert!(token_may_access(w, &get, p, None).is_ok(), "rw reads {p}");
        }
        // Config backup export exposes firewall/LAN/profile data closed by READ_DENY:
        // read-only tokens must always be denied; rw tokens retain access.
        const EXPORT_ROUTE: &str = "/api/v1/system/config-backup/export";
        assert!(token_may_access(r, &get, EXPORT_ROUTE, None).is_err());
        assert!(token_may_access(r, &get, EXPORT_ROUTE, Some("identifiers=0")).is_err());
        assert!(token_may_access(r, &get, EXPORT_ROUTE, Some("identifiers=1")).is_err());
        assert!(token_may_access(w, &get, EXPORT_ROUTE, None).is_ok());
        assert!(token_may_access(w, &get, EXPORT_ROUTE, Some("identifiers=1")).is_ok());
        // rw: day-to-day operations
        for (m, p) in [
            (&post, "/api/v1/modem/at"),
            (&post, "/api/v1/cellular/bands"),
            (&post, "/api/v1/dataplane/firewall/rules"),
            (&put, "/api/v1/dataplane/lan"),
            (&post, "/api/v1/system/config-backup/apply"),
            (&post, "/api/v1/system/reboot"),
            (&get, "/api/v1/dataplane/lan"),
            (&get, "/api/v1/dataplane/firewall"),
        ] {
            assert!(token_may_access(w, m, p, None).is_ok(), "{m} {p}");
        }
        // ...but nothing that hands out root or credentials, and nothing unlisted
        for p in SESSION_ONLY_MUTATE {
            for k in [r, w] {
                for m in [&post, &put, &del] {
                    assert!(token_may_access(k, m, p, None).is_err(), "{k:?} {m} {p}");
                }
            }
            assert!(!RW_MUTATE.contains(p), "{p} is both rw and session-only");
        }
        for (m, p) in [(&post, "/api/v1/brand/new"), (&post, "/api/v1/admin/access/keys"), (&get, "/api/v1/admin/access")] {
            for k in [r, w] {
                assert!(token_may_access(k, m, p, None).is_err(), "{k:?} {m} {p}");
            }
        }
        // the hard session-only pair, for both types and every method
        for k in [r, w] {
            for m in [&get, &post, &del, &put] {
                for p in ["/api/v1/system/password", "/api/v1/security/tokens", "/api/v1/security/tokens/{id}"] {
                    assert!(token_may_access(k, m, p, None).is_err(), "{k:?} {m} {p}");
                }
                assert!(token_may_access(k, m, "/api/v1/ws", None).is_err());
            }
        }
        assert!(!is_session_only("/api/v1/security/tokensx"));
        assert!(!is_session_only("/api/v1/system/passwords"));
    }

    #[test]
    fn remote_access_enrolment_needs_a_login_session() {
        // A leaked rw token must not be able to point cloudflared at another
        // tunnel or enrol WARP into another Zero Trust organisation: that
        // access would outlive the token's revocation.
        for p in [
            "/api/v1/vpn/cloudflared/config",
            "/api/v1/vpn/warp/register",
            "/api/v1/vpn/warp/license",
            "/api/v1/vpn/warp/teams",
            "/api/v1/vpn/warp/policy",
            "/api/v1/vpn/wireguard",
            "/api/v1/vpn/wireguard/{id}/toggle",
            "/api/v1/vpn/wireguard/{id}",
        ] {
            assert!(SESSION_ONLY_MUTATE.contains(&p), "{p}");
            assert!(!RW_MUTATE.contains(&p), "{p}");
            for k in [TokenKind::Read, TokenKind::Rw] {
                for m in [Method::POST, Method::DELETE] {
                    let e = token_may_access(k, &m, p, None).unwrap_err();
                    if k == TokenKind::Rw {
                        assert!(e.contains("interactive login session"), "{m} {p}: {e}");
                    }
                }
            }
        }
        // starting, stopping and removing an already enrolled service stays an operation
        for p in ["/api/v1/vpn/cloudflared/service", "/api/v1/vpn/warp/connection", "/api/v1/vpn/cloudflared/remove", "/api/v1/vpn/warp/remove"] {
            assert!(token_may_access(TokenKind::Rw, &Method::POST, p, None).is_ok(), "{p}");
        }
        // status stays readable
        assert!(token_may_access(TokenKind::Read, &Method::GET, "/api/v1/vpn/cloudflared", None).is_ok());
        assert!(token_may_access(TokenKind::Read, &Method::GET, "/api/v1/vpn/warp", None).is_ok());
        assert!(token_may_access(TokenKind::Read, &Method::GET, "/api/v1/vpn/wireguard", None).is_ok());
    }

    #[test]
    fn legacy_scoped_tokens_are_migrated() {
        let dir = std::env::temp_dir().join(format!("qm-tok-mig-{}-{}", std::process::id(), now_secs()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api_tokens.json");
        let tok = |id: char| format!("qmt_{}_{}", id.to_string().repeat(16), "a".repeat(64));
        let rec = |id: char, name: &str, scopes: &str| {
            format!(
                r#"{{"id":"{}","name":"{name}","hash":"{}","scopes":{scopes},"createdAt":1,"lastUsedIp":"192.0.2.1"}}"#,
                id.to_string().repeat(16),
                hash_token(&tok(id))
            )
        };
        let legacy = format!(
            "[{},{},{},{},{}]",
            rec('1', "ops-only", r#"["ops"]"#),
            rec('2', "read-ops", r#"["read","ops"]"#),
            rec('3', "metrics", r#"["metrics"]"#),
            rec('4', "read", r#"["read"]"#),
            rec('5', "bogus", r#"["admin"]"#),
        );
        std::fs::write(&path, legacy).unwrap();
        let st = TokenStore::new(Some(path.clone()));
        let kinds: Vec<(String, TokenKind)> = st.list().into_iter().map(|t| (t.name, t.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                ("ops-only".into(), TokenKind::Read),
                ("read-ops".into(), TokenKind::Read),
                ("metrics".into(), TokenKind::Read),
                ("read".into(), TokenKind::Read),
            ],
            "legacy scopes never become rw; unknown scopes are dropped (fail closed)"
        );
        // the secrets still authenticate, with the migrated type
        assert_eq!(st.authenticate(&tok('3'), ip("192.0.2.9")).unwrap().kind, TokenKind::Read);
        assert_eq!(st.authenticate(&tok('1'), ip("192.0.2.9")).unwrap().kind, TokenKind::Read);
        // rewritten in the new format
        let disk = std::fs::read_to_string(&path).unwrap();
        assert!(disk.contains(r#""kind": "read""#) && !disk.contains(r#""kind": "rw""#), "{disk}");
        assert!(!disk.contains("scopes") && !disk.contains("bogus"), "{disk}");
        assert_eq!(TokenStore::new(Some(path)).list().len(), 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn token_authenticate_defers_etc_write_until_flush_and_caps_failures() {
        let sbx = crate::paths::TestSandbox::new("tok-tmpfs-flush");
        std::fs::create_dir_all(sbx.root.join("etc/cellcore")).unwrap();
        std::fs::create_dir_all(sbx.root.join("tmp/cellcore")).unwrap();
        let etc_path = sbx.root.join("etc/cellcore/api_tokens.json");

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let st = TokenStore::new(Some(etc_path.clone()));
                let (_, secret) = st.create(" exporter ", TokenKind::Read, None).unwrap();
                let before_etc = std::fs::read_to_string(&etc_path).unwrap();
                assert!(
                    before_etc.contains("\"lastUsedAt\": null"),
                    "newly created token has null lastUsedAt: {before_etc}"
                );

                // Authenticate writes tmpfs overlay (0600) without rewriting /etc/cellcore/api_tokens.json!
                st.authenticate(&secret, ip("192.0.2.44")).unwrap();
                let after_auth_etc = std::fs::read_to_string(&etc_path).unwrap();
                assert_eq!(
                    before_etc, after_auth_etc,
                    "authenticate() must not write /etc/cellcore/api_tokens.json"
                );
                let tmp_path = sbx.root.join("tmp/cellcore/token_usage.json");
                assert!(tmp_path.exists(), "tmpfs token usage snapshot should be written");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(&tmp_path).unwrap().permissions().mode() & 0o777;
                    assert_eq!(mode, 0o600);
                }

                // Startup reloads last_used_at from /tmp/cellcore/token_usage.json even before /etc flush.
                let reloaded = TokenStore::new(Some(etc_path.clone()));
                assert_eq!(
                    reloaded.list()[0].last_used_ip.as_deref(),
                    Some("192.0.2.44")
                );

                // Clean shutdown flushes dirty usage to /etc/cellcore/api_tokens.json.
                st.flush_tokens_usage();
                let flushed_etc = std::fs::read_to_string(&etc_path).unwrap();
                assert!(flushed_etc.contains("192.0.2.44"), "{flushed_etc}");

                // Cap failures map at MAX_FAILURE_PEERS (256).
                for i in 0..(MAX_FAILURE_PEERS + 32) {
                    let peer = IpAddr::from([198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8]);
                    let _ = st.authenticate("qmt_bad", peer);
                }
                assert!(lock(&st.inner).failures.len() <= MAX_FAILURE_PEERS);
            })
            .await;
    }

    #[test]
    fn rw_tokens_default_to_90_day_expiry_and_revoke_all_clears_store() {
        let dir = std::env::temp_dir().join(format!("qm-tok-revall-{}-{}", std::process::id(), now_secs()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("api_tokens.json");
        let st = TokenStore::new(Some(path.clone()));

        // Omitting expiry on rw defaults to DEFAULT_RW_EXPIRY_DAYS (90 days).
        let (rw_def, rw_tok) = st.create("ops-default", TokenKind::Rw, None).unwrap();
        assert_eq!(
            rw_def.expires_at,
            Some(rw_def.created_at + u64::from(DEFAULT_RW_EXPIRY_DAYS) * 86_400)
        );
        assert!(!rw_def.expired);

        // Explicit expiry up to MAX_EXPIRY_DAYS still honored.
        let (rw_exp, _) = st.create("ops-365", TokenKind::Rw, Some(365)).unwrap();
        assert_eq!(rw_exp.expires_at, Some(rw_exp.created_at + 365 * 86_400));

        // Read tokens omitting expiry remain non-expiring.
        let (rd_info, rd_tok) = st.create("mon", TokenKind::Read, None).unwrap();
        assert_eq!(rd_info.expires_at, None);

        // revoke_all removes every token from memory and disk.
        assert_eq!(st.revoke_all(), RevokedAll { count: 3, persist_error: None });
        assert!(st.list().is_empty());
        assert_eq!(st.authenticate(&rw_tok, ip("192.0.2.10")), Err(TokenError::Invalid));
        assert_eq!(st.authenticate(&rd_tok, ip("192.0.2.10")), Err(TokenError::Invalid));
        assert!(TokenStore::new(Some(path)).list().is_empty());
        assert_eq!(st.revoke_all(), RevokedAll { count: 0, persist_error: None });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failure_map_evicts_oldest_window_and_preserves_active_lockouts() {
        let st = TokenStore::ram_only();
        let base = Instant::now();
        let locked_ip = IpAddr::from([198, 51, 100, 1]);
        let oldest_unlocked = IpAddr::from([198, 51, 100, 2]);
        let newer_unlocked = IpAddr::from([198, 51, 100, 3]);
        {
            let mut g = lock(&st.inner);
            // Actively locked-out attacker has the very earliest timestamp,
            // followed by oldest_unlocked, then newer_unlocked, then fillers.
            g.failures.insert(locked_ip, (base - Duration::from_secs(30), FAIL_MAX));
            g.failures.insert(oldest_unlocked, (base - Duration::from_secs(20), 1));
            g.failures.insert(newer_unlocked, (base - Duration::from_secs(10), 1));
            for i in 3..MAX_FAILURE_PEERS {
                let p = IpAddr::from([198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8]);
                g.failures.insert(p, (base - Duration::from_secs(5), 1));
            }
            assert_eq!(g.failures.len(), MAX_FAILURE_PEERS);
        }
        let fresh = IpAddr::from([203, 0, 113, 9]);
        assert_eq!(st.authenticate("qmt_bad", fresh), Err(TokenError::Invalid));
        let g = lock(&st.inner);
        assert_eq!(g.failures.len(), MAX_FAILURE_PEERS);
        assert!(g.failures.contains_key(&locked_ip), "actively rate-limited peer must not be evicted");
        assert!(!g.failures.contains_key(&oldest_unlocked), "oldest unlocked window must be evicted");
        assert!(g.failures.contains_key(&newer_unlocked), "newer unlocked window must survive");
        assert!(g.failures.contains_key(&fresh), "new failing peer must be recorded");
    }

    #[test]
    fn revoke_all_kills_tokens_even_when_the_file_cannot_be_written() {
        let sbx = crate::paths::TestSandbox::new("tok-revoke-fail");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let path = sbx.root.join("api_tokens.json");
            let st = TokenStore::new(Some(path.clone()));
            let (info, tok) = st.create("ops", TokenKind::Rw, None).unwrap();
            assert!(st.is_active(&info.id));
            // A non-empty directory in its place can be neither replaced nor removed.
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir_all(path.join("x")).unwrap();
            let out = st.revoke_all();
            assert_eq!(out.count, 1);
            assert!(out.persist_error.is_some());
            assert!(!st.is_active(&info.id));
            assert_eq!(st.authenticate(&tok, ip("192.0.2.5")), Err(TokenError::Invalid));
            // The write is still owed, so asking again tries again.
            assert!(st.revoke_all().persist_error.is_some());
            std::fs::remove_dir_all(&path).unwrap();
            assert_eq!(st.revoke_all(), RevokedAll { count: 0, persist_error: None });
            assert!(TokenStore::new(Some(path)).list().is_empty());
        });
    }

    #[test]
    fn is_active_follows_expiry_and_has_no_side_effects() {
        let st = TokenStore::ram_only();
        let (info, _) = st.create("short", TokenKind::Read, Some(1)).unwrap();
        assert!(st.is_active(&info.id) && !st.is_active("0000000000000000"));
        assert!(st.list()[0].last_used_at.is_none());
        lock(&st.inner).tokens[0].expires_at = Some(now_secs() - 1);
        assert!(!st.is_active(&info.id));
    }

    #[test]
    fn v7_08_reporter_token_scope_is_minimal_and_does_not_widen_read_or_rw() {
        let rep = TokenKind::Reporter;
        assert!(token_may_access(rep, &Method::GET, "/api/v1/assurance/router", None).is_ok());
        assert!(token_may_access(rep, &Method::POST, "/api/v1/assurance/observations", None).is_ok());
        for (m, p) in [
            (Method::GET, "/api/v1/assurance"),
            (Method::GET, "/api/v1/assurance/incidents"),
            (Method::GET, "/api/v1/bootstrap"),
            (Method::GET, "/api/v1/metrics"),
            (Method::GET, "/api/v1/failover"),
            (Method::POST, "/api/v1/failover/role"),
            (Method::POST, "/api/v1/failover/recovery"),
            (Method::POST, "/api/v1/modem/at"),
            (Method::GET, "/api/v1/security/tokens"),
            (Method::POST, "/api/v1/security/tokens"),
        ] {
            assert!(
                token_may_access(rep, &m, p, None).is_err(),
                "reporter token must not access {m} {p}"
            );
        }
        // Read and Rw gain zero new mutation rights.
        assert!(token_may_access(TokenKind::Read, &Method::POST, "/api/v1/assurance/observations", None).is_err());
        assert!(token_may_access(TokenKind::Rw, &Method::POST, "/api/v1/assurance/observations", None).is_err());
        // Both Read and Rw may inspect /api/v1/assurance/router.
        assert!(token_may_access(TokenKind::Read, &Method::GET, "/api/v1/assurance/router", None).is_ok());
        assert!(token_may_access(TokenKind::Rw, &Method::GET, "/api/v1/assurance/router", None).is_ok());
    }
}
