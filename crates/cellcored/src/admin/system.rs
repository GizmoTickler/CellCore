//! System › hostname, timezone and NTP (pure-Rust: `/proc/sys/kernel/hostname`,
//! `/etc/hostname`, `/etc/TZ`, `/etc/localtime`, `/etc/cellcore/system.json`).

use std::{fs, path::Path};

use axum::{Json, extract::State, response::Response};
use serde::{Deserialize, Serialize};

use super::{
    audit, bad,
    exec::{KIB, run_ok},
    mutate_lock, ok, server,
    validate::{is_host_label, is_net_target},
};
use crate::http::HttpCtx;

const ZONEINFO: &str = include_str!("zoneinfo.tsv");
const TIME_VALID_MARKER: &str = "/var/state/dnsmasqsec";
pub const SYSTEM_CONFIG_PATH: &str = "/etc/cellcore/system.json";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SystemConfig {
    pub hostname: String,
    pub zonename: String,
    pub timezone: String,
    pub ntp_enabled: bool,
    pub ntp_server: bool,
    pub ntp_servers: Vec<String>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            hostname: "cellcore".into(),
            zonename: "UTC".into(),
            timezone: "UTC0".into(),
            ntp_enabled: true,
            ntp_server: false,
            ntp_servers: vec![
                "0.pool.ntp.org".into(),
                "1.pool.ntp.org".into(),
                "time.cloudflare.com".into(),
            ],
        }
    }
}

pub fn load_system_config() -> SystemConfig {
    let mut cfg = fs::read_to_string(crate::paths::p(SYSTEM_CONFIG_PATH))
        .ok()
        .and_then(|raw| serde_json::from_str::<SystemConfig>(&raw).ok())
        .unwrap_or_default();

    // Live kernel /etc/hostname & /etc/TZ take precedence if system.json wasn't written yet.
    if !Path::new(&crate::paths::p(SYSTEM_CONFIG_PATH)).exists() {
        if let Some(h) = read_live_hostname() {
            cfg.hostname = h;
        }
        if let Some(tz) = read_live_tz() {
            cfg.timezone = tz.clone();
            if let Some((z, _)) = ZONEINFO
                .lines()
                .filter_map(|l| l.split_once('\t'))
                .find(|(_, t)| *t == tz)
            {
                cfg.zonename = z.to_string();
            }
        }
    }
    cfg
}

pub fn save_system_config(cfg: &SystemConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| format!("serialize system.json: {e}"))?;
    let path = crate::paths::p(SYSTEM_CONFIG_PATH);
    crate::state::atomic_write(Path::new(&path), &bytes, 0o600)
}

/// The system takes its name from `/etc/config/system` at every boot; the saved one wins.
/// Returns the name when it had to be set.
pub fn restore_hostname() -> Option<String> {
    if !Path::new(&crate::paths::p(SYSTEM_CONFIG_PATH)).exists() {
        return None;
    }
    let want = load_system_config().hostname;
    let live = crate::paths::p("/proc/sys/kernel/hostname");
    let now = fs::read_to_string(&live).ok()?;
    (!want.is_empty() && now.trim() != want && fs::write(&live, format!("{want}\n")).is_ok()).then_some(want)
}

fn read_live_hostname() -> Option<String> {
    for p in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(s) = fs::read_to_string(crate::paths::p(p)) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn read_live_tz() -> Option<String> {
    for p in ["/etc/TZ", "/tmp/TZ"] {
        if let Ok(s) = fs::read_to_string(crate::paths::p(p)) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

/// A time service other than ours that is running, with its process id.
pub fn other_time_service() -> Option<(String, u32)> {
    let entries = fs::read_dir(crate::paths::p("/proc")).ok()?;
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid_s) = name.to_str() else { continue };
        let Ok(pid) = pid_s.parse::<u32>() else { continue };
        let Ok(comm) = fs::read_to_string(e.path().join("comm")) else { continue };
        let c = comm.trim();
        if matches!(c, "ntpd" | "chronyd" | "systemd-timesyn") {
            return Some((c.to_string(), pid));
        }
    }
    None
}

/// Zone name (normalizing spaces and underscores, e.g. `"America/New_York"`
/// and `"America/New York"`) → `(canonical_zonename, posix_tz)`.
pub fn resolve_zone(zone: &str) -> Option<(&'static str, &'static str)> {
    let trimmed = zone.trim();
    if trimmed.is_empty() {
        return None;
    }
    let norm = trimmed.replace('_', " ");
    ZONEINFO.lines().find_map(|l| {
        let (z, tz) = l.split_once('\t')?;
        (z == trimmed || z == norm || z.replace('_', " ") == norm).then_some((z, tz))
    })
}

/// Zone name → POSIX TZ string.
pub fn tz_for_zone(zone: &str) -> Option<&'static str> {
    resolve_zone(zone).map(|(_, tz)| tz)
}

pub fn zone_names() -> Vec<&'static str> {
    ZONEINFO
        .lines()
        .filter_map(|l| l.split_once('\t').map(|(z, _)| z))
        .collect()
}

pub async fn get_timezones() -> Response {
    ok(serde_json::json!({ "zones": zone_names() }))
}

pub async fn get_system() -> Response {
    let cfg = load_system_config();
    let hostname = read_live_hostname().unwrap_or_else(|| cfg.hostname.clone());
    let local = run_ok("date", &["+%Y-%m-%d %H:%M:%S %Z"], 3, KIB)
        .await
        .unwrap_or_default();
    let uptime = fs::read_to_string(crate::paths::p("/proc/uptime"))
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|x| x.parse::<f64>().ok()))
        .unwrap_or(0.0);
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let other = other_time_service();
    let sync = crate::timesync::status();
    let stratum_seen = sync.synced
        || Path::new(&crate::paths::p(TIME_VALID_MARKER)).exists()
        || epoch >= crate::state::MIN_VALID_WALL_CLOCK_SECS;
    ok(serde_json::json!({
        "hostname": hostname,
        "zonename": cfg.zonename,
        "timezone": cfg.timezone,
        "ntp": {
            "present": true,
            "enabled": cfg.ntp_enabled,
            "server": cfg.ntp_server,
            "servers": cfg.ntp_servers,
        },
        "time": {
            "epoch": epoch,
            "local": local.trim(),
            "uptime": uptime as u64,
            "ntpdRunning": other.is_some() || sync.keeper.as_deref() == Some("cellcore"),
            "ntpdPid": other.map(|(_, pid)| pid),
            "stratumSeen": stratum_seen,
        },
        "sync": sync,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemReq {
    pub hostname: String,
    pub zonename: String,
    pub ntp_enabled: bool,
    #[serde(default)]
    pub ntp_server: bool,
    #[serde(default)]
    pub ntp_servers: Vec<String>,
}

pub fn validate_system(req: &SystemReq) -> Result<&'static str, String> {
    if !is_host_label(&req.hostname) {
        return Err(
            "Hostname must be 1–63 letters, digits or hyphens (no dots, no leading/trailing hyphen)"
                .into(),
        );
    }
    let tz = tz_for_zone(&req.zonename).ok_or_else(|| format!("Unknown timezone {}", req.zonename))?;
    if req.ntp_servers.len() > 8 {
        return Err("At most 8 NTP servers".into());
    }
    let mut seen = std::collections::HashSet::new();
    for s in &req.ntp_servers {
        if !is_net_target(s) {
            return Err(format!("Invalid NTP server: {s}"));
        }
        if !seen.insert(s.to_ascii_lowercase()) {
            return Err(format!("Duplicate NTP server: {s}"));
        }
    }
    if req.ntp_enabled && req.ntp_servers.is_empty() {
        return Err("Add at least one NTP server or turn time sync off".into());
    }
    Ok(tz)
}

impl From<&SystemConfig> for SystemReq {
    fn from(c: &SystemConfig) -> Self {
        SystemReq {
            hostname: c.hostname.clone(),
            zonename: c.zonename.clone(),
            ntp_enabled: c.ntp_enabled,
            ntp_server: c.ntp_server,
            ntp_servers: c.ntp_servers.clone(),
        }
    }
}

pub async fn post_system(State(ctx): State<HttpCtx>, Json(req): Json<SystemReq>) -> Response {
    if let Err(e) = validate_system(&req) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    match apply_system(&ctx, &req) {
        Ok(notes) => ok(serde_json::json!({ "status": "ok", "notes": notes })),
        Err(e) => server(e),
    }
}

/// Validate, save and put in use. The caller holds `mutate_lock`.
pub fn apply_system(ctx: &HttpCtx, req: &SystemReq) -> Result<Vec<String>, String> {
    let tz = validate_system(req)?;
    let canonical_zone = resolve_zone(&req.zonename)
        .map(|(z, _)| z)
        .unwrap_or(req.zonename.as_str());
    let prev = load_system_config();
    let ntp_changed = prev.ntp_servers != req.ntp_servers
        || prev.ntp_enabled != req.ntp_enabled
        || prev.ntp_server != req.ntp_server;

    let next = SystemConfig {
        hostname: req.hostname.clone(),
        zonename: canonical_zone.to_string(),
        timezone: tz.to_string(),
        ntp_enabled: req.ntp_enabled,
        ntp_server: req.ntp_server,
        ntp_servers: req.ntp_servers.clone(),
    };
    save_system_config(&next)?;

    let mut notes = Vec::new();
    // Persist /etc/hostname and update live kernel hostname via /proc/sys/kernel/hostname
    let etc_hostname = crate::paths::p("/etc/hostname");
    if let Err(e) = crate::state::atomic_write(
        Path::new(&etc_hostname),
        format!("{}\n", req.hostname).as_bytes(),
        0o644,
    ) {
        notes.push(format!("write /etc/hostname: {e}"));
    }
    let proc_hostname = crate::paths::p("/proc/sys/kernel/hostname");
    if Path::new(&proc_hostname).exists()
        && let Err(e) = fs::write(&proc_hostname, format!("{}\n", req.hostname))
    {
        notes.push(format!("write /proc/sys/kernel/hostname: {e}"));
    }

    // Write /etc/TZ and /tmp/TZ
    for tz_path in ["/etc/TZ", "/tmp/TZ"] {
        let p = crate::paths::p(tz_path);
        if let Err(e) = crate::state::atomic_write(Path::new(&p), format!("{tz}\n").as_bytes(), 0o644) {
            notes.push(format!("write {tz_path}: {e}"));
        }
    }
    // Update /etc/localtime if matching zoneinfo file exists (Yocto / standard Linux)
    let zi_rel = canonical_zone.replace(' ', "_");
    let zi_path = crate::paths::p(&format!("/usr/share/zoneinfo/{zi_rel}"));
    if Path::new(&zi_path).exists() {
        let lt = crate::paths::p("/etc/localtime");
        let _ = fs::remove_file(&lt);
        if let Err(e) = std::os::unix::fs::symlink(&zi_path, &lt) {
            notes.push(format!("symlink /etc/localtime: {e}"));
        }
    }
    crate::tz::invalidate_cache();

    if ntp_changed {
        crate::timesync::settings_changed();
    }

    audit(
        ctx,
        format!(
            "system: hostname={} zone={} ntp={} servers={}",
            req.hostname,
            canonical_zone,
            req.ntp_enabled,
            req.ntp_servers.join(",")
        ),
    );
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(h: &str, z: &str, en: bool, servers: &[&str]) -> SystemReq {
        SystemReq {
            hostname: h.into(),
            zonename: z.into(),
            ntp_enabled: en,
            ntp_server: false,
            ntp_servers: servers.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn zone_table_resolves_standard_zones() {
        assert_eq!(tz_for_zone("UTC"), Some("UTC0"));
        assert_eq!(tz_for_zone("America/New_York"), Some("EST5EDT,M3.2.0,M11.1.0"));
        assert!(tz_for_zone("Mars/Olympus").is_none());
        assert!(zone_names().len() > 400);
    }

    #[test]
    fn validates_system_request() {
        assert_eq!(
            validate_system(&req(
                "gateway-test",
                "America/New York",
                true,
                &["0.pool.ntp.org", "time.cloudflare.com", "162.159.200.1"]
            ))
            .unwrap(),
            "EST5EDT,M3.2.0,M11.1.0"
        );
        assert_eq!(
            validate_system(&req("gateway-test", "America/New_York", true, &["time.cloudflare.com"]))
                .unwrap(),
            "EST5EDT,M3.2.0,M11.1.0"
        );
        assert!(validate_system(&req("bad.name", "UTC", false, &[])).is_err());
        assert!(validate_system(&req("-x", "UTC", false, &[])).is_err());
        assert!(validate_system(&req("ok", "Nowhere/City", false, &[])).is_err());
        assert!(validate_system(&req("ok", "UTC", true, &[])).is_err());
        assert!(validate_system(&req("ok", "UTC", true, &["-p evil"])).is_err());
        assert!(validate_system(&req("ok", "UTC", true, &["a.pool", "A.POOL"])).is_err());
        assert!(validate_system(&req("ok", "UTC", false, &[])).is_ok());
    }

    #[tokio::test]
    async fn post_system_persists_json_hostname_and_tz_without_uci() {
        let env = crate::paths::TestSandbox::new("system-pure-rust");
        env.write("/proc/sys/kernel/hostname", "old-host\n");
        let ctx = HttpCtx::for_tests(&env.root);
        let r = req("gateway-test", "America/New_York", true, &["time.cloudflare.com"]);
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let resp = post_system(State(ctx), Json(r)).await;
                assert_eq!(resp.status(), axum::http::StatusCode::OK);
                assert_eq!(
                    fs::read_to_string(crate::paths::p("/etc/hostname")).unwrap(),
                    "gateway-test\n"
                );
                assert_eq!(
                    fs::read_to_string(crate::paths::p("/proc/sys/kernel/hostname")).unwrap(),
                    "gateway-test\n"
                );
                assert_eq!(
                    fs::read_to_string(crate::paths::p("/etc/TZ")).unwrap(),
                    "EST5EDT,M3.2.0,M11.1.0\n"
                );
                assert_eq!(
                    fs::read_to_string(crate::paths::p("/tmp/TZ")).unwrap(),
                    "EST5EDT,M3.2.0,M11.1.0\n"
                );
                let cfg = load_system_config();
                assert_eq!(cfg.hostname, "gateway-test");
                assert_eq!(cfg.zonename, "America/New York");
                assert_eq!(cfg.ntp_servers, vec!["time.cloudflare.com"]);

                // The next boot brings the old name back; ours is set again, once.
                assert_eq!(restore_hostname(), None);
                fs::write(crate::paths::p("/proc/sys/kernel/hostname"), "old-host\n").unwrap();
                assert_eq!(restore_hostname().as_deref(), Some("gateway-test"));
                assert_eq!(restore_hostname(), None);
            })
            .await;
    }
}
