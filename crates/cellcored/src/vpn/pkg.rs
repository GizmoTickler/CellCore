//! Install / upgrade the VPN packages, detached from the daemon exactly like
//! the OTA installer (own session, own log, result written by the script
//! itself), so a slow cellular download never blocks a request and survives a
//! daemon restart.
//!
//! Nothing is installed unless opkg signature checking is on. Packages that
//! come from the CellCore feed are installed only as the exact `.ipk` named
//! (file name and SHA-256) by the feed index verified against the key pinned
//! in the daemon, so a package of the same name in another feed can never be
//! picked instead. For those, `opkg update` only refreshes the lists used to
//! resolve dependencies: one unreachable or unverifiable feed among several
//! makes it exit non-zero, which is logged and does not stop the install of
//! the verified file (opkg itself refuses when a dependency is missing).
//! Packages installed by name from the distribution feeds do need a clean
//! `opkg update`.

use std::path::{Path, PathBuf};

use axum::{Json, extract::State, response::Response};
use serde::{Deserialize, Serialize};

use super::paths;
use crate::{
    admin::{audit, bad, conflict, exec::KIB, mutate_lock, ok, server},
    auth::now_secs,
    http::HttpCtx,
};

/// Packages this page may install.
pub const ALLOWED: &[&str] = &["tailscale-tiny", "wgcf", "wireguard-tools", "kmod-wireguard"];

/// The subset that ships in the CellCore feed. These are pinned to the
/// verified index; the others come from the distribution feeds.
pub const FROM_CELLCORE_FEED: &[&str] = &["tailscale-tiny", "wgcf"];

/// Where a package job gets its package from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The distribution feeds, by name, through opkg.
    SystemFeeds,
    /// One exact file from the CellCore feed.
    Pinned { url: String, sha256: String, filename: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Job {
    pub state: String,
    pub package: String,
    pub action: String,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub exit_code: Option<i32>,
    pub pid: Option<u32>,
    pub installed_after: Option<String>,
    pub message: Option<String>,
}

fn job_file() -> PathBuf {
    paths().run.join("pkg-job.json")
}

fn log_file() -> PathBuf {
    paths().run.join("pkg-job.log")
}

fn pid_alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.rsplit(')').next().unwrap_or("").trim_start().starts_with('Z'))
}

pub fn read_job() -> Option<Job> {
    let mut j: Job = serde_json::from_slice(&std::fs::read(job_file()).ok()?).ok()?;
    if j.state == "running" && !j.pid.is_some_and(pid_alive) && j.pid.is_some() {
        j.state = "failed".into();
        j.message = Some("Installer stopped before reporting a result".into());
    }
    Some(j)
}

pub fn job_json() -> serde_json::Value {
    let tail: Vec<String> = std::fs::read_to_string(log_file())
        .unwrap_or_default()
        .lines()
        .rev()
        .take(30)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(str::to_string)
        .collect();
    serde_json::json!({ "job": read_job(), "log": tail })
}

pub fn job_running() -> bool {
    read_job().is_some_and(|j| j.state == "running")
}

/// `$6` = `system` | `pinned`; for `pinned`, `$7`-`$9` are the URL, the
/// expected SHA-256 and the file name. `$10` is an extra PATH entry (empty in
/// production; tests point it at their fake tools).
const SCRIPT: &str = r#"
status="$1"; opkg="$2"; action="$3"; pkg="$4"; started="$5"; mode="$6"; url="$7"; sha="$8"; name="$9"
[ -n "${10}" ] && PATH="${10}:$PATH"
msg=""
rc=1
echo "[$(date)] opkg update"
upd=0
"$opkg" update || upd=1
if [ "$upd" -ne 0 ] && [ "$mode" != "pinned" ]; then
  msg="opkg update failed; nothing was installed"
  echo "[$(date)] ERROR: $msg"
elif [ "$mode" = "pinned" ]; then
  [ "$upd" -eq 0 ] || echo "[$(date)] WARNING: opkg update reported a failure (a feed is unreachable or its signature did not verify); continuing because $name is pinned by the signed CellCore index"
  dl="${status%/*}/vpn-dl.$$"
  rm -rf "$dl"; mkdir -p "$dl"
  echo "[$(date)] downloading $name from the verified CellCore feed ($url)"
  dl_ok=0
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 20 --max-time 300 -o "$dl/$name" "$url" && dl_ok=1
  elif command -v uclient-fetch >/dev/null 2>&1; then
    uclient-fetch -T 60 -q -O "$dl/$name" "$url" && dl_ok=1
  elif command -v wget >/dev/null 2>&1; then
    wget -T 60 -q -O "$dl/$name" "$url" && dl_ok=1
  fi
  if [ "$dl_ok" -ne 1 ] || [ ! -f "$dl/$name" ]; then
    msg="failed to download $name; nothing was installed"
    echo "[$(date)] ERROR: $msg"
  else
    got=$(sha256sum "$dl/$name" 2>/dev/null | awk '{print $1}' | tr 'A-Z' 'a-z')
    if [ -n "$got" ] && [ "$got" = "$sha" ]; then
      echo "[$(date)] verified SHA-256 ($got); opkg install $name"
      "$opkg" install "$dl/$name"
      rc=$?
      if [ "$rc" -ne 0 ] && [ "$upd" -ne 0 ]; then
        msg="opkg install of $name failed after opkg update reported a failure; a dependency may be unavailable until every configured feed updates"
      fi
    else
      msg="SHA-256 mismatch for $name; nothing was installed"
      echo "[$(date)] ERROR: SHA-256 mismatch for $name (expected $sha, got ${got:-missing})"
    fi
  fi
  rm -rf "$dl"
elif [ "$action" = "upgrade" ]; then
  echo "[$(date)] opkg upgrade $pkg"; "$opkg" upgrade "$pkg"
  rc=$?
else
  echo "[$(date)] opkg install $pkg"; "$opkg" install "$pkg"
  rc=$?
fi
ver=$("$opkg" list-installed "$pkg" | sed -n "s/^$pkg - \([^ ]*\).*/\1/p" | head -n 1)
st=failed; if [ "$rc" -eq 0 ] && [ -n "$ver" ]; then st=succeeded; fi
echo "[$(date)] opkg exited $rc; installed: ${ver:-none} -> $st"
if [ -n "$msg" ]; then msg_json="\"$msg\""; else msg_json="null"; fi
printf '{"state":"%s","package":"%s","action":"%s","startedAt":%s,"finishedAt":%s,"exitCode":%s,"installedAfter":"%s","message":%s}\n' \
  "$st" "$pkg" "$action" "$started" "$(date +%s)" "$rc" "$ver" "$msg_json" > "$status.tmp" && mv "$status.tmp" "$status"
"#;

/// The opkg binary and extra PATH entry the detached script uses (fake tools
/// in tests, nothing extra in production).
fn script_tools() -> (String, String) {
    #[cfg(test)]
    if let Some(d) = crate::admin::exec::BIN_OVERRIDE.read().ok().and_then(|g| g.clone()) {
        let p = d.join("opkg");
        if p.is_file() {
            return (p.display().to_string(), d.display().to_string());
        }
    }
    ("opkg".into(), String::new())
}

/// Refuse to install anything while opkg would accept unsigned feeds.
fn require_signature_checking() -> Result<String, String> {
    let conf = std::fs::read_to_string(paths().opkg_conf).map_err(|e| format!("read opkg.conf: {e}"))?;
    if !crate::ota::opkg_enforces_signatures(&conf) {
        return Err("opkg signature checking is off (no `option check_signature` in /etc/opkg.conf); refusing to install packages. `cellctl reconcile` turns it back on.".into());
    }
    Ok(conf)
}

/// Decide where `package` comes from. For CellCore-feed packages this
/// downloads and verifies the feed index and pins the exact file.
pub async fn resolve_source(package: &str) -> Result<Source, String> {
    if !ALLOWED.contains(&package) {
        return Err(format!("{package} is not a VPN package"));
    }
    let conf = require_signature_checking()?;
    if !FROM_CELLCORE_FEED.contains(&package) {
        return Ok(Source::SystemFeeds);
    }
    let custom = std::fs::read_to_string(paths().custom_feeds).unwrap_or_default();
    let feed_url = crate::ota::feed_url_from_conf(&conf, &custom)?;
    let idx = crate::ota::fetch_verified_index_at(&feed_url).await?;
    let version = crate::ota::newest(&crate::ota::index_versions(&idx.text, package))
        .ok_or_else(|| format!("The signed CellCore feed does not offer {package}"))?;
    let meta = crate::ota::parse_pkg_metadata(&idx.text, package, &version)?;
    Ok(Source::Pinned {
        url: format!("{}/{}", idx.feed_url.trim_end_matches('/'), meta.filename),
        sha256: meta.sha256,
        filename: meta.filename,
    })
}

pub fn start_job(package: &str, action: &str, source: &Source) -> Result<Job, String> {
    if !ALLOWED.contains(&package) {
        return Err(format!("{package} is not a VPN package"));
    }
    if !matches!(action, "install" | "upgrade") {
        return Err("action must be install or upgrade".into());
    }
    if FROM_CELLCORE_FEED.contains(&package) != matches!(source, Source::Pinned { .. }) {
        return Err(format!("{package} has the wrong package source"));
    }
    if job_running() {
        return Err("Another package job is still running".into());
    }
    if crate::ota::upgrade_running() {
        return Err("A CellCore update is running; try again when it finishes".into());
    }
    let started = now_secs();
    let mut job = Job { state: "running".into(), package: package.into(), action: action.into(), started_at: started, ..Default::default() };
    let _ = std::fs::create_dir_all(paths().run);
    let _ = std::fs::write(log_file(), b"");
    crate::state::atomic_write_tmpfs(&job_file(), &serde_json::to_vec(&job).unwrap_or_default(), 0o644)?;
    let jf = job_file().display().to_string();
    let (opkg, extra_path) = script_tools();
    let started_s = started.to_string();
    let (mode, url, sha, name) = match source {
        Source::SystemFeeds => ("system", "", "", ""),
        Source::Pinned { url, sha256, filename } => ("pinned", url.as_str(), sha256.as_str(), filename.as_str()),
    };
    let pid = crate::ota::spawn_detached(
        SCRIPT,
        &[&jf, &opkg, action, package, &started_s, mode, url, sha, name, &extra_path],
        Path::new(&log_file()),
        None,
    )?;
    job.pid = Some(pid);
    if read_job().is_some_and(|j| j.state == "running") {
        let _ = crate::state::atomic_write_tmpfs(&job_file(), &serde_json::to_vec(&job).unwrap_or_default(), 0o644);
    }
    if package.starts_with("tailscale") {
        super::tailscale::forget_flags();
    }
    Ok(job)
}

async fn installed(pkg: &str) -> Option<String> {
    let out = crate::admin::exec::run_ok("opkg", &["list-installed", pkg], 10, 64 * KIB).await.ok()?;
    crate::ota::newest(&crate::ota::parse_opkg_versions(&out, pkg))
}

pub async fn get_packages() -> Response {
    let mut list = Vec::new();
    for p in ALLOWED {
        list.push(serde_json::json!({ "name": p, "installed": installed(p).await }));
    }
    ok(serde_json::json!({ "packages": list, "job": job_json() }))
}

#[derive(Deserialize)]
pub struct PkgReq {
    package: String,
    action: String,
}

pub async fn post_package(State(ctx): State<HttpCtx>, Json(req): Json<PkgReq>) -> Response {
    if !ALLOWED.contains(&req.package.as_str()) {
        return bad(format!("Only {} can be installed here", ALLOWED.join(", ")));
    }
    if !matches!(req.action.as_str(), "install" | "upgrade") {
        return bad("action must be install or upgrade");
    }
    let _g = mutate_lock().await;
    if job_running() {
        return conflict("Another package job is still running");
    }
    let source = match resolve_source(&req.package).await {
        Ok(s) => s,
        Err(e) => {
            audit(&ctx, format!("vpn: opkg {} {} refused: {e}", req.action, req.package));
            return conflict(e);
        }
    };
    match start_job(&req.package, &req.action, &source) {
        Ok(j) => {
            let from = match &source {
                Source::SystemFeeds => "distribution feeds".to_string(),
                Source::Pinned { filename, sha256, .. } => format!("{filename} sha256 {} from the verified CellCore feed", crate::ota::audit_hash(sha256)),
            };
            audit(&ctx, format!("vpn: opkg {} {} started ({from})", req.action, req.package));
            ok(serde_json::json!({ "status": "started", "job": j }))
        }
        Err(e) if e.contains("running") => conflict(e),
        Err(e) => server(e),
    }
}
