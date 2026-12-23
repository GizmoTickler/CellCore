use std::{
    collections::HashSet,
    fs,
    path::Path,
    time::Duration,
};

use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::{
    http::HttpCtx,
    reconcile::{run_boot_reconcile, set_usb_gadget_enabled},
    state::{ETC_QM_DIR, redact_sensitive},
    proc_exec::run_cmd,
};

use super::err_resp;

pub async fn get_system_internals(State(ctx): State<HttpCtx>) -> Response {
    Json(ctx.app.internals.read().await.clone()).into_response()
}

#[derive(Deserialize)]
pub struct UsbGadgetReq {
    enabled: bool,
}

pub async fn post_usb_gadget(State(ctx): State<HttpCtx>, Json(body): Json<UsbGadgetReq>) -> Response {
    match set_usb_gadget_enabled(body.enabled) {
        Ok(udc) => {
            ctx.app.internals.write().await.usb_udc = udc.clone();
            Json(serde_json::json!({ "status": "success", "usbUdc": udc })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn post_reconcile(State(ctx): State<HttpCtx>) -> Response {
    let enf = ctx.enforce_uhttpd_loopback;
    let report = tokio::task::spawn_blocking(move || run_boot_reconcile(enf))
        .await
        .unwrap_or_default();
    ctx.app.internals.write().await.last_reconcile = Some(report.clone());
    Json(serde_json::json!({ "status": "success", "report": report })).into_response()
}

#[derive(Deserialize)]
pub struct LogsQuery {
    source: Option<String>,
    lines: Option<usize>,
    search: Option<String>,
}

/// High-frequency Qualcomm vendor netlink chatter (`qms` / `LOWI`
/// `RTM_NEWLINK` lines), left out of an unfiltered log view.
fn is_vendor_chatter(l: &str) -> bool {
    l.contains("|QMS|") || l.contains("|QMS_BASE_MODULE|") || l.contains("[LOWINetlinkSocketReceiver]")
}

/// The newest `limit` lines of the system log, oldest first and redacted, and
/// how many vendor lines were left out of the ring. With a search nothing is
/// left out: it runs over every line. `needle` is lower case and is matched
/// against the redacted text, so it cannot be used to probe what was redacted.
fn select_system_lines(ring: &str, needle: &str, limit: usize) -> (Vec<String>, usize) {
    let mut out: Vec<String> = if needle.is_empty() {
        ring.lines().rev().filter(|l| !is_vendor_chatter(l)).take(limit).map(redact_sensitive).collect()
    } else {
        ring.lines()
            .rev()
            .map(redact_sensitive)
            .filter(|l| l.to_ascii_lowercase().contains(needle))
            .take(limit)
            .collect()
    };
    out.reverse();
    let hidden = if needle.is_empty() { ring.lines().filter(|l| is_vendor_chatter(l)).count() } else { 0 };
    (out, hidden)
}

/// The daemon's own log followed by its syslog lines not already in it.
fn select_daemon_lines(own: Vec<String>, syslog: &str, needle: &str, limit: usize) -> Vec<String> {
    let mut seen: HashSet<String> = own.iter().cloned().collect();
    let mut lines = own;
    for l in syslog.lines() {
        // Also matches "cellcored".
        if l.to_ascii_lowercase().contains("cellcore") {
            let red = redact_sensitive(l);
            if seen.insert(red.clone()) {
                lines.push(red);
            }
        }
    }
    lines.retain(|l| needle.is_empty() || l.to_ascii_lowercase().contains(needle));
    lines.split_off(lines.len().saturating_sub(limit))
}

pub async fn get_logs(State(ctx): State<HttpCtx>, Query(q): Query<LogsQuery>) -> Response {
    let limit = q.lines.unwrap_or(100).clamp(10, 500);
    let src = q.source.as_deref().unwrap_or("system");
    let src_lower = src.to_ascii_lowercase();
    let needle = q.search.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let (logs, hidden) = if matches!(src_lower.as_str(), "cellcore" | "daemon" | "quecmanager") {
        let own: Vec<String> = ctx.app.daemon_logs.read().await.iter().cloned().collect();
        let syslog = run_cmd("logread", &[], Duration::from_secs(3)).await.unwrap_or_default();
        (select_daemon_lines(own, &syslog, &needle, limit), 0)
    } else {
        let ring = run_cmd("logread", &[], Duration::from_secs(4)).await.unwrap_or_default();
        select_system_lines(&ring, &needle, limit)
    };
    Json(serde_json::json!({ "logs": logs, "source": src, "hiddenVendorLines": hidden })).into_response()
}

#[cfg(test)]
mod log_tests {
    use super::*;

    const RING: &str = "a kernel: one\n\
        b qms: |QMS| RTM_NEWLINK 1\n\
        c lowi: [LOWINetlinkSocketReceiver] RTM_NEWLINK 2\n\
        d modem: imsi 310260123456789 attached\n\
        e qms: |QMS_BASE_MODULE| RTM_NEWLINK 3\n\
        f kernel: two\n";

    #[test]
    fn vendor_lines_are_counted_when_hidden_and_always_searchable() {
        let (lines, hidden) = select_system_lines(RING, "", 10);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(hidden, 3);
        assert_eq!(lines[1], "d modem: imsi [REDACTED_ID] attached");
        // Newest lines win, oldest first.
        assert_eq!(select_system_lines(RING, "", 1).0, vec!["f kernel: two"]);

        let (found, hidden) = select_system_lines(RING, "rtm_newlink", 10);
        assert_eq!(found.len(), 3, "a search reaches vendor lines: {found:?}");
        assert_eq!(hidden, 0);
        assert_eq!(select_system_lines(RING, "|qms|", 10).0.len(), 1);
        // A search cannot confirm what was redacted, only find the marker.
        assert!(select_system_lines(RING, "310260", 10).0.is_empty());
        assert_eq!(select_system_lines(RING, "[redacted_id]", 10).0.len(), 1);
    }

    #[test]
    fn daemon_lines_are_deduplicated_and_limited() {
        let own = vec!["x cellcored: boot".to_string(), "own only".to_string()];
        let syslog = "x cellcored: boot\ny other: no\nz CellCore: hi\nz CellCore: hi\n";
        assert_eq!(
            select_daemon_lines(own.clone(), syslog, "", 10),
            vec!["x cellcored: boot", "own only", "z CellCore: hi"]
        );
        assert_eq!(select_daemon_lines(own.clone(), syslog, "", 1), vec!["z CellCore: hi"]);
        assert_eq!(select_daemon_lines(own, syslog, "boot", 10), vec!["x cellcored: boot"]);
    }
}

pub async fn get_maintenance(State(ctx): State<HttpCtx>) -> Response {
    let s = ctx.app.settings.read().await.clone();
    let has_smtp = crate::obs::mail_account_set();
    let recip = fs::read_to_string(crate::paths::p("/etc/cellcore_alert_recipient"))
        .unwrap_or_default()
        .trim()
        .to_string();
    Json(serde_json::json!({
        "scheduledReboot": {
            "enabled": s.scheduled_reboot_enabled,
            "time": s.scheduled_reboot_time,
            "days": s.scheduled_reboot_days,
        },
        "alerts": {
            "smtpConfigured": has_smtp,
            "recipient": recip,
        }
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaintenanceReq {
    scheduled_reboot_enabled: Option<bool>,
    scheduled_reboot_time: Option<String>,
    scheduled_reboot_days: Option<Vec<String>>,
    smtp_sender: Option<String>,
    smtp_password: Option<String>,
    smtp_recipient: Option<String>,
}

pub const WEEKDAYS: [&str; 7] = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];

/// Scheduled-reboot days: lower-case weekday names, each at most once.
pub fn clean_reboot_days(days: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for d in days {
        let l = d.trim().to_ascii_lowercase();
        if !WEEKDAYS.contains(&l.as_str()) {
            return Err(format!("Unknown reboot day {:?} (use weekday names, e.g. sunday)", d.chars().take(16).collect::<String>()));
        }
        if !out.contains(&l) {
            out.push(l);
        }
    }
    Ok(out)
}

pub async fn post_maintenance(State(ctx): State<HttpCtx>, Json(body): Json<MaintenanceReq>) -> Response {
    // Validate everything before writing anything.
    let time = match body.scheduled_reboot_time.as_deref() {
        Some(t) => match crate::profiles::parse_hhmm(t) {
            Some(m) => Some(format!("{:02}:{:02}", m / 60, m % 60)),
            None => return err_resp(StatusCode::BAD_REQUEST, "Reboot time must be HH:MM (24 h)"),
        },
        None => None,
    };
    let days = match body.scheduled_reboot_days.as_deref().map(clean_reboot_days) {
        Some(Ok(d)) => Some(d),
        Some(Err(e)) => return err_resp(StatusCode::BAD_REQUEST, e),
        None => None,
    };
    if body.scheduled_reboot_enabled == Some(true) && days.as_ref().is_some_and(|d| d.is_empty()) {
        return err_resp(StatusCode::BAD_REQUEST, "Pick at least one day for the scheduled reboot");
    }
    let smtp = match (body.smtp_sender.as_deref(), body.smtp_password.as_deref(), body.smtp_recipient.as_deref()) {
        (None, None, None) => None,
        (Some(sender), Some(pass), Some(recip)) => {
            let cfg = match build_msmtprc(sender, pass) {
                Ok(c) => c,
                Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
            };
            let recip = recip.trim();
            if !is_plain_email(recip) {
                return err_resp(StatusCode::BAD_REQUEST, "Invalid recipient address");
            }
            Some((cfg, recip.to_string()))
        }
        _ => return err_resp(StatusCode::BAD_REQUEST, "SMTP needs sender, password and recipient together"),
    };

    if let Some(en) = body.scheduled_reboot_enabled {
        let snap = {
            let mut s = ctx.app.settings.write().await;
            s.scheduled_reboot_enabled = en;
            if let Some(t) = time {
                s.scheduled_reboot_time = t;
            }
            if let Some(d) = days {
                s.scheduled_reboot_days = d;
            }
            s.clone()
        };
        if let Some(resp) = super::save_settings(snap).await {
            return resp;
        }
    }
    if let Some((cfg, recip)) = smtp {
        // 0600 from creation: the file holds the SMTP password.
        if let Err(e) = crate::state::atomic_write(Path::new("/etc/msmtprc"), cfg.as_bytes(), 0o600) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
        if let Err(e) = crate::state::atomic_write(
            Path::new("/etc/cellcore_alert_recipient"),
            format!("{recip}\n").as_bytes(),
            0o600,
        ) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    }
    Json(serde_json::json!({ "status": "success" })).into_response()
}

/// A bare address: no whitespace/control characters (so nothing can start a
/// new msmtprc directive), one '@', sane length.
pub fn is_plain_email(s: &str) -> bool {
    s.len() <= 254
        && s.matches('@').count() == 1
        && !s.starts_with('@')
        && !s.ends_with('@')
        && !s.starts_with('-')
        && s.chars().all(|c| !c.is_whitespace() && !c.is_control() && !matches!(c, '"' | '#' | '\\' | '\'' | '`' | ',' | ';' | '<' | '>' | '(' | ')'))
}

pub fn build_msmtprc(sender: &str, password: &str) -> Result<String, String> {
    let sender = sender.trim();
    if !is_plain_email(sender) {
        return Err("Invalid sender address".into());
    }
    if password.is_empty() || password.len() > 256 || password.chars().any(|c| c.is_control()) {
        return Err("Invalid SMTP password".into());
    }
    if password != password.trim() {
        return Err("SMTP password must not start or end with whitespace".into());
    }
    Ok(format!(
        "defaults\nauth on\ntls on\ntls_trust_file /etc/ssl/certs/ca-certificates.crt\n\naccount default\nhost smtp.gmail.com\nport 587\nfrom {sender}\nuser {sender}\npassword {password}\n"
    ))
}

pub async fn post_reboot(State(ctx): State<HttpCtx>) -> Response {
    restart_gateway(&ctx.app, "reboot from the web UI").await;
    Json(serde_json::json!({ "status": "rebooting" })).into_response()
}

/// Restart the gateway a moment from now, so that the caller's answer still gets out.
pub(super) async fn restart_gateway(app: &crate::state::AppState, reason: &str) {
    crate::obs::set_boot_reason(reason);
    crate::telemetry::flush_persistent_state(app).await;
    tokio::spawn(async {
        let _ = run_cmd("sync", &[], Duration::from_secs(3)).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = run_cmd("/sbin/reboot", &[], Duration::from_secs(3)).await;
    });
}

pub async fn get_ota(State(ctx): State<HttpCtx>) -> Response {
    Json(crate::ota::ota_info(&ctx.app.build_package, &ctx.app.version).await).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtaReq {
    action: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    confirm: Option<String>,
    #[serde(default)]
    allow_downgrade: bool,
}

fn ota_confirm_required(phrase: &str) -> Response {
    (
        StatusCode::PRECONDITION_REQUIRED,
        Json(serde_json::json!({
            "status": "error",
            "error": format!("Confirmation required: pass confirm: \"{phrase}\""),
            "code": "confirm_required",
            "confirm": phrase,
            "requiredConfirm": phrase,
        })),
    )
        .into_response()
}

/// `POST /api/v1/system/ota/bundle`: the signed `.tar.gz` of a release, for a gateway that cannot
/// reach the feed. Checked and kept; `action: "upgradeBundle"` installs it.
pub async fn post_ota_bundle(State(ctx): State<HttpCtx>, body: axum::body::Bytes) -> Response {
    if body.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "The file is empty");
    }
    match crate::paths::spawn_blocking(move || crate::ota::stage_uploaded_bundle(&body)).await {
        Ok(Ok(v)) => {
            ctx.app.push_daemon_log(format!("Signed update file uploaded: {} {}", v["package"].as_str().unwrap_or(""), v["version"].as_str().unwrap_or("")));
            Json(serde_json::json!({ "status": "ok", "bundle": v })).into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::UNPROCESSABLE_ENTITY, format!("The file was not accepted: {e}")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("upload task failed: {e}")),
    }
}

pub async fn post_ota(State(ctx): State<HttpCtx>, Json(body): Json<OtaReq>) -> Response {
    match body.action.as_str() {
        "check" => {
            if crate::ota::upgrade_running() {
                return err_resp(StatusCode::CONFLICT, "An upgrade is running; check again when it finishes");
            }
            let rec = crate::ota::check_feed().await;
            let mut info = crate::ota::ota_info(&ctx.app.build_package, &ctx.app.version).await;
            if let Some(obj) = info.as_object_mut() {
                obj.insert("status".into(), serde_json::json!(if rec.ok { "success" } else { "error" }));
                obj.insert("check".into(), serde_json::to_value(&rec).unwrap_or_default());
            }
            if rec.ok {
                Json(info).into_response()
            } else {
                let msg = rec.error.clone().unwrap_or_else(|| "Feed check failed".into());
                (StatusCode::BAD_GATEWAY, Json(serde_json::json!({ "status": "error", "error": msg, "info": info }))).into_response()
            }
        }
        // Native verified self-upgrade (Ed25519 + SHA-256).
        "upgrade" => {
            let expected_phrase = if body.allow_downgrade { "DOWNGRADE" } else { "UPGRADE" };
            if body.confirm.as_deref().map(str::trim) != Some(expected_phrase) {
                return ota_confirm_required(expected_phrase);
            }
            let (pkg, _) = crate::ota::find_qm_package_status();
            match crate::ota::trigger_verified_self_upgrade(
                &pkg,
                body.version.as_deref(),
                body.allow_downgrade,
            )
            .await
            {
                Ok(st) => (StatusCode::ACCEPTED, Json(serde_json::json!({ "status": "started", "upgrade": st }))).into_response(),
                Err(e) => err_resp(StatusCode::CONFLICT, &e),
            }
        }
        // The signed bundle uploaded with POST /system/ota/bundle.
        "upgradeBundle" => {
            let phrase = if body.allow_downgrade { "DOWNGRADE" } else { "UPGRADE" };
            if body.confirm.as_deref().map(str::trim) != Some(phrase) {
                return ota_confirm_required(phrase);
            }
            match crate::ota::install_uploaded_bundle(body.allow_downgrade).await {
                Ok(st) => (StatusCode::ACCEPTED, Json(serde_json::json!({ "status": "started", "upgrade": st }))).into_response(),
                Err(e) => err_resp(StatusCode::CONFLICT, &e),
            }
        }
        _ => err_resp(StatusCode::BAD_REQUEST, "Unknown OTA action"),
    }
}

pub async fn get_settings(State(ctx): State<HttpCtx>) -> Response {
    Json(ctx.app.settings.read().await.clone()).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsReq {
    temperature_unit: Option<String>,
    measurement_unit: Option<String>,
    https_redirect: Option<bool>,
    antenna_labels: Option<[String; 4]>,
}

pub async fn post_settings(State(ctx): State<HttpCtx>, Json(body): Json<SettingsReq>) -> Response {
    let snap = {
        let mut s = ctx.app.settings.write().await;
        if let Some(t) = body.temperature_unit
            && matches!(t.as_str(), "celsius" | "fahrenheit")
        {
            s.temperature_unit = t;
        }
        if let Some(m) = body.measurement_unit
            && matches!(m.as_str(), "mi" | "km")
        {
            s.measurement_unit = m;
        }
        if let Some(r) = body.https_redirect {
            s.https_redirect = r;
            ctx.app
                .https_redirect_cached
                .store(r, std::sync::atomic::Ordering::Release);
        }
        if let Some(labels) = body.antenna_labels {
            s.antenna_labels = labels.map(|l| crate::state::sanitize_antenna_label(&l));
        }
        s.clone()
    };
    let etc_dir = crate::paths::p(ETC_QM_DIR);
    let _ = tokio::task::spawn_blocking(move || fs::create_dir_all(&etc_dir)).await;
    if let Some(resp) = super::save_settings(snap.clone()).await {
        return resp;
    }
    Json(serde_json::json!({ "status": "success", "settings": snap })).into_response()
}

