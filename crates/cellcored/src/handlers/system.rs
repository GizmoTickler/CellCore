use std::{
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
    state::{ETC_QM_DIR, redact_sensitive, save_json_atomic_async},
    proc_exec::run_cmd,
};

use super::{SETTINGS_JSON_PATH, err_resp};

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

pub async fn get_logs(State(ctx): State<HttpCtx>, Query(q): Query<LogsQuery>) -> Response {
    let limit = q.lines.unwrap_or(100).clamp(10, 500);
    let src = q.source.as_deref().unwrap_or("system");
    let src_lower = src.to_ascii_lowercase();
    let raw_lines: Vec<String> = if matches!(src_lower.as_str(), "cellcore" | "daemon" | "quecmanager") {
        let mut lines: Vec<String> = ctx.app.daemon_logs.read().await.iter().cloned().collect();
        if let Ok(syslog) = run_cmd("logread", &[], Duration::from_secs(3)).await {
            for l in syslog.lines() {
                let low = l.to_ascii_lowercase();
                if low.contains("cellcore") || low.contains("cellcored") {
                    let red = redact_sensitive(l);
                    if !lines.contains(&red) {
                        lines.push(red);
                    }
                }
            }
        }
        lines
    } else {
        // Read full ring and filter high-frequency Qualcomm vendor netlink debug chatter
        // (`qms` / `LOWI` `RTM_NEWLINK` spam) BEFORE truncating to `limit`.
        run_cmd("logread", &[], Duration::from_secs(4))
            .await
            .unwrap_or_default()
            .lines()
            .filter(|l| {
                !(l.contains("|QMS|")
                    || l.contains("|QMS_BASE_MODULE|")
                    || l.contains("[LOWINetlinkSocketReceiver]"))
            })
            .map(redact_sensitive)
            .collect()
    };
    let needle = q.search.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let filtered: Vec<String> = raw_lines
        .into_iter()
        .filter(|l| needle.is_empty() || l.to_ascii_lowercase().contains(&needle))
        .rev()
        .take(limit)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    Json(serde_json::json!({ "logs": filtered, "source": src })).into_response()
}

pub async fn get_maintenance(State(ctx): State<HttpCtx>) -> Response {
    let s = ctx.app.settings.read().await.clone();
    let has_smtp = Path::new(&crate::paths::p("/etc/msmtprc")).exists();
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
        let _ = save_json_atomic_async(SETTINGS_JSON_PATH, snap, 0o600).await;
    }
    if let Some((cfg, recip)) = smtp {
        // 0600 from creation: the file holds the SMTP password.
        if let Err(e) = crate::state::atomic_write(Path::new("/etc/msmtprc"), cfg.as_bytes(), 0o600) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
        let _ = crate::state::atomic_write(
            Path::new("/etc/cellcore_alert_recipient"),
            format!("{recip}\n").as_bytes(),
            0o600,
        );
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
    crate::obs::set_boot_reason("reboot from the web UI");
    crate::telemetry::flush_persistent_state(&ctx.app).await;
    tokio::spawn(async {
        let _ = run_cmd("sync", &[], Duration::from_secs(3)).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = run_cmd("/sbin/reboot", &[], Duration::from_secs(3)).await;
    });
    Json(serde_json::json!({ "status": "rebooting" })).into_response()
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
                return (
                    StatusCode::PRECONDITION_REQUIRED,
                    Json(serde_json::json!({
                        "status": "error",
                        "error": format!("Confirmation required: pass confirm: \"{expected_phrase}\""),
                        "code": "confirm_required",
                        "confirm": expected_phrase,
                        "requiredConfirm": expected_phrase,
                    })),
                )
                    .into_response();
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
    let _ = save_json_atomic_async(SETTINGS_JSON_PATH, snap.clone(), 0o600).await;
    Json(serde_json::json!({ "status": "success", "settings": snap })).into_response()
}

