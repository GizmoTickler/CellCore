use std::{
    net::SocketAddr,
    time::Duration,
};

use axum::{
    Json,
    extract::{ConnectInfo, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::{
    http::HttpCtx,
    parsers::{parse_mbn_list, parse_scalar_at_value, validate_imei_luhn},
    profiles::{ProfileInput, delete_profile as remove_profile, toggle_profile_pause, upsert_profile_noting},
    smd::Priority,
    state::{AppState, save_json_atomic},
    telemetry::refresh_modem_snapshot,
};

const IMEI_BACKUP_PATH: &str = "/etc/cellcore/imei_backup.json";

use super::{auth::check_root_password, bootstrap::is_read_token, err_resp, radio::{note_raw_at_command, reported_bands}};

pub async fn get_capabilities(State(ctx): State<HttpCtx>, who: Option<axum::Extension<crate::http::AuthCtx>>) -> Response {
    let ext = crate::qmi::nas::latest_extended_radio();
    let modem = ctx.app.modem.read().await.clone();
    let sec_imei = ctx.app.secrets.read().await.imei.clone();

    let mfr = ext
        .device_mfr
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| modem.identity.manufacturer.clone());
    let model = ext
        .device_model
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| modem.identity.model.clone());
    let firmware_rev = ext
        .device_rev
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| modem.identity.revision.clone());
    let imei = ext
        .device_imei
        .filter(|s| !s.is_empty())
        .or_else(|| (!sec_imei.is_empty()).then_some(sec_imei))
        .unwrap_or_else(|| modem.identity.masked_imei.clone());
    let imei = if is_read_token(&who) { crate::parsers::mask_secret_id(&imei) } else { imei };

    let hal = crate::hal::select_vendor_hal(&mfr, &model);
    let at_port = crate::hal::probe_at_port();
    let supports_ab_slots = crate::firmware_ab::is_abctl_available();
    let supports_pdc_mbn = ext.updated_at_ms > 0 || crate::dataplane::is_native_mode();
    // Not reported over QMI yet: what the modem answered for its band settings.
    let known = |list: Vec<u16>, rat| {
        if list.is_empty() {
            super::modem_band_set(&super::reported_bands(&ctx.app), rat).iter().filter_map(|b| b.parse().ok()).collect()
        } else {
            list
        }
    };
    let caps = hal.capabilities(
        &model,
        &firmware_rev,
        &imei,
        known(ext.supported_lte_bands, super::BandRat::Lte),
        known(ext.supported_nr5g_bands, super::BandRat::SaNr5g),
        supports_pdc_mbn,
        supports_ab_slots,
        at_port,
    );

    Json(serde_json::json!({
        "vendor": caps.vendor,
        "manufacturer": mfr,
        "model": caps.model,
        "firmwareRev": caps.firmware_rev,
        "imei": caps.imei,
        "supportedLteBands": caps.supported_lte_bands,
        "supportedNr5gBands": caps.supported_nr5g_bands,
        "supportsCellLock": caps.supports_cell_lock,
        "supportsQnwcfg": caps.supports_qnwcfg,
        "supportsPdcMbn": caps.supports_pdc_mbn,
        "supportsAbSlots": caps.supports_ab_slots,
        "atPort": caps.at_port,
        "version": ctx.app.version,
    }))
    .into_response()
}

pub async fn post_modem_refresh(State(ctx): State<HttpCtx>) -> Response {
    super::invalidate_modem_read_caches(&ctx.app);
    refresh_modem_snapshot(&ctx.app, Priority::Interactive, false).await;
    Json(serde_json::json!({ "status": "success", "modem": *ctx.app.modem.read().await })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AtExecReq {
    pub(super) command: String,
    pub(super) timeout_secs: Option<u64>,
    /// Required (`true`) for commands the AT guard classifies as dangerous.
    #[serde(default)]
    pub(super) confirm: bool,
}

/// Maximum timeout (seconds) for standard raw AT console commands.
pub const MAX_CONSOLE_AT_TIMEOUT_SECS: u64 = 30;
/// Maximum timeout (seconds) for confirmed long-blocking RF scan commands (`AT+COPS=?`, `AT+QSCAN`).
pub const MAX_CONSOLE_SCAN_TIMEOUT_SECS: u64 = 60;

pub async fn post_modem_at(
    State(ctx): State<HttpCtx>,
    who: Option<axum::Extension<crate::http::AuthCtx>>,
    Json(body): Json<AtExecReq>,
) -> Response {
    let verdict = match crate::atguard::classify(&body.command) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    // The raw command never reaches the audit log: names, form and class only.
    let note = crate::audit::AuditNote(crate::atguard::audit_summary(&verdict));
    if verdict.class == crate::atguard::AtClass::Blocked {
        let mut resp = err_resp(
            StatusCode::FORBIDDEN,
            format!("Blocked AT command: {}", verdict.reason),
        );
        resp.extensions_mut().insert(note);
        return resp;
    }
    let is_scan = crate::atguard::is_long_blocking_scan(&verdict);
    if verdict.class == crate::atguard::AtClass::Dangerous || is_scan {
        // Dangerous lines include everything the guard does not recognise
        // (fail closed), which on this modem family covers vendor commands
        // that run shell code. Those stay with an interactive session; an
        // rw token may confirm a long scan but not a dangerous command.
        let is_token = who.as_ref().is_some_and(|w| w.0.token.is_some());
        if verdict.class == crate::atguard::AtClass::Dangerous && is_token {
            let mut resp = err_resp(
                StatusCode::FORBIDDEN,
                format!("Dangerous AT command: {}. API tokens cannot run it; use an interactive login session.", verdict.reason),
            );
            resp.extensions_mut().insert(note);
            return resp;
        }
        let may_operate = who.is_some();
        if !body.confirm || !may_operate {
            let label = if verdict.class == crate::atguard::AtClass::Dangerous {
                "Dangerous AT command"
            } else {
                "Long-blocking scan AT command"
            };
            let mut resp = (
                StatusCode::PRECONDITION_REQUIRED,
                Json(serde_json::json!({
                    "status": "error",
                    "error": format!("{label}: {}. Resend with confirm=true to run it.", verdict.reason),
                    "classification": verdict,
                })),
            )
                .into_response();
            resp.extensions_mut().insert(note);
            return resp;
        }
    }
    let (default_secs, max_secs) = if is_scan {
        (30, MAX_CONSOLE_SCAN_TIMEOUT_SECS)
    } else {
        (12, MAX_CONSOLE_AT_TIMEOUT_SECS)
    };
    let dur = Duration::from_secs(body.timeout_secs.unwrap_or(default_secs).clamp(1, max_secs));
    let _console_guard = ctx.app.begin_console_at(dur);
    let deadline = tokio::time::Instant::now() + dur;
    // The console may change the mode behind the band-lock checks' back
    // (before: a band write reading the cache meanwhile; after: one that
    // noted the mode while this command was queued).
    // A console write of the radio configuration waits for (and holds off)
    // the radio endpoints' read-plan-write, bounded by the caller's deadline.
    let _radio = if crate::radio::is_radio_write(&body.command) {
        match tokio::time::timeout_at(deadline, crate::radio::lock(&ctx.app)).await {
            Ok(guard) => Some(guard),
            Err(_) => {
                let mut resp = err_resp(
                    StatusCode::BAD_GATEWAY,
                    format!("AT command timed out ({}): radio busy", body.command),
                );
                resp.extensions_mut().insert(note);
                return resp;
            }
        }
    } else {
        None
    };
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    note_raw_at_command(&ctx.app, &body.command);
    // timeoutSecs is the caller's whole budget, time spent queued included.
    let mut exec = ctx.app.smd.exec_within(&body.command, Priority::Interactive, rem).await;
    if let Err(ref e) = exec
        && e.starts_with(crate::smd::NOT_SENT)
    {
        let rem_retry = deadline.saturating_duration_since(tokio::time::Instant::now());
        if !rem_retry.is_zero() {
            exec = ctx.app.smd.exec_within(&body.command, Priority::Interactive, rem_retry).await;
        }
    }
    note_raw_at_command(&ctx.app, &body.command);
    let mut resp = match exec {
        Ok(res) => Json(serde_json::json!({
            "command": res.command,
            "response": res.body,
            "status": if res.ok { "success" } else { "error" },
            "latencyMs": res.latency_ms,
            "classification": verdict,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    };
    resp.extensions_mut().insert(note);
    resp
}

pub async fn get_modem_secrets(State(ctx): State<HttpCtx>) -> Response {
    let sec = ctx.app.secrets.read().await.clone();
    Json(serde_json::json!({
        "imei": sec.imei,
        "iccid": sec.iccid,
        "imsi": sec.imsi,
        "phoneNumber": sec.phone_number,
        "previousImei": sec.previous_imei,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditImeiReq {
    imei: String,
    password: String,
    #[serde(default)]
    apply_now: bool,
}

pub async fn post_modem_imei(
    State(ctx): State<HttpCtx>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<EditImeiReq>,
) -> Response {
    let imei = body.imei.trim().to_string();
    if !validate_imei_luhn(&imei) {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "IMEI must be 15 digits passing Luhn checksum validation",
        );
    }
    match check_root_password(&ctx, peer.ip(), &body.password, "/api/v1/modem/imei", true).await {
        Ok(()) => {}
        Err(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
            return err_resp(StatusCode::FORBIDDEN, "Administrator password verification failed");
        }
        Err(resp) => return resp,
    }

    let current_imei = ctx.app.secrets.read().await.imei.clone();
    if !current_imei.is_empty() && validate_imei_luhn(&current_imei) && current_imei != imei {
        let backup = serde_json::json!({ "previousImei": &current_imei });
        let _ = save_json_atomic(IMEI_BACKUP_PATH, &backup, 0o600);
        ctx.app.secrets.write().await.previous_imei = Some(current_imei);
    }

    let at_cmd = format!("AT+EGMR=1,7,\"{imei}\"");
    match ctx.app.smd.exec(at_cmd, Priority::Interactive, Duration::from_secs(8)).await {
        Ok(res) if res.ok => {
            ctx.app.push_daemon_log("IMEI updated via authenticated session [REDACTED]");
            ctx.app.secrets.write().await.imei = imei;
            if body.apply_now {
                // The modem reads its identity when it starts; switching the radio off and on
                // is not a start.
                super::system::restart_gateway(&ctx.app, "IMEI change").await;
            } else {
                refresh_modem_snapshot(&ctx.app, Priority::Interactive, false).await;
            }
            Json(serde_json::json!({
                "status": "success",
                "message": if body.apply_now { "IMEI written; the gateway restarts now" } else { "IMEI written; the modem uses it after the next restart" },
            }))
            .into_response()
        }
        Ok(res) => err_resp(StatusCode::BAD_REQUEST, format!("Modem rejected IMEI change: {}", res.body)),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

pub async fn get_profiles(State(ctx): State<HttpCtx>) -> Response {
    // Legacy stored values (TTL "064", band 0) come back normalised, with a warning each.
    // The stored profiles (`uci`) and the three modem reads (one AT batch) are
    // independent, so they run together.
    let cmds: Vec<(String, Duration)> = vec![
        ("AT+QMBNCFG=\"List\"".into(), Duration::from_secs(5)),
        ("AT+QMBNCFG=\"AutoSel\"".into(), Duration::from_secs(4)),
        ("AT+CGDCONT?".into(), Duration::from_secs(4)),
    ];
    let ((profiles, warnings), at) = tokio::join!(
        crate::profiles::list_profiles_noting(),
        ctx.app.smd.exec_batch(cmds, Priority::Interactive)
    );
    let body = |i: usize| -> String {
        at.as_ref()
            .ok()
            .and_then(|v| v.get(i))
            .and_then(|r| r.as_ref().ok())
            .map(|r| r.body.clone())
            .unwrap_or_default()
    };
    let (mbn_raw, autosel_raw, apn_raw) = (body(0), body(1), body(2));
    let mbn_profiles = match crate::mbn_trial::list_profiles_pdc().await {
        Ok(list) if !list.is_empty() => list,
        _ => parse_mbn_list(&mbn_raw),
    };
    // `null` when the modem did not say: that is neither on nor off.
    let mbn_auto_sel = autosel_raw
        .contains("+QMBNCFG:")
        .then(|| parse_scalar_at_value(&autosel_raw, "+QMBNCFG:").split(',').next_back().is_some_and(|s| s.trim() == "1"));
    let in_use = crate::profiles::profile_in_use(&profiles, &ctx.app.secrets.read().await.iccid).map(|p| p.index);

    Json(serde_json::json!({
        "status": "success",
        "profiles": profiles,
        "warnings": warnings,
        "mbnProfiles": mbn_profiles,
        "mbnAutoSel": mbn_auto_sel,
        "profileInUse": in_use,
        "apnRaw": apn_raw,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileMutateReq {
    pub index: Option<usize>,
    #[serde(flatten)]
    pub profile: ProfileInput,
}

pub(super) fn profile_err(e: crate::profiles::ProfileError) -> Response {
    match e {
        crate::profiles::ProfileError::NotFound(_) => err_resp(StatusCode::NOT_FOUND, e.to_string()),
        crate::profiles::ProfileError::Invalid(m) => err_resp(StatusCode::BAD_REQUEST, m),
        crate::profiles::ProfileError::Tool(m) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, m),
    }
}

pub async fn post_profile(State(ctx): State<HttpCtx>, Json(body): Json<ProfileMutateReq>) -> Response {
    // Band lists are checked against what the modem reports (3GPP when unknown).
    let reported = reported_bands(&ctx.app);
    match upsert_profile_noting(body.index, body.profile, &reported, crate::profiles::ProfileOrigin::Api).await {
        Ok(warnings) => Json(serde_json::json!({ "status": "success", "warnings": warnings })).into_response(),
        Err(e) => profile_err(e),
    }
}

#[derive(Deserialize)]
pub struct IndexQuery {
    index: usize,
}

pub async fn delete_profile(Query(q): Query<IndexQuery>) -> Response {
    match remove_profile(q.index).await {
        Ok(()) => Json(serde_json::json!({ "status": "success" })).into_response(),
        Err(e) => profile_err(e),
    }
}

#[derive(Deserialize)]
pub struct PauseProfileReq {
    index: usize,
    paused: bool,
}

pub async fn post_profile_pause(Json(body): Json<PauseProfileReq>) -> Response {
    match toggle_profile_pause(body.index, body.paused).await {
        Ok(()) => Json(serde_json::json!({ "status": "success" })).into_response(),
        Err(e @ crate::profiles::ProfileError::Tool(_)) => profile_err(e),
        // A missing profile is a bad request here (the index comes from the body).
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MbnActionReq {
    pub(super) action: String,
    pub(super) profile_name: Option<String>,
    pub(super) enabled: Option<bool>,
    /// Keep-or-revert (see [`crate::mbn_trial`]): apply, restart the modem to
    /// load the change, and put the previous configuration back unless POST
    /// /api/v1/cellular/revert/confirm arrives within this many seconds of
    /// the link coming back.
    #[serde(default)]
    pub(super) confirm_seconds: Option<u32>,
    /// `true`: the same with the default window (90 s).
    #[serde(default)]
    pub(super) commit_confirm: Option<bool>,
}

pub async fn post_mbn(State(ctx): State<HttpCtx>, Json(body): Json<MbnActionReq>) -> Response {
    use crate::mbn_trial::MbnAction;
    let action = match body.action.as_str() {
        "autosel" => MbnAction::AutoSel(body.enabled.unwrap_or(false)),
        "select" => {
            let Some(name) = body.profile_name.filter(|s| !s.is_empty() && !s.contains(['"', '\n', '\r'])) else {
                return err_resp(StatusCode::BAD_REQUEST, "Invalid MBN profile name");
            };
            MbnAction::Select(name)
        }
        "deactivate" => MbnAction::Deactivate,
        _ => return err_resp(StatusCode::BAD_REQUEST, "Unsupported MBN action"),
    };
    let window = match crate::revert::requested_window(body.confirm_seconds, body.commit_confirm) {
        Ok(w) => w,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    if let Some(secs) = window {
        return post_mbn_trial(&ctx.app, action, secs).await;
    }
    let op_lease = match crate::handlers::acquire_operator_radio_lease(&ctx.app).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::CONFLICT, e),
    };
    let _radio = crate::radio::lock(&ctx.app).await;
    if let Err(e) = crate::revert::refuse_while_pending(&ctx.app, None, crate::revert::TrialKind::Mbn) {
        return err_resp(StatusCode::CONFLICT, e);
    }
    if let Err(e) = op_lease.check(false) {
        return err_resp(StatusCode::CONFLICT, format!("MBN change cancelled or superseded ({e:?})"));
    }
    match crate::mbn_trial::apply_action(&ctx.app, &action).await {
        Ok(body) => {
            let _ = op_lease.finish_with_fallback(crate::safety::Terminal::Completed);
            Json(serde_json::json!({ "status": "success", "response": body })).into_response()
        }
        Err((true, e)) => err_resp(StatusCode::BAD_GATEWAY, e),
        Err((false, e)) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

/// An MBN change on trial: snapshot, write-ahead record, the command, the
/// trial (stage `restarting`), then the modem restart that loads it. The keep
/// window starts once the modem is back and the link has had its chance.
pub(super) async fn post_mbn_trial(app: &AppState, action: crate::mbn_trial::MbnAction, secs: u32) -> Response {
    use crate::revert::{Parts, Stage, Trial, TrialKind};
    let op_lease = match crate::handlers::acquire_operator_radio_lease(app).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::CONFLICT, e),
    };
    let radio = crate::radio::lock(app).await;
    if let Err(e) = crate::revert::refuse_while_pending(app, Some(secs), TrialKind::Mbn) {
        return err_resp(StatusCode::CONFLICT, e);
    }
    let before = match crate::mbn_trial::read(app).await {
        Ok(b) => b,
        Err(e) => {
            return err_resp(
                StatusCode::BAD_GATEWAY,
                format!("The current carrier configuration could not be read ({e}), so it could not be restored afterwards. Nothing was changed; try again, or apply without a confirm window"),
            );
        }
    };
    let target = action.target(&before);
    // Already in effect: nothing to load, nothing to judge.
    if target.same_setting(&before) && (target.auto_sel || target.selected == before.activated) {
        return Json(serde_json::json!({
            "status": "success",
            "unchanged": true,
            "pendingRevert": crate::revert::pending_value(app),
        }))
        .into_response();
    }
    let parts = || Parts { mbn: Some(Trial::new(before.clone(), target.clone())), ..Default::default() };
    let prepared = match crate::revert::prepare(app, &["mbn"], secs, parts()).await {
        Ok(()) => true,
        Err(e) => {
            app.push_daemon_log(format!(
                "Refusing MBN trial because rollback record could not be stored ({e})"
            ));
            return crate::handlers::rollback_storage_507();
        }
    };
    let cmd = action.command();
    let reply = match crate::mbn_trial::apply_action(app, &action).await {
        Ok(r) => r,
        Err((false, msg)) => {
            if prepared {
                crate::revert::abandon(app).await;
            }
            return err_resp(StatusCode::BAD_REQUEST, format!("{msg}. Nothing was changed"));
        }
        Err((true, msg)) => {
            // The reply was lost: the command may have taken effect. Keep it
            // on trial (without a restart) so the countdown puts the previous
            // selection back unless it is kept.
            let mut p = parts();
            if let Some(t) = p.mbn.as_mut() {
                t.partial = true;
            }
            let pending = crate::revert::arm(app, &["mbn"], secs, p, Stage::Window).await.unwrap_or_else(|_| crate::revert::pending_value(app));
            let mut v = serde_json::json!({ "status": "error", "error": msg });
            v["pendingRevert"] = pending;
            return (StatusCode::BAD_GATEWAY, Json(v)).into_response();
        }
    };
    let pending = match crate::revert::arm(app, &["mbn"], secs, parts(), Stage::Restarting).await {
        Ok(v) => v,
        Err(e) => {
            app.push_daemon_log(format!(
                "MBN change applied, but post-write rollback storage failed ({e}); skipping restart and initiating repair"
            ));
            drop(radio);
            drop(op_lease);
            let _ = crate::revert::revert_now(app, "armStorageFailed").await;
            let mut v = crate::revert::status_json(app);
            v["status"] = serde_json::json!("error");
            v["code"] = serde_json::json!("rollback_storage");
            v["restarting"] = serde_json::json!(false);
            v["error"] = serde_json::json!(format!(
                "The rollback record could not be stored after the MBN write ({e}); modem restart aborted and repair started"
            ));
            return (StatusCode::INSUFFICIENT_STORAGE, Json(v)).into_response();
        }
    };
    app.audit.event("cellular", "mbn", format!("{cmd} on trial ({secs}s window), modem restart"));
    let restarted = crate::mbn_trial::restart_modem(app).await;
    drop(radio);
    drop(op_lease);
    if let Err(e) = restarted {
        app.push_daemon_log(format!("MBN change on trial: the modem could not be restarted to load it ({e}); putting the previous selection back"));
        crate::revert::revert_now(app, "restartFailed").await;
        let mut v = crate::revert::status_json(app);
        v["status"] = serde_json::json!("error");
        v["error"] = serde_json::json!(format!(
            "The modem could not be restarted to load the new carrier configuration ({e}); the previous selection was put back"
        ));
        return (StatusCode::BAD_GATEWAY, Json(v)).into_response();
    }
    Json(serde_json::json!({
        "status": "success",
        "response": reply,
        "restarting": true,
        "pendingRevert": pending,
    }))
    .into_response()
}


/// Clear cached SIM identity (`iccid`, `imsi`, `spn`) and record the monotonic
/// Clear cached SIM state and refresh `sim_switched_at_ms` without triggering a
/// dataplane reconnect (used when callers gate reconnect via `RecoveryCoordinator`).
pub async fn post_sim_slot_state(app: &AppState) {
    {
        let mut sec = app.secrets.write().await;
        sec.iccid.clear();
        sec.imsi.clear();
    }
    *app.spn_cache.write().await = (String::new(), String::new(), String::new());
    app.last_sim_slot.store(0, std::sync::atomic::Ordering::Release);
    let switched_ms = crate::state::mono_ms();
    app.sim_switched_at_ms
        .store(switched_ms, std::sync::atomic::Ordering::Release);
    crate::dataplane::note_sim_epoch_change(switched_ms);
    // The cached reads (`simSlot`, `apnRaw`, bands) describe the other SIM.
    super::forget_radio_mode(app);
}

/// SIM-switch timestamp so the next telemetry poll immediately re-queries
/// `AT+ICCID` / `AT+CIMI` and syncs the matching `QuecProfile`.
pub async fn post_sim_slot(app: &AppState) {
    post_sim_slot_state(app).await;
    // The data session belongs to the SIM that is gone.
    let _ = crate::dataplane::trigger_native_reconnect_if_active().await;
}


pub async fn get_sms_inbox(State(ctx): State<HttpCtx>) -> Response {
    crate::qmi::wms::get_sms_inbox(State(ctx)).await
}

#[derive(Deserialize)]
pub struct SendSmsReq {
    phone: String,
    message: String,
}

pub async fn post_sms_send(State(ctx): State<HttpCtx>, Json(body): Json<SendSmsReq>) -> Response {
    let wms_req = crate::qmi::wms::SendSmsReq {
        phone: body.phone,
        message: body.message,
    };
    crate::qmi::wms::post_sms_send(State(ctx), Json(wms_req)).await
}

#[derive(Deserialize)]
pub struct DeleteSmsReq {
    indices: Vec<i32>,
    #[serde(default)]
    storage: Option<String>,
}

pub async fn delete_sms(State(ctx): State<HttpCtx>, Json(body): Json<DeleteSmsReq>) -> Response {
    let wms_req = crate::qmi::wms::DeleteSmsReq {
        indices: body.indices,
        storage: body.storage,
    };
    crate::qmi::wms::delete_sms_handler(State(ctx), Json(wms_req)).await
}

