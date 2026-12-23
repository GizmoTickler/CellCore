use std::time::Duration;

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::{
    auth::now_secs,
    http::HttpCtx,
    parsers::parse_reg_state,
    smd::Priority,
    speedtest::{SPEEDTEST_HISTORY_PATH, start_speedtest, stop_speedtest},
    state::{AppState, save_json_atomic_async},
    telemetry::{OwnLink, current_own_link, icmp_ping_once},
};

use super::err_resp;

/// has lost every cell (the NAS state lingers until its timers run out), so a
/// registered stat alone is not trusted: when the modem's last poll reports no
/// serving cell (`revert::no_serving_cell`, the same test the keep guard's
/// `link_down` uses) the row says searching and fails.
pub(crate) fn registration_row(
    c5greg: crate::parsers::RegStateInfo,
    cereg: crate::parsers::RegStateInfo,
    no_serving_cell: bool,
) -> (bool, String) {
    let registered = |s: Option<i32>| matches!(s, Some(1) | Some(5));
    let reg_ok = registered(c5greg.stat) || registered(cereg.stat);
    if reg_ok && no_serving_cell {
        return (false, "Searching (no serving cell)".into());
    }
    let detail = if c5greg.stat.is_some() { c5greg.label } else { cereg.label };
    (reg_ok, detail)
}

/// The health page's SIM row from the cached QMI card status. No answer from
/// the modem is not a missing card: a registered modem has a working SIM.
pub(crate) fn sim_row(uim: Option<&crate::qmi::uim::UimCardStatus>, registered: bool) -> (bool, &'static str) {
    let Some(uim) = uim else {
        return if registered {
            (true, "In use (registered)")
        } else {
            (false, "Unknown (no SIM answer from the modem)")
        };
    };
    let app = |state: &str| uim.slots.iter().any(|s| s.card_state == "present" && s.app_state == state);
    if app("ready") {
        (true, "CPIN READY")
    } else if app("puk1-req") {
        (false, "PUK required")
    } else if app("pin1-req") {
        (false, "PIN required")
    } else if uim.slots.iter().any(|s| s.card_state == "present") {
        (false, "SIM not ready")
    } else if uim.slots.iter().any(|s| s.card_state == "error") {
        (false, "SIM card error")
    } else {
        (false, "No SIM detected")
    }
}

/// The "Upstream Reachability" row. Not tested, and not a fault, when the gateway has no address
/// of its own to test with.
async fn upstream_row(state: &AppState) -> (bool, String) {
    let target = match current_own_link(state).await {
        OwnLink::Any => "8.8.8.8",
        OwnLink::Ipv6Only => "2001:4860:4860::8888",
        OwnLink::Nothing => return (true, "Not tested: the address belongs to the passthrough device".into()),
    };
    match icmp_ping_once(target, 9001).await {
        Ok(_) => (true, format!("{target} Reachable")),
        Err(_) => (false, format!("{target} Unreachable")),
    }
}

pub async fn get_health(State(ctx): State<HttpCtx>) -> Response {
    let native_mode = crate::dataplane::is_native_mode();
    let dp_snap = crate::dataplane::current_snapshot().await;
    let qrtr_ready = dp_snap.qrtr.available && (dp_snap.uim.is_some() || dp_snap.nas_sys.is_some());

    let ((sim_ok, sim_detail), c5greg, cereg, wwan_up, (icmp_ok, icmp_detail)) = if qrtr_ready {
        // Zero-AT fast path: derive SIM, registration, and WWAN bearer from cached QRTR QMI + netlink.
        crate::obs::perf::record_read_cache_hit();
        let (icmp, wwan_live) = tokio::join!(
            upstream_row(&ctx.app),
            tokio::task::spawn_blocking(crate::netlink::detect_active_rmnet_wan_live)
        );
        let sim = sim_row(
            dp_snap.uim.as_ref(),
            dp_snap.nas_sys.as_ref().is_some_and(|s| s.registered),
        );
        let mk_reg = |stat: i32, label: &str| crate::parsers::RegStateInfo {
            stat: Some(stat),
            label: label.to_string(),
            tac: String::new(),
            cell_id: String::new(),
        };
        let (c5greg, cereg) = match dp_snap.nas_sys.as_ref() {
            Some(s) if s.registered && s.nr5g_ps_attached => (mk_reg(1, "Registered (Home)"), mk_reg(0, "Not Registered")),
            Some(s) if s.registered && s.lte_ps_attached => (mk_reg(0, "Not Registered"), mk_reg(1, "Registered (Home)")),
            Some(s) if s.registered => (mk_reg(1, "Registered (Home)"), mk_reg(1, "Registered (Home)")),
            Some(_) => (mk_reg(2, "Searching"), mk_reg(2, "Searching")),
            None => (
                crate::parsers::RegStateInfo { stat: None, label: "Unknown".into(), tac: String::new(), cell_id: String::new() },
                crate::parsers::RegStateInfo { stat: None, label: "Unknown".into(), tac: String::new(), cell_id: String::new() },
            ),
        };
        let wwan_up = wwan_live.ok().flatten().is_some();
        (sim, c5greg, cereg, wwan_up, icmp)
    } else {
        crate::obs::perf::record_read_cache_miss();
        let mut cmds = vec![
            ("AT+CPIN?".into(), Duration::from_secs(4)),
            ("AT+C5GREG=2;+C5GREG?".into(), Duration::from_secs(4)),
            ("AT+CEREG=2;+CEREG?".into(), Duration::from_secs(4)),
        ];
        if !native_mode {
            cmds.push(("AT+QMAP=\"WWAN\"".into(), Duration::from_secs(4)));
        }
        let (res, icmp) = tokio::join!(
            ctx.app.smd.exec_batch(cmds, Priority::Interactive),
            upstream_row(&ctx.app)
        );
        let res = res.ok();
        let b = |i: usize| -> String {
            res.as_ref()
                .and_then(|v| v.get(i))
                .and_then(|r| r.as_ref().ok())
                .map(|r| r.body.clone())
                .unwrap_or_default()
        };
        let answered = res.as_ref().and_then(|v| v.first()).is_some_and(|r| r.is_ok());
        let sim = if b(0).contains("READY") {
            (true, "CPIN READY")
        } else if answered {
            (false, "Check SIM")
        } else {
            sim_row(None, false)
        };
        let c5greg = parse_reg_state(&b(1));
        let cereg = parse_reg_state(&b(2));
        let wwan_up = if native_mode {
            tokio::task::spawn_blocking(crate::netlink::detect_active_rmnet_wan_live)
                .await
                .ok()
                .flatten()
                .is_some()
        } else {
            b(3).contains("1,")
        };
        (sim, c5greg, cereg, wwan_up, icmp)
    };
    let wwan_label = if native_mode { "Native WWAN Session" } else { "QMAP WWAN Session" };
    let no_cell = crate::revert::no_serving_cell(&*ctx.app.modem.read().await);
    let (reg_ok, reg_detail) = registration_row(c5greg, cereg, no_cell);

    let at_channel = crate::at_recovery::status_json(
        ctx.app.smd.stats(),
        crate::state::mono_ms(),
        crate::safemode::active(),
        crate::obs::failover::is_active(),
    );
    let (at_ok, at_detail) = crate::at_recovery::health_check(&at_channel);

    let checks = vec![
        serde_json::json!({ "label": "AT Command Channel", "ok": at_ok, "detail": at_detail }),
        serde_json::json!({ "label": "SIM Card Status", "ok": sim_ok, "detail": sim_detail }),
        serde_json::json!({ "label": "5G NR Registration", "ok": reg_ok, "detail": reg_detail }),
        serde_json::json!({ "label": wwan_label, "ok": wwan_up, "detail": if wwan_up { "Data Bearer UP" } else { "Disconnected" } }),
        serde_json::json!({ "label": "Upstream Reachability", "ok": icmp_ok, "detail": icmp_detail }),
    ];
    let passed = checks
        .iter()
        .filter(|c| c.get("ok").and_then(|x| x.as_bool()) == Some(true))
        .count();
    let total = checks.len();
    Json(serde_json::json!({ "checks": checks, "passed": passed, "total": total, "atChannel": at_channel })).into_response()
}

pub(super) fn is_secret_diag_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k.contains("imei")
        || k.contains("iccid")
        || k.contains("imsi")
        || k.contains("phone")
        || k.contains("msisdn")
        || k.contains("token")
        || k.contains("password")
        || k.contains("passwd")
        || k.contains("secret")
        || k.contains("apikey")
        || k.contains("api_key")
        || k.contains("privatekey")
        || k.contains("private_key")
        || k.contains("authkey")
        || k.contains("webhook")
}

pub(super) fn redact_diag_json(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(crate::state::redact_sensitive(&s)),
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(redact_diag_json).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_secret_diag_key(&k) {
                    continue;
                }
                out.insert(k, redact_diag_json(v));
            }
            serde_json::Value::Object(out)
        }
        other => other,
    }
}

pub(crate) async fn build_diagnostics_snapshot(app: &crate::state::AppState) -> serde_json::Value {
    let generated_at = now_secs();
    let modem = app.modem.read().await.clone();
    let internals = app.internals.read().await.clone();
    let dev_uptime = app.device_uptime.read().await.uptime_seconds;
    let uptime_secs = if dev_uptime > 0 {
        dev_uptime
    } else {
        crate::ipc::read_proc_uptime_secs()
    };
    let trial_boot_active =
        crate::paths::spawn_blocking(crate::firmware_ab::read_trialboot_status)
            .await
            .ok()
            .flatten();
    let dp = crate::dataplane::current_snapshot().await;
    let dp_warnings: Vec<String> = dp
        .warnings
        .iter()
        .map(|w| crate::state::redact_sensitive(w))
        .collect();
    let failover = crate::obs::failover::status_json();
    let (lw_enabled, lw_runtime) = {
        let enabled = app.settings.read().await.quecwatch_enabled;
        let rt = app.quecwatch.read().await.clone();
        (enabled, rt)
    };
    let recent_events: Vec<serde_json::Value> = {
        let evs = crate::obs::lock(&crate::obs::obs().events).query(None, &[], 25);
        evs.into_iter()
            .map(|ev| {
                let detail = if ev.kind == crate::obs::EventKind::SmsReceived {
                    serde_json::json!({ "redacted": true })
                } else {
                    redact_diag_json(ev.detail)
                };
                serde_json::json!({
                    "id": ev.id,
                    "ts": ev.ts,
                    "type": ev.kind,
                    "severity": ev.severity,
                    "title": crate::state::redact_sensitive(&ev.title),
                    "detail": detail,
                })
            })
            .collect()
    };

    serde_json::json!({
        "version": app.version,
        "generatedAt": generated_at,
        "uptimeSecs": uptime_secs,
        "bootSlot": internals.boot_slot,
        "trialBootActive": trial_boot_active,
        "serving": modem.serving,
        "carriers": modem.carriers,
        "mimo": modem.mimo,
        "thermals": modem.thermals,
        "dataplane": {
            "mode": dp.mode,
            "supervisorState": dp.supervisor_state,
            "wdsV4State": dp.wds_v4.state,
            "wdsV6State": dp.wds_v6.state,
            "v4Usable": dp.v4_usable,
            "v6Usable": dp.v6_usable,
            "v4ProbeFailures": dp.v4_probe_failures,
            "v6ProbeFailures": dp.v6_probe_failures,
            "wdsTxDrops": dp.wds_tx_drops,
            "wdsRxDrops": dp.wds_rx_drops,
            "wdsTxOverflows": dp.wds_tx_overflows,
            "wdsRxOverflows": dp.wds_rx_overflows,
            "ipaOffload": dp.kernel.ipa_offload,
            "ipaIpptActive": dp.ipa_ippt_active,
            "sfeLoaded": dp.sfe_loaded,
            "qrtrSsrCount": dp.qrtr.ssr_count,
            "indicationsReceived": dp.indications_received,
            "reconnectAttempts": dp.reconnect_attempts,
            "netlinkUpdates": dp.netlink_updates,
            "warnings": dp_warnings,
        },
        "failover": failover,
        "linkWatch": {
            "enabled": lw_enabled,
            "runtime": lw_runtime,
        },
        "recentEvents": recent_events,
    })
}

pub async fn get_diagnostics_snapshot(State(ctx): State<HttpCtx>) -> Response {
    Json(build_diagnostics_snapshot(&ctx.app).await).into_response()
}

pub async fn get_quecwatch(State(ctx): State<HttpCtx>) -> Response {
    let s = ctx.app.settings.read().await.clone();
    let rt = ctx.app.quecwatch.read().await.clone();
    Json(serde_json::json!({
        "enabled": s.quecwatch_enabled,
        "config": {
            "pingTarget": s.quecwatch_target,
            "pingInterval": s.quecwatch_interval_sec,
            "pingFailures": s.quecwatch_failures,
            "maxRetries": s.quecwatch_max_retries,
            "connectionRefresh": s.quecwatch_connection_refresh,
            "autoSimFailover": s.quecwatch_auto_sim_failover,
            "preferredSimSlot": s.preferred_sim_slot,
            "simFailbackMins": s.sim_failback_mins,
            "highLatencyMonitoring": s.quecwatch_high_latency,
            "latencyCeiling": s.quecwatch_latency_ceiling,
        },
        "runtime": rt,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkWatchUpdateReq {
    enabled: bool,
    ping_target: Option<String>,
    ping_interval: Option<u64>,
    ping_failures: Option<u32>,
    max_retries: Option<u32>,
    connection_refresh: Option<bool>,
    auto_sim_failover: Option<bool>,
    #[serde(default, alias = "preferred_sim_slot")]
    preferred_sim_slot: Option<u8>,
    #[serde(default, alias = "sim_failback_mins")]
    sim_failback_mins: Option<u64>,
    high_latency_monitoring: Option<bool>,
    latency_ceiling: Option<u64>,
}

pub async fn post_quecwatch(State(ctx): State<HttpCtx>, Json(body): Json<LinkWatchUpdateReq>) -> Response {
    let target = match body.ping_target.as_deref().filter(|x| !x.trim().is_empty()).map(clean_ping_target) {
        Some(Ok(h)) => Some(h),
        Some(Err(e)) => return err_resp(StatusCode::BAD_REQUEST, e),
        None => None,
    };
    if let Some(slot) = body.preferred_sim_slot
        && slot > 2
    {
        return err_resp(StatusCode::BAD_REQUEST, "preferredSimSlot must be 0 (none), 1, or 2");
    }
    let snap = {
        let mut s = ctx.app.settings.write().await;
        s.quecwatch_enabled = body.enabled;
        if let Some(t) = target {
            s.quecwatch_target = t;
        }
        if let Some(i) = body.ping_interval {
            s.quecwatch_interval_sec = i.clamp(15, 3600);
        }
        if let Some(f) = body.ping_failures {
            s.quecwatch_failures = f.clamp(1, 20);
        }
        if let Some(r) = body.max_retries {
            s.quecwatch_max_retries = r.clamp(1, 20);
        }
        if let Some(v) = body.connection_refresh {
            s.quecwatch_connection_refresh = v;
        }
        if let Some(v) = body.auto_sim_failover {
            s.quecwatch_auto_sim_failover = v;
        }
        if let Some(slot) = body.preferred_sim_slot {
            s.preferred_sim_slot = slot;
        }
        if let Some(mins) = body.sim_failback_mins {
            s.sim_failback_mins = mins.clamp(1, 1440);
        }
        if let Some(v) = body.high_latency_monitoring {
            s.quecwatch_high_latency = v;
        }
        if let Some(v) = body.latency_ceiling {
            s.quecwatch_latency_ceiling = v.clamp(20, 2000);
        }
        s.clone()
    };
    if let Some(resp) = super::save_settings(snap).await {
        return resp;
    }
    Json(serde_json::json!({ "status": "success" })).into_response()
}

#[derive(Deserialize)]
pub struct WindowQuery {
    window: Option<String>,
}

pub async fn get_latency(State(ctx): State<HttpCtx>, Query(q): Query<WindowQuery>) -> Response {
    let w = q.window.as_deref().unwrap_or("realtime");
    let data = match w {
        "hourly" => ctx.app.ping_hourly.read().await.iter().cloned().collect::<Vec<_>>(),
        "twelvehour" => ctx.app.ping_twelvehour.read().await.iter().cloned().collect::<Vec<_>>(),
        "daily" => ctx.app.ping_daily.read().await.iter().cloned().collect::<Vec<_>>(),
        _ => ctx.app.ping_realtime.read().await.iter().cloned().collect::<Vec<_>>(),
    };
    let s = ctx.app.settings.read().await.clone();
    Json(serde_json::json!({
        "window": w,
        "data": data,
        "config": {
            "enabled": s.ping_enabled,
            "host": s.ping_host,
            "interval": s.ping_interval_sec,
            "keepAlive": s.keep_alive_enabled,
        }
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencyCfgReq {
    enabled: Option<bool>,
    host: Option<String>,
    interval: Option<u64>,
    keep_alive: Option<bool>,
}

/// Ping / health-check target: a host name or an IP literal, never a flag.
pub fn clean_ping_target(raw: &str) -> Result<String, String> {
    let h = raw.trim();
    if crate::admin::validate::is_net_target(h) {
        Ok(h.to_string())
    } else {
        Err("Host must be a host name, IPv4 or IPv6 address".into())
    }
}

pub async fn post_latency(State(ctx): State<HttpCtx>, Json(body): Json<LatencyCfgReq>) -> Response {
    let host = match body.host.as_deref().filter(|x| !x.trim().is_empty()).map(clean_ping_target) {
        Some(Ok(h)) => Some(h),
        Some(Err(e)) => return err_resp(StatusCode::BAD_REQUEST, e),
        None => None,
    };
    let snap = {
        let mut s = ctx.app.settings.write().await;
        if let Some(v) = body.enabled {
            s.ping_enabled = v;
        }
        if let Some(h) = host {
            s.ping_host = h;
        }
        if let Some(i) = body.interval {
            s.ping_interval_sec = i.clamp(2, 60);
        }
        if let Some(k) = body.keep_alive {
            s.keep_alive_enabled = k;
        }
        s.clone()
    };
    if let Some(resp) = super::save_settings(snap).await {
        return resp;
    }
    Json(serde_json::json!({ "status": "success" })).into_response()
}

/// Neither engine has a server list (Cloudflare is anycast; M-Lab picks the
/// nearest machine per run).
pub async fn get_speedtest_servers() -> Response {
    let servers = crate::speedtest::list_servers().await;
    Json(serde_json::json!({ "status": "success", "servers": servers })).into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpeedtestStartReq {
    server_id: Option<i64>,
    engine: Option<String>,
}

pub async fn post_speedtest_start(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let req = if body.is_empty() {
        SpeedtestStartReq::default()
    } else {
        let ct = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let mime = ct.split(';').next().unwrap_or("").trim();
        if !mime.eq_ignore_ascii_case("application/json")
            && !mime.to_ascii_lowercase().ends_with("+json")
        {
            return err_resp(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Content-Type must be application/json",
            );
        }
        match serde_json::from_slice::<SpeedtestStartReq>(&body) {
            Ok(v) => v,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {e}")),
        }
    };
    let engine = match crate::speedtest::parse_start(req.engine.as_deref(), req.server_id) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    match start_speedtest(ctx.app.clone(), engine).await {
        Ok(()) => Json(serde_json::json!({ "status": "started" })).into_response(),
        Err(e) => err_resp(StatusCode::CONFLICT, e),
    }
}

pub async fn post_speedtest_stop(State(ctx): State<HttpCtx>) -> Response {
    let _ = stop_speedtest(&ctx.app).await;
    Json(serde_json::json!({ "status": "stopped" })).into_response()
}

pub async fn get_speedtest_history(State(ctx): State<HttpCtx>) -> Response {
    let live = ctx.app.speedtest_live.read().await.clone();
    let history = ctx.app.speedtest_history.read().await.clone();
    Json(serde_json::json!({ "live": live, "history": history })).into_response()
}

pub async fn delete_speedtest_history(State(ctx): State<HttpCtx>) -> Response {
    let snap = {
        let mut hist = ctx.app.speedtest_history.write().await;
        hist.clear();
        hist.clone()
    };
    let _ = save_json_atomic_async(SPEEDTEST_HISTORY_PATH, snap, 0o600).await;
    Json(serde_json::json!({ "status": "success" })).into_response()
}

