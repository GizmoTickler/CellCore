use axum::{
    Json,
    extract::State,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::http::HttpCtx;

use super::auth::setup_required;

/// What the login screen may show before authentication: the radio
/// technology and one coarse signal tier, computed here. Nothing that
/// identifies the unit, the subscriber or the cell (model, operator, bands,
/// bandwidths, per-antenna readings). A dedicated shape, so new snapshot
/// fields never become public by default.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PublicPreview<'a> {
    rat: Option<&'a str>,
    signal_tier: Option<&'static str>,
}

/// Lower bounds, best first, as in `src/lib/signal.ts` (`SIGNAL_BANDS`).
pub(super) const RSRP_BANDS: [(&str, f64); 3] = [("excellent", -85.0), ("strong", -98.0), ("fair", -108.0)];
pub(super) const SINR_BANDS: [(&str, f64); 3] = [("excellent", 15.0), ("strong", 8.0), ("fair", 0.0)];
pub(super) const TIER_ORDER: [&str; 4] = ["excellent", "strong", "fair", "weak"];

pub(super) fn mean_reading(values: &[Option<f64>]) -> Option<f64> {
    let nums: Vec<f64> = values.iter().flatten().copied().filter(|v| v.is_finite()).collect();
    (!nums.is_empty()).then(|| (nums.iter().sum::<f64>() / nums.len() as f64 * 10.0).round() / 10.0)
}

pub(super) fn tier_of(bands: &[(&'static str, f64); 3], v: Option<f64>) -> Option<&'static str> {
    let v = v?;
    Some(bands.iter().find(|(_, min)| v >= *min).map_or("weak", |(t, _)| *t))
}

/// The login screen's overall tier, the same rule as the console's
/// `overallTier`: the worse of the RSRP tier and the SINR tier of the
/// antenna means; RSRP alone when there is no SINR; none without RSRP.
pub(crate) fn public_signal_tier(rsrp: &[Option<f64>], sinr: &[Option<f64>]) -> Option<&'static str> {
    let r = tier_of(&RSRP_BANDS, mean_reading(rsrp))?;
    let Some(s) = tier_of(&SINR_BANDS, mean_reading(sinr)) else { return Some(r) };
    let rank = |t: &str| TIER_ORDER.iter().position(|x| *x == t).unwrap_or(3);
    Some(if rank(r) >= rank(s) { r } else { s })
}

pub async fn get_public_preview(State(ctx): State<HttpCtx>) -> Response {
    let m = ctx.app.modem.read().await;
    let registered = crate::telemetry::is_modem_registered(m.serving.as_ref());
    Json(PublicPreview {
        rat: m.mimo.rat.as_deref().filter(|_| registered),
        signal_tier: if registered { public_signal_tier(&m.mimo.rsrp, &m.mimo.sinr) } else { None },
    })
    .into_response()
}

fn json_bytes_resp<T: serde::Serialize>(payload: &T) -> Response {
    match serde_json::to_vec(payload) {
        Ok(buf) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            axum::body::Bytes::from(buf),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            axum::body::Bytes::from_static(br#"{"status":"error","error":"serialization failed"}"#),
        )
            .into_response(),
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PulseLinkWatch<'a> {
    enabled: bool,
    state: &'a str,
    retry: u32,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PulseCellLock<'a> {
    active: bool,
    bypassed: bool,
    /// A lock is stored; `active` says whether it is in force right now.
    saved: bool,
    bypass_reason: &'a str,
    pci: Option<u32>,
    earfcn: Option<u32>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PulseDsp {
    tmd_throttling: bool,
    sar_state: u32,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PulseWarp<'a> {
    mode: &'a str,
    usable: bool,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PulseTailscale {
    enabled: bool,
    running: bool,
    logged_in: bool,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PulseCloudflared {
    enabled: bool,
    running: bool,
    ha_connections: u32,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct OverviewPulseResp<'a> {
    link_watch: PulseLinkWatch<'a>,
    cell_lock: PulseCellLock<'a>,
    dsp: PulseDsp,
    warp: PulseWarp<'a>,
    tailscale: PulseTailscale,
    cloudflared: PulseCloudflared,
}

pub async fn get_overview_pulse(State(ctx): State<HttpCtx>) -> Response {
    let (lw_enabled, cl_saved, cl_active, cl_pci, cl_earfcn) = {
        let s = ctx.app.settings.read().await;
        let saved = !s.cell_lock_nr5g.is_empty() || !s.cell_lock_lte.is_empty() || !s.cell_lock_nr_arfcn.is_empty();
        let active = saved && crate::profiles::cell_lock_in_force(&ctx.app, &s);
        let (nr, lte) = crate::telemetry::target_cell_lock_params(&s);
        let chosen = nr.or(lte);
        let pci = chosen.and_then(|(p, _)| u32::try_from(p).ok());
        let earfcn = chosen.and_then(|(_, a)| a.and_then(|v| u32::try_from(v).ok()));
        (s.quecwatch_enabled, saved, active, pci, earfcn)
    };
    let qw = ctx.app.quecwatch.read().await;
    let lw_state: &str = if !lw_enabled && qw.status.is_empty() {
        "disabled"
    } else {
        &qw.status
    };
    let lw_retry = qw.retry;
    let cl_bypassed = ctx
        .app
        .cell_lock_bypassed
        .load(std::sync::atomic::Ordering::Acquire);
    let cl_bypass_reason = crate::state::CellLockBypassReason::from_u8(
        ctx.app
            .cell_lock_bypass_reason
            .load(std::sync::atomic::Ordering::Acquire),
    )
    .as_str();
    let (dsp_throttling, dsp_sar_state) = {
        let d = ctx.app.dsp_telemetry.read().await;
        (d.any_throttling, d.sar_rf_state.unwrap_or(0))
    };
    let warp_mode = crate::vpn::current_mode().as_str();
    let warp_usable = crate::vpn::runtime().usable;
    let ts = crate::vpn::cached_tailscale_pulse();
    let (cf_enabled, cf_running, cf_ha_connections) = {
        let i = ctx.app.internals.read().await;
        (
            i.cloudflared_present,
            i.cloudflared_running,
            u32::try_from(i.cloudflared_ha_connections).unwrap_or(u32::MAX),
        )
    };

    let resp = OverviewPulseResp {
        link_watch: PulseLinkWatch {
            enabled: lw_enabled,
            state: lw_state,
            retry: lw_retry,
        },
        cell_lock: PulseCellLock {
            active: cl_active,
            bypassed: cl_bypassed,
            saved: cl_saved,
            bypass_reason: cl_bypass_reason,
            pci: cl_pci,
            earfcn: cl_earfcn,
        },
        dsp: PulseDsp {
            tmd_throttling: dsp_throttling,
            sar_state: dsp_sar_state,
        },
        warp: PulseWarp {
            mode: warp_mode,
            usable: warp_usable,
        },
        tailscale: PulseTailscale {
            enabled: ts.enabled,
            running: ts.running,
            logged_in: ts.logged_in,
        },
        cloudflared: PulseCloudflared {
            enabled: cf_enabled,
            running: cf_running,
            ha_connections: cf_ha_connections,
        },
    };
    let out = json_bytes_resp(&resp);
    drop(qw);
    out
}

/// True when the caller is a `read` API token: monitoring credentials get
/// status, never subscriber or household identifiers.
pub(crate) fn is_read_token(who: &Option<axum::Extension<crate::http::AuthCtx>>) -> bool {
    who.as_ref()
        .and_then(|w| w.0.token.as_ref())
        .is_some_and(|t| t.kind == crate::tokens::TokenKind::Read)
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BorrowedModemIdentity<'a> {
    manufacturer: &'a str,
    model: &'a str,
    revision: &'a str,
    rel: &'a str,
    masked_imei: &'a str,
    masked_iccid: &'a str,
    masked_imsi: &'a str,
    phone_number: &'a str,
    sim_slot: i32,
    cfun: i32,
    has_previous_imei: bool,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BorrowedModemSnapshot<'a> {
    updated_at: u64,
    answering: Option<bool>,
    operator: &'a str,
    serving: &'a Option<crate::parsers::ServingCellInfo>,
    carriers: &'a [crate::parsers::CarrierComponent],
    mimo: &'a crate::parsers::MimoSignalData,
    bearers: &'a [crate::parsers::WwanBearerInfo],
    time_advance: &'a crate::parsers::TimeAdvanceInfo,
    thermals: &'a [crate::parsers::TempSensor],
    identity: BorrowedModemIdentity<'a>,
    public_ip: &'a Option<String>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapSignalHistory<'a> {
    rsrp: &'a std::collections::VecDeque<crate::state::SignalHistoryPoint>,
    sinr: &'a std::collections::VecDeque<crate::state::SignalHistoryPoint>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapTraffic<'a> {
    primary_iface: &'a str,
    lan_iface: &'a str,
    interfaces: &'a [crate::state::TrafficInterfaceStats],
    history: &'a std::collections::VecDeque<crate::state::TrafficHistoryPoint>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapResp<'a> {
    version: &'a str,
    modem: BorrowedModemSnapshot<'a>,
    signal_history: BootstrapSignalHistory<'a>,
    rsrq_history: &'a std::collections::VecDeque<crate::state::SignalHistoryPoint>,
    traffic: BootstrapTraffic<'a>,
    data_usage: &'a crate::state::DataUsageState,
    ping_history: &'a std::collections::VecDeque<crate::state::PingPoint>,
    memory: &'a crate::state::MemoryTelemetry,
    device_uptime: &'a crate::state::UptimeTelemetry,
    session_uptime: &'a crate::state::UptimeTelemetry,
    internals: &'a crate::state::SystemInternals,
    speedtest: &'a crate::state::SpeedtestLiveState,
    speedtest_history: &'a [crate::state::SpeedtestRun],
    settings: &'a crate::state::DaemonSettings,
    antenna_align: &'a crate::state::AntennaAlignState,
    alerts: &'a std::collections::VecDeque<crate::state::AlertLogEntry>,
    pending_revert: serde_json::Value,
    setup_required: bool,
    safe_mode: serde_json::Value,
}

pub async fn get_bootstrap(
    State(ctx): State<HttpCtx>,
    who: Option<axum::Extension<crate::http::AuthCtx>>,
) -> Response {
    // Serialize directly from borrowed read guards into a single JSON buffer:
    // zero intermediate `serde_json::Value` trees and no deep snapshot clones.
    let modem = ctx.app.modem.read().await;
    let masked_phone = (is_read_token(&who) && !modem.identity.phone_number.is_empty())
        .then(|| crate::parsers::mask_secret_id(&modem.identity.phone_number));
    let phone_number: &str = masked_phone
        .as_deref()
        .unwrap_or(modem.identity.phone_number.as_str());

    let rsrp_hist = ctx.app.rsrp_hist.read().await;
    let sinr_hist = ctx.app.sinr_hist.read().await;
    let rsrq_hist = ctx.app.rsrq_hist.read().await;
    let tr = ctx.app.traffic.read().await;
    let data_usage = ctx.app.data_usage.read().await;
    let ping_realtime = ctx.app.ping_realtime.read().await;
    let memory = ctx.app.memory.read().await;
    let device_uptime = ctx.app.device_uptime.read().await;
    let session_uptime = ctx.app.session_uptime.read().await;
    let internals = ctx.app.internals.read().await;
    let speedtest_live = ctx.app.speedtest_live.read().await;
    let speedtest_history = ctx.app.speedtest_history.read().await;
    let settings = ctx.app.settings.read().await;
    let antenna_align = ctx.app.antenna_align.read().await;
    let alerts = ctx.app.alerts.read().await;

    let resp = BootstrapResp {
        version: &ctx.app.version,
        modem: BorrowedModemSnapshot {
            updated_at: modem.updated_at,
            answering: modem.answering,
            operator: &modem.operator,
            serving: &modem.serving,
            carriers: &modem.carriers,
            mimo: &modem.mimo,
            bearers: &modem.bearers,
            time_advance: &modem.time_advance,
            thermals: &modem.thermals,
            identity: BorrowedModemIdentity {
                manufacturer: &modem.identity.manufacturer,
                model: &modem.identity.model,
                revision: &modem.identity.revision,
                rel: &modem.identity.rel,
                masked_imei: &modem.identity.masked_imei,
                masked_iccid: &modem.identity.masked_iccid,
                masked_imsi: &modem.identity.masked_imsi,
                phone_number,
                sim_slot: modem.identity.sim_slot,
                cfun: modem.identity.cfun,
                has_previous_imei: modem.identity.has_previous_imei,
            },
            public_ip: &modem.public_ip,
        },
        signal_history: BootstrapSignalHistory {
            rsrp: &rsrp_hist,
            sinr: &sinr_hist,
        },
        rsrq_history: &rsrq_hist,
        traffic: BootstrapTraffic {
            primary_iface: &tr.primary_iface,
            lan_iface: &tr.lan_iface,
            interfaces: &tr.interfaces,
            history: &tr.history,
        },
        data_usage: &data_usage,
        ping_history: &ping_realtime,
        memory: &memory,
        device_uptime: &device_uptime,
        session_uptime: &session_uptime,
        internals: &internals,
        speedtest: &speedtest_live,
        speedtest_history: &speedtest_history,
        settings: &settings,
        antenna_align: &antenna_align,
        alerts: &alerts,
        pending_revert: crate::revert::pending_value(&ctx.app),
        setup_required: setup_required(),
        safe_mode: crate::safemode::status_json(),
    };
    json_bytes_resp(&resp)
}

