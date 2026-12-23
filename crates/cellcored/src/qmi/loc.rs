//! Native `QMI_LOC` (`0x10`, Service `16` v2) built-in GNSS engine over `AF_QIPCRTR`.
//!
//! Strictly opt-in (`DaemonSettings::gnss_enabled`, default `false`): when
//! disabled, no `SVC_LOC` client is opened and the GNSS receiver stays idle.
//! When enabled, a background indication listener subscribes to position reports
//! (`0x0024`), satellite SV info (`0x0025`), and best-available-position (`0x0067`),
//! optionally syncing valid fixes into `crate::tower_finder` with UBIFS flash
//! wear throttling.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, mpsc};

use super::{
    QmiClient, QmiError, QmiIndication,
    codec::{TlvWriter, check_result_tlv, find_tlv, read_u8, read_u32_le, read_u64_le},
    qrtr::{QrtrServiceClient, shared_bus},
};
use crate::{
    auth::now_secs,
    handlers::SETTINGS_JSON_PATH,
    http::HttpCtx,
    state::{AppState, save_json_atomic_async},
    tower_finder::{haversine_distance_m, sync_origin_from_gnss},
};

pub const SVC_LOC: u32 = 0x10;

pub const LOC_REG_EVENTS: u16 = 0x0021;
pub const LOC_START: u16 = 0x0022;
pub const LOC_STOP: u16 = 0x0023;
pub const LOC_EVENT_POSITION_REPORT_IND: u16 = 0x0024;
pub const LOC_EVENT_GNSS_SV_INFO_IND: u16 = 0x0025;
pub const LOC_GET_BEST_AVAILABLE_POSITION: u16 = 0x0067;

/// Event registration bitmask for `QMI_LOC_REG_EVENTS` (TLV `0x01`, `u64` LE).
pub const LOC_EVENT_MASK_POSITION_REPORT: u64 = 1 << 0;
pub const LOC_EVENT_MASK_GNSS_SV_INFO: u64 = 1 << 1;

pub const LOC_DEFAULT_SESSION_ID: u8 = 1;
pub const LOC_FIX_RECURRENCE_PERIODIC: u32 = 1;
pub const LOC_DEFAULT_MIN_INTERVAL_MS: u32 = 1000;

/// Minimum movement (meters) or interval (seconds) before rewriting
/// `/etc/cellcore/tower_finder.json` during continuous 1 Hz GNSS fixes,
/// protecting UBIFS NAND flash from unnecessary writes.
const AUTO_SYNC_MIN_MOVE_M: f64 = 25.0;
const AUTO_SYNC_MIN_INTERVAL_SECS: u64 = 300;
const QMI_TIMEOUT: Duration = Duration::from_secs(3);

/// `QMI_LOC_EVENT_GNSS_SV_INFO_IND` TLV `0x10` packed `qmiLocSvInfoStructT_v02` size.
const SV_INFO_ENTRY_LEN: usize = 28;
/// The longer list in TLV `0x11`, the only one the SDX75 sends: the same entry and one more byte.
const SV_INFO_LONG_ENTRY_LEN: usize = 29;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DopSnapshot {
    pub pdop: f32,
    pub hdop: f32,
    pub vdop: f32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConstellationCount {
    pub visible: u32,
    pub used: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GnssConstellations {
    pub gps: ConstellationCount,
    pub glonass: ConstellationCount,
    pub galileo: ConstellationCount,
    pub beidou: ConstellationCount,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GnssSvSummary {
    pub constellations: GnssConstellations,
    pub satellites_visible: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_cn0_db_hz: Option<f32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GnssPositionReport {
    pub session_status: u32,
    pub session_status_label: String,
    pub fix_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub longitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hor_unc_circular_m: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub altitude_wrt_ellipsoid_m: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub altitude_msl_m: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_horizontal_mps: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heading_deg: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_utc_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dop: Option<DopSnapshot>,
    /// The satellites this position was computed from, by their Qualcomm numbers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub satellites: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GnssSnapshot {
    pub fix_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub longitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hor_unc_circular_m: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub altitude_wrt_ellipsoid_m: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub altitude_msl_m: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_horizontal_mps: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heading_deg: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_utc_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dop: Option<DopSnapshot>,
    pub constellations: GnssConstellations,
    pub satellites_visible: u32,
    pub satellites_used: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_cn0_db_hz: Option<f32>,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl Default for GnssSnapshot {
    fn default() -> Self {
        Self {
            fix_status: "no_fix".into(),
            session_status: None,
            latitude: None,
            longitude: None,
            hor_unc_circular_m: None,
            altitude_wrt_ellipsoid_m: None,
            altitude_msl_m: None,
            speed_horizontal_mps: None,
            heading_deg: None,
            timestamp_utc_ms: None,
            dop: None,
            constellations: GnssConstellations::default(),
            satellites_visible: 0,
            satellites_used: 0,
            peak_cn0_db_hz: None,
            updated_at: 0,
            redacted: false,
        }
    }
}

impl GnssSnapshot {
    pub fn has_valid_fix(&self) -> bool {
        self.fix_status != "no_fix" && self.latitude.is_some() && self.longitude.is_some()
    }

    pub fn apply_position(&mut self, report: GnssPositionReport, now: u64) {
        self.fix_status = report.fix_status;
        self.session_status = Some(report.session_status_label);
        if report.latitude.is_some() && report.longitude.is_some() {
            self.latitude = report.latitude;
            self.longitude = report.longitude;
            self.hor_unc_circular_m = report.hor_unc_circular_m;
            self.altitude_wrt_ellipsoid_m = report.altitude_wrt_ellipsoid_m;
            self.altitude_msl_m = report.altitude_msl_m;
            self.speed_horizontal_mps = report.speed_horizontal_mps;
            self.heading_deg = report.heading_deg;
            self.timestamp_utc_ms = report.timestamp_utc_ms;
            self.dop = report.dop;
        }
        self.count_used(&report.satellites);
        self.updated_at = now;
        self.redacted = false;
    }

    fn count_used(&mut self, satellites: &[u16]) {
        let c = &mut self.constellations;
        for bucket in [&mut c.gps, &mut c.glonass, &mut c.galileo, &mut c.beidou] {
            bucket.used = 0;
        }
        for id in satellites {
            match id {
                1..=32 => c.gps.used += 1,
                65..=96 => c.glonass.used += 1,
                201..=263 => c.beidou.used += 1,
                301..=336 => c.galileo.used += 1,
                _ => {} // SBAS, QZSS: in the total only
            }
        }
        self.satellites_used = satellites.len() as u32;
    }

    /// What is in view. How many a position uses comes with the position (`count_used`).
    pub fn apply_sv_info(&mut self, sv: GnssSvSummary, now: u64) {
        let c = &mut self.constellations;
        c.gps.visible = sv.constellations.gps.visible;
        c.glonass.visible = sv.constellations.glonass.visible;
        c.galileo.visible = sv.constellations.galileo.visible;
        c.beidou.visible = sv.constellations.beidou.visible;
        self.satellites_visible = sv.satellites_visible;
        self.peak_cn0_db_hz = sv.peak_cn0_db_hz;
        self.updated_at = now;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GnssStatusResponse {
    pub status: String,
    pub supported: bool,
    pub service_available: bool,
    pub enabled: bool,
    pub auto_sync_origin: bool,
    /// Why the receiver is not running although it is switched on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_error: Option<String>,
    #[serde(flatten)]
    pub snapshot: GnssSnapshot,
}

// ───────────────────────────── TLV Codecs ─────────────────────────────

fn read_f32_le(tlvs: &[(u8, Vec<u8>)], tag: u8) -> Option<f32> {
    find_tlv(tlvs, tag).and_then(|v| {
        (v.len() >= 4)
            .then(|| f32::from_le_bytes([v[0], v[1], v[2], v[3]]))
            .filter(|x| x.is_finite())
    })
}

fn read_f64_le(tlvs: &[(u8, Vec<u8>)], tag: u8) -> Option<f64> {
    find_tlv(tlvs, tag).and_then(|v| {
        (v.len() >= 8)
            .then(|| f64::from_le_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]))
            .filter(|x| x.is_finite())
    })
}

fn parse_dop_tlv(raw: &[u8]) -> Option<DopSnapshot> {
    if raw.len() < 12 {
        return None;
    }
    let pdop = f32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let hdop = f32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let vdop = f32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if pdop.is_finite() && hdop.is_finite() && vdop.is_finite() {
        Some(DopSnapshot { pdop, hdop, vdop })
    } else {
        None
    }
}

pub fn session_status_str(code: u32) -> &'static str {
    match code {
        0 => "success",
        1 => "in_progress",
        2 => "general_failure",
        3 => "timeout",
        _ => "unknown",
    }
}

/// A count, then that many satellite numbers.
fn parse_satellite_ids(v: &[u8]) -> Vec<u16> {
    let Some((n, ids)) = v.split_first() else { return Vec::new() };
    ids.as_chunks::<2>().0.iter().take(usize::from(*n)).map(|b| u16::from_le_bytes(*b)).collect()
}

/// While it searches, the receiver already names a place: a guess that can be thousands of
/// kilometres off, and says so.
const USABLE_GUESS_M: f32 = 200.0;
/// The best position it knows can be one from a cell, kilometres off.
const USABLE_POSITION_M: f32 = 1_000.0;
/// Home is only set to a position this close.
const HOME_WITHIN_M: f64 = 100.0;

fn classify_fix(session_status: u32, lat: Option<f64>, lon: Option<f64>, alt: Option<f32>, unc_m: Option<f32>) -> &'static str {
    let done = session_status == 0 && unc_m.is_none_or(|u| u <= USABLE_POSITION_M);
    let close = session_status == 1 && unc_m.is_some_and(|u| u <= USABLE_GUESS_M);
    if !done && !close {
        return "no_fix";
    }
    let valid = matches!(
        (lat, lon),
        (Some(la), Some(lo)) if (-90.0..=90.0).contains(&la) && (-180.0..=180.0).contains(&lo)
    );
    if !valid {
        "no_fix"
    } else if alt.is_some() {
        "3d"
    } else {
        "2d"
    }
}

/// Encode `QMI_LOC_REG_EVENTS` (`0x0021`) request TLVs. The SDX75 refuses a client that does not
/// say who it is (error 48, seen on a gateway).
pub fn encode_reg_events(event_mask: u64) -> Vec<u8> {
    const CLIENT_ID: [u8; 4] = *b"CELL";
    /// `QMI_LOC_CLIENT_TYPE_AFW`: part of the system.
    const CLIENT_TYPE: u32 = 1;
    let mut w = TlvWriter::new();
    w.push_u64(0x01, event_mask);
    let _ = w.push_bytes(0x10, &CLIENT_ID);
    w.push_u32(0x11, CLIENT_TYPE);
    w.finish()
}

/// Encode `QMI_LOC_START` (`0x0022`) request TLVs.
pub fn encode_start(session_id: u8, fix_recurrence: u32, min_interval_ms: u32) -> Vec<u8> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, session_id);
    w.push_u32(0x10, fix_recurrence);
    w.push_u32(0x13, min_interval_ms);
    w.finish()
}

/// Encode `QMI_LOC_STOP` (`0x0023`) request TLVs.
pub fn encode_stop(session_id: u8) -> Vec<u8> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, session_id);
    w.finish()
}

/// Encode `QMI_LOC_GET_BEST_AVAILABLE_POSITION` (`0x0067`) request TLVs.
pub fn encode_get_best_available_position(transaction_id: u32) -> Vec<u8> {
    let mut w = TlvWriter::new();
    w.push_u32(0x01, transaction_id);
    w.finish()
}

/// Decode `QMI_LOC_EVENT_POSITION_REPORT_IND` (`0x0024`) TLVs (layout as in libqmi's
/// `qmi-service-loc.json`).
pub fn parse_position_report_ind(tlvs: &[(u8, Vec<u8>)]) -> GnssPositionReport {
    let session_status = read_u32_le(tlvs, 0x01)
        .or_else(|| read_u8(tlvs, 0x01).map(u32::from))
        .unwrap_or(2);
    let lat = read_f64_le(tlvs, 0x10).filter(|v| (-90.0..=90.0).contains(v));
    let lon = read_f64_le(tlvs, 0x11).filter(|v| (-180.0..=180.0).contains(v));
    let hor_unc = read_f32_le(tlvs, 0x12).filter(|v| *v >= 0.0);
    let speed = read_f32_le(tlvs, 0x18).filter(|v| *v >= 0.0);
    let alt = read_f32_le(tlvs, 0x1A);
    let alt_msl = read_f32_le(tlvs, 0x1B);
    let heading = read_f32_le(tlvs, 0x20).filter(|v| (0.0..=360.0).contains(v));
    let dop = find_tlv(tlvs, 0x24).and_then(parse_dop_tlv);
    let ts_utc = read_u64_le(tlvs, 0x25);
    let satellites = find_tlv(tlvs, 0x2C).map(parse_satellite_ids).unwrap_or_default();

    let fix = classify_fix(session_status, lat, lon, alt, hor_unc);
    let has_fix = fix != "no_fix";
    GnssPositionReport {
        session_status,
        session_status_label: session_status_str(session_status).into(),
        fix_status: fix.into(),
        latitude: has_fix.then_some(lat).flatten(),
        longitude: has_fix.then_some(lon).flatten(),
        hor_unc_circular_m: has_fix.then_some(hor_unc).flatten(),
        altitude_wrt_ellipsoid_m: has_fix.then_some(alt).flatten(),
        altitude_msl_m: has_fix.then_some(alt_msl).flatten(),
        speed_horizontal_mps: has_fix.then_some(speed).flatten(),
        heading_deg: has_fix.then_some(heading).flatten(),
        timestamp_utc_ms: ts_utc,
        dop: has_fix.then_some(dop).flatten(),
        satellites,
    }
}

/// Decode `QMI_LOC_GET_BEST_AVAILABLE_POSITION_IND` (`0x0067`) TLVs. libqmi does not describe this
/// one; the fields were told apart on an RM551E, next to a position report with the same place.
/// Returns `(transaction_id, GnssPositionReport)`.
pub fn parse_best_available_position_ind(tlvs: &[(u8, Vec<u8>)]) -> (Option<u32>, GnssPositionReport) {
    let status = read_u32_le(tlvs, 0x01)
        .or_else(|| read_u8(tlvs, 0x01).map(u32::from))
        .unwrap_or(2);
    let tx_id = read_u32_le(tlvs, 0x10);
    let lat = read_f64_le(tlvs, 0x11).filter(|v| (-90.0..=90.0).contains(v));
    let lon = read_f64_le(tlvs, 0x12).filter(|v| (-180.0..=180.0).contains(v));
    let hor_unc = read_f32_le(tlvs, 0x13).filter(|v| *v >= 0.0);
    let alt = read_f32_le(tlvs, 0x14);
    let alt_msl = read_f32_le(tlvs, 0x20);
    let ts_utc = read_u64_le(tlvs, 0x16);
    let dop = find_tlv(tlvs, 0x29).and_then(parse_dop_tlv);
    let satellites = find_tlv(tlvs, 0x2D).map(parse_satellite_ids).unwrap_or_default();

    let fix = classify_fix(status, lat, lon, alt, hor_unc);
    let has_fix = fix != "no_fix";
    let report = GnssPositionReport {
        session_status: status,
        session_status_label: session_status_str(status).into(),
        fix_status: fix.into(),
        latitude: has_fix.then_some(lat).flatten(),
        longitude: has_fix.then_some(lon).flatten(),
        hor_unc_circular_m: has_fix.then_some(hor_unc).flatten(),
        altitude_wrt_ellipsoid_m: has_fix.then_some(alt).flatten(),
        altitude_msl_m: has_fix.then_some(alt_msl).flatten(),
        speed_horizontal_mps: None,
        heading_deg: None,
        timestamp_utc_ms: ts_utc,
        dop: has_fix.then_some(dop).flatten(),
        satellites,
    };
    (tx_id, report)
}

/// Decode `QMI_LOC_EVENT_GNSS_SV_INFO_IND` (`0x0025`) satellite list. A satellite heard on two
/// frequencies is listed twice and counts once.
///
/// Each entry follows Qualcomm `qmiLocSvInfoStructT_v02` (28 bytes):
/// `[validMask:u32, system:u32, gnssSvId:u16, healthStatus:u8, svStatus:u32,
///   svInfoMask:u8, elevation:f32, azimuth:f32, cNo:f32]`.
/// Systems: `1`=GPS, `2`=Galileo, `3`=SBAS, `4`/`6`=BeiDou, `5`=GLONASS.
/// SV status: `1`=idle, `2`=searching, `3`=tracking.
pub fn parse_gnss_sv_info_ind(tlvs: &[(u8, Vec<u8>)]) -> GnssSvSummary {
    let mut summary = GnssSvSummary::default();
    let list = |id, len| find_tlv(tlvs, id).map(|raw| (raw, len));
    let Some((raw, entry_len)) = list(0x11, SV_INFO_LONG_ENTRY_LEN).or_else(|| list(0x10, SV_INFO_ENTRY_LEN)) else {
        return summary;
    };
    if raw.is_empty() {
        return summary;
    }
    let count = raw[0] as usize;
    let mut pos = 1usize;
    let mut peak_cn0: Option<f32> = None;
    let mut counted = std::collections::HashSet::new();

    for _ in 0..count {
        if pos + entry_len > raw.len() {
            break;
        }
        let e = &raw[pos..pos + entry_len];
        pos += entry_len;

        let valid_mask = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        let system = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        let sv_id = u16::from_le_bytes([e[8], e[9]]);
        let sv_status = u32::from_le_bytes([e[11], e[12], e[13], e[14]]);
        let cno = f32::from_le_bytes([e[24], e[25], e[26], e[27]]);

        let sys_ok = valid_mask == 0 || (valid_mask & 0x01) != 0;
        let status_ok = valid_mask == 0 || (valid_mask & 0x08) != 0;
        let cno_ok = valid_mask == 0 || (valid_mask & 0x80) != 0;

        // A satellite the receiver only looks for is not in view.
        let visible = status_ok && sv_status == 3 && counted.insert((system, sv_id));

        if visible {
            summary.satellites_visible = summary.satellites_visible.saturating_add(1);
        }
        if sys_ok {
            let bucket = match system {
                1 => Some(&mut summary.constellations.gps),
                2 => Some(&mut summary.constellations.galileo),
                4 | 6 => Some(&mut summary.constellations.beidou),
                5 => Some(&mut summary.constellations.glonass),
                _ => None, // SBAS (3) and unknown systems still count in totals
            };
            if let Some(c) = bucket
                && visible
            {
                c.visible = c.visible.saturating_add(1);
            }
        }
        if cno_ok && cno.is_finite() && cno > 0.0 && cno < 100.0 {
            peak_cn0 = Some(match peak_cn0 {
                Some(prev) => prev.max(cno),
                None => cno,
            });
        }
    }

    summary.peak_cn0_db_hz = peak_cn0.map(|v| (v * 10.0).round() / 10.0);
    summary
}

// ───────────────────────────── QMI RPCs ─────────────────────────────

pub async fn reg_events(client: &dyn QmiClient, event_mask: u64) -> Result<(), QmiError> {
    let tlvs = client
        .rpc(LOC_REG_EVENTS, encode_reg_events(event_mask), QMI_TIMEOUT)
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn start_session(
    client: &dyn QmiClient,
    session_id: u8,
    fix_recurrence: u32,
    min_interval_ms: u32,
) -> Result<(), QmiError> {
    let tlvs = client
        .rpc(
            LOC_START,
            encode_start(session_id, fix_recurrence, min_interval_ms),
            QMI_TIMEOUT,
        )
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn stop_session(client: &dyn QmiClient, session_id: u8) -> Result<(), QmiError> {
    let tlvs = client
        .rpc(LOC_STOP, encode_stop(session_id), QMI_TIMEOUT)
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn get_best_available_position_req(
    client: &dyn QmiClient,
    transaction_id: u32,
) -> Result<(), QmiError> {
    let tlvs = client
        .rpc(
            LOC_GET_BEST_AVAILABLE_POSITION,
            encode_get_best_available_position(transaction_id),
            QMI_TIMEOUT,
        )
        .await?;
    check_result_tlv(&tlvs)
}

// ───────────────────────────── Shared GnssHub ─────────────────────────────

struct ActiveSession {
    client: Arc<QrtrServiceClient>,
    task: tokio::task::JoinHandle<()>,
}

struct LastSyncState {
    lat: f64,
    lon: f64,
    at: Instant,
}

pub struct GnssHub {
    snapshot: RwLock<GnssSnapshot>,
    session: Mutex<Option<ActiveSession>>,
    auto_sync: AtomicBool,
    next_tx_id: AtomicU32,
    last_sync: Mutex<Option<LastSyncState>>,
}

static GNSS_HUB: OnceLock<GnssHub> = OnceLock::new();

pub fn hub() -> &'static GnssHub {
    GNSS_HUB.get_or_init(|| GnssHub {
        snapshot: RwLock::new(GnssSnapshot::default()),
        session: Mutex::new(None),
        auto_sync: AtomicBool::new(false),
        next_tx_id: AtomicU32::new(1),
        last_sync: Mutex::new(None),
    })
}

/// Return a clone of the current cached `GnssSnapshot` without touching hardware.
pub async fn current_snapshot() -> GnssSnapshot {
    hub().snapshot.read().await.clone()
}

fn loc_service_available() -> bool {
    shared_bus()
        .ok()
        .is_some_and(|b| b.endpoint_for(SVC_LOC).is_some())
}

impl GnssHub {
    pub fn set_auto_sync(&self, auto_sync: bool) {
        self.auto_sync.store(auto_sync, Ordering::Release);
    }

    pub async fn ensure_started(&self) -> Result<(), QmiError> {
        let mut guard = self.session.lock().await;
        if let Some(active) = guard.as_ref()
            && active.client.is_alive()
            && !active.task.is_finished()
        {
            return Ok(());
        }
        if let Some(stale) = guard.take() {
            stale.task.abort();
        }

        let bus = shared_bus()?;
        let (ind_tx, ind_rx) = mpsc::channel(32);
        let client = bus
            .open_service(SVC_LOC, "LOC", ind_tx, Duration::from_secs(2))
            .await?;

        reg_events(
            client.as_ref(),
            LOC_EVENT_MASK_POSITION_REPORT | LOC_EVENT_MASK_GNSS_SV_INFO,
        )
        .await?;
        start_session(
            client.as_ref(),
            LOC_DEFAULT_SESSION_ID,
            LOC_FIX_RECURRENCE_PERIODIC,
            LOC_DEFAULT_MIN_INTERVAL_MS,
        )
        .await?;
        let tx_id = self.next_tx_id.fetch_add(1, Ordering::Relaxed);
        let _ = get_best_available_position_req(client.as_ref(), tx_id).await;

        let task = tokio::spawn(run_indication_loop(ind_rx));
        *guard = Some(ActiveSession { client, task });
        Ok(())
    }

    pub async fn stop(&self) {
        let active = self.session.lock().await.take();
        if let Some(s) = active {
            if s.client.is_alive() {
                let _ = stop_session(s.client.as_ref(), LOC_DEFAULT_SESSION_ID).await;
            }
            s.task.abort();
        }
        *self.snapshot.write().await = GnssSnapshot::default();
        *self.last_sync.lock().await = None;
    }

    async fn maybe_auto_sync(&self, lat: f64, lon: f64, alt_m: Option<f64>, unc_m: Option<f64>, force: bool) {
        if !self.auto_sync.load(Ordering::Acquire) || unc_m.is_some_and(|u| u > HOME_WITHIN_M) {
            return;
        }
        let should_write = if force {
            true
        } else {
            let g = self.last_sync.lock().await;
            match g.as_ref() {
                None => true,
                Some(prev) => {
                    haversine_distance_m(prev.lat, prev.lon, lat, lon) >= AUTO_SYNC_MIN_MOVE_M
                        || prev.at.elapsed() >= Duration::from_secs(AUTO_SYNC_MIN_INTERVAL_SECS)
                }
            }
        };
        if !should_write {
            return;
        }
        if sync_origin_from_gnss(lat, lon, alt_m, unc_m).await.is_ok() {
            *self.last_sync.lock().await = Some(LastSyncState {
                lat,
                lon,
                at: Instant::now(),
            });
        }
    }
}

async fn run_indication_loop(mut ind_rx: mpsc::Receiver<QmiIndication>) {
    let h = hub();
    while let Some(ind) = ind_rx.recv().await {
        let now = now_secs();
        match ind.msg_id {
            LOC_EVENT_POSITION_REPORT_IND => {
                let report = parse_position_report_ind(&ind.tlvs);
                let sync_args = match (report.latitude, report.longitude) {
                    (Some(lat), Some(lon)) if report.fix_status != "no_fix" => Some((
                        lat,
                        lon,
                        report.altitude_msl_m.map(f64::from),
                        report.hor_unc_circular_m.map(f64::from),
                    )),
                    _ => None,
                };
                h.snapshot.write().await.apply_position(report, now);
                if let Some((lat, lon, alt, unc)) = sync_args {
                    h.maybe_auto_sync(lat, lon, alt, unc, false).await;
                }
            }
            LOC_GET_BEST_AVAILABLE_POSITION => {
                let (_, report) = parse_best_available_position_ind(&ind.tlvs);
                if report.fix_status != "no_fix" {
                    let sync_args = report.latitude.zip(report.longitude).map(|(lat, lon)| {
                        (
                            lat,
                            lon,
                            report.altitude_msl_m.map(f64::from),
                            report.hor_unc_circular_m.map(f64::from),
                        )
                    });
                    h.snapshot.write().await.apply_position(report, now);
                    if let Some((lat, lon, alt, unc)) = sync_args {
                        h.maybe_auto_sync(lat, lon, alt, unc, false).await;
                    }
                }
            }
            LOC_EVENT_GNSS_SV_INFO_IND => {
                let sv = parse_gnss_sv_info_ind(&ind.tlvs);
                h.snapshot.write().await.apply_sv_info(sv, now);
            }
            _ => {}
        }
    }
}

// ───────────────────────────── CLI & HTTP API ─────────────────────────────

/// How often the receiver is looked after while it is switched on.
const KEEP_RUNNING_INTERVAL: Duration = Duration::from_secs(60);

/// Keep the receiver running while `DaemonSettings::gnss_enabled` is set (opt-in): started at boot,
/// and again after the modem restarted under it. Checking a running session asks the modem nothing.
pub async fn keep_running(app: AppState) {
    let mut failing = false;
    loop {
        let (enabled, auto_sync) = {
            let s = app.settings.read().await;
            (s.gnss_enabled, s.gnss_auto_sync)
        };
        if enabled {
            let h = hub();
            h.set_auto_sync(auto_sync);
            let res = h.ensure_started().await;
            if let Err(e) = &res
                && !failing
            {
                app.push_daemon_log(format!("The GNSS receiver did not start ({e}); trying again every minute"));
            }
            failing = res.is_err();
        }
        tokio::time::sleep(KEEP_RUNNING_INTERVAL).await;
    }
}

pub async fn get_gnss_snapshot_for_cli(app: &AppState) -> GnssStatusResponse {
    let (enabled, auto_sync) = {
        let s = app.settings.read().await;
        (s.gnss_enabled, s.gnss_auto_sync)
    };
    let h = hub();
    h.set_auto_sync(auto_sync);
    let service_available = loc_service_available();

    if !enabled {
        return GnssStatusResponse {
            status: "ok".into(),
            supported: true,
            service_available,
            enabled: false,
            auto_sync_origin: auto_sync,
            start_error: None,
            snapshot: GnssSnapshot::default(),
        };
    }

    let start_error = if service_available {
        h.ensure_started().await.err().map(|e| e.to_string())
    } else {
        Some("the modem does not offer its location service right now".into())
    };
    let snapshot = h.snapshot.read().await.clone();
    GnssStatusResponse {
        status: "ok".into(),
        supported: true,
        service_available,
        enabled: true,
        auto_sync_origin: auto_sync,
        start_error,
        snapshot,
    }
}

pub async fn set_gnss_enabled(
    app: &AppState,
    enabled: bool,
    auto_sync: Option<bool>,
) -> Result<GnssStatusResponse, String> {
    let (snap_settings, final_auto_sync) = {
        let mut s = app.settings.write().await;
        s.gnss_enabled = enabled;
        if let Some(v) = auto_sync {
            s.gnss_auto_sync = v;
        }
        (s.clone(), s.gnss_auto_sync)
    };

    save_json_atomic_async(SETTINGS_JSON_PATH, snap_settings, 0o600).await?;

    let h = hub();
    h.set_auto_sync(final_auto_sync);

    if enabled {
        if loc_service_available() {
            let _ = h.ensure_started().await;
        }
        if final_auto_sync {
            let snap = h.snapshot.read().await.clone();
            if let (Some(lat), Some(lon)) = (snap.latitude, snap.longitude)
                && snap.has_valid_fix()
            {
                h.maybe_auto_sync(
                    lat,
                    lon,
                    snap.altitude_msl_m.map(f64::from),
                    snap.hor_unc_circular_m.map(f64::from),
                    true,
                )
                .await;
            }
        }
    } else {
        h.stop().await;
    }

    Ok(get_gnss_snapshot_for_cli(app).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutGnssReq {
    pub enabled: bool,
    #[serde(default)]
    pub auto_sync_origin: Option<bool>,
}

pub async fn get_gnss(State(ctx): State<HttpCtx>) -> Response {
    Json(get_gnss_snapshot_for_cli(&ctx.app).await).into_response()
}

pub async fn put_gnss(State(ctx): State<HttpCtx>, Json(req): Json<PutGnssReq>) -> Response {
    match set_gnss_enabled(&ctx.app, req.enabled, req.auto_sync_origin).await {
        Ok(resp) => {
            ctx.app.audit.event(
                "cellular",
                "gnss.update",
                format!(
                    "GNSS {} (autoSyncOrigin={})",
                    if resp.enabled { "enabled" } else { "disabled" },
                    resp.auto_sync_origin
                ),
            );
            Json(resp).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "status": "error", "error": e })),
        )
            .into_response(),
    }
}

pub fn routes() -> Router<HttpCtx> {
    Router::new().route("/api/v1/cellular/gnss", get(get_gnss).put(put_gnss))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::{
        codec::{make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
    };

    fn make_sv_entry(
        valid_mask: u32,
        system: u32,
        sv_id: u16,
        sv_status: u32,
        cno: f32,
    ) -> [u8; SV_INFO_ENTRY_LEN] {
        let mut b = [0u8; SV_INFO_ENTRY_LEN];
        b[0..4].copy_from_slice(&valid_mask.to_le_bytes());
        b[4..8].copy_from_slice(&system.to_le_bytes());
        b[8..10].copy_from_slice(&sv_id.to_le_bytes());
        b[10] = 1; // healthy
        b[11..15].copy_from_slice(&sv_status.to_le_bytes());
        b[15] = 0x03; // ephemeris + almanac
        b[16..20].copy_from_slice(&45.0f32.to_le_bytes());
        b[20..24].copy_from_slice(&180.0f32.to_le_bytes());
        b[24..28].copy_from_slice(&cno.to_le_bytes());
        b
    }

    #[test]
    fn parses_position_report_ind_3d_and_2d_and_timeout() {
        // 3D fix with all fields + DOP
        let mut w = TlvWriter::new();
        w.push_u32(0x01, 0); // success
        w.push_u8(0x02, 1);
        w.push_bytes(0x10, &37.7749f64.to_le_bytes()).unwrap();
        w.push_bytes(0x11, &(-122.4194f64).to_le_bytes()).unwrap();
        w.push_bytes(0x12, &4.2f32.to_le_bytes()).unwrap();
        w.push_u8(0x16, 68); // confidence, not a height
        w.push_u32(0x17, 4);
        w.push_bytes(0x18, &0.25f32.to_le_bytes()).unwrap();
        w.push_bytes(0x19, &0.1f32.to_le_bytes()).unwrap(); // speed uncertainty
        w.push_bytes(0x1A, &52.5f32.to_le_bytes()).unwrap();
        w.push_bytes(0x1B, &84.0f32.to_le_bytes()).unwrap();
        w.push_bytes(0x1C, &3.0f32.to_le_bytes()).unwrap(); // vertical uncertainty
        w.push_bytes(0x20, &90.5f32.to_le_bytes()).unwrap();
        w.push_u64(0x25, 1_750_000_123_456);
        // satellites used: 2 GPS, 1 GLONASS, 1 BeiDou, 1 Galileo, 1 SBAS
        let mut used = vec![6u8];
        for id in [5u16, 12, 71, 211, 305, 138] {
            used.extend_from_slice(&id.to_le_bytes());
        }
        w.push_bytes(0x2C, &used).unwrap();
        let mut dop_raw = Vec::with_capacity(12);
        dop_raw.extend_from_slice(&1.4f32.to_le_bytes());
        dop_raw.extend_from_slice(&0.9f32.to_le_bytes());
        dop_raw.extend_from_slice(&1.1f32.to_le_bytes());
        w.push_bytes(0x24, &dop_raw).unwrap();

        let tlvs = parse_tlvs(&w.finish()).unwrap();
        let rep = parse_position_report_ind(&tlvs);
        assert_eq!(rep.fix_status, "3d");
        assert_eq!(rep.session_status_label, "success");
        assert!((rep.latitude.unwrap() - 37.7749).abs() < 1e-6);
        assert!((rep.longitude.unwrap() + 122.4194).abs() < 1e-6);
        assert!((rep.hor_unc_circular_m.unwrap() - 4.2).abs() < 1e-4);
        assert!((rep.altitude_wrt_ellipsoid_m.unwrap() - 52.5).abs() < 1e-4);
        assert!((rep.altitude_msl_m.unwrap() - 84.0).abs() < 1e-4);
        assert!((rep.speed_horizontal_mps.unwrap() - 0.25).abs() < 1e-4);
        assert!((rep.heading_deg.unwrap() - 90.5).abs() < 1e-4);
        assert_eq!(rep.timestamp_utc_ms, Some(1_750_000_123_456));
        let dop = rep.dop.clone().unwrap();
        assert!((dop.pdop - 1.4).abs() < 1e-4);
        assert!((dop.hdop - 0.9).abs() < 1e-4);
        assert!((dop.vdop - 1.1).abs() < 1e-4);
        let mut snap = GnssSnapshot::default();
        snap.apply_position(rep, 1);
        let c = &snap.constellations;
        assert_eq!((snap.satellites_used, c.gps.used, c.glonass.used, c.beidou.used, c.galileo.used), (6, 2, 1, 1, 1));

        // 2D fix (no altitude TLV)
        let mut w2 = TlvWriter::new();
        w2.push_u32(0x01, 1); // in_progress
        w2.push_bytes(0x10, &40.0f64.to_le_bytes()).unwrap();
        w2.push_bytes(0x11, &(-74.0f64).to_le_bytes()).unwrap();
        w2.push_bytes(0x12, &30.0f32.to_le_bytes()).unwrap();
        let rep2 = parse_position_report_ind(&parse_tlvs(&w2.finish()).unwrap());
        assert_eq!(rep2.fix_status, "2d");
        assert_eq!(rep2.altitude_wrt_ellipsoid_m, None);

        // Timeout (status=3) -> no_fix even if stale coords present
        let mut w3 = TlvWriter::new();
        w3.push_u32(0x01, 3);
        w3.push_bytes(0x10, &40.0f64.to_le_bytes()).unwrap();
        w3.push_bytes(0x11, &(-74.0f64).to_le_bytes()).unwrap();
        let rep3 = parse_position_report_ind(&parse_tlvs(&w3.finish()).unwrap());
        assert_eq!(rep3.fix_status, "no_fix");
        assert_eq!(rep3.session_status_label, "timeout");
        assert_eq!(rep3.latitude, None);
    }

    #[test]
    fn parses_gnss_sv_info_ind_across_all_constellations() {
        let entries = [
            make_sv_entry(0xFF, 1, 12, 3, 42.3), // GPS
            make_sv_entry(0xFF, 1, 15, 2, 0.0),  // GPS, searched for only
            make_sv_entry(0xFF, 5, 71, 3, 39.5), // GLONASS
            make_sv_entry(0xFF, 2, 305, 3, 44.7), // Galileo (peak C/N0)
            make_sv_entry(0xFF, 6, 211, 3, 31.2), // BeiDou
            make_sv_entry(0xFF, 3, 138, 3, 30.0), // SBAS
        ];
        let mut sv_raw = vec![entries.len() as u8];
        for e in entries {
            sv_raw.extend_from_slice(&e);
        }
        let mut w = TlvWriter::new();
        w.push_u8(0x01, 0); // altitude assumed
        w.push_bytes(0x10, &sv_raw).unwrap();
        let tlvs = parse_tlvs(&w.finish()).unwrap();

        let summary = parse_gnss_sv_info_ind(&tlvs);
        let c = &summary.constellations;
        assert_eq!((c.gps.visible, c.glonass.visible, c.galileo.visible, c.beidou.visible), (1, 1, 1, 1));
        assert_eq!(summary.satellites_visible, 5);
        assert_eq!(summary.peak_cn0_db_hz, Some(44.7));
    }

    #[test]
    fn a_first_guess_is_not_a_position() {
        let (la, lo) = (Some(40.0), Some(-83.0));
        assert_eq!(classify_fix(1, la, lo, Some(1.0), Some(7_800_000.0)), "no_fix");
        assert_eq!(classify_fix(1, la, lo, Some(1.0), None), "no_fix");
        assert_eq!(classify_fix(1, la, lo, Some(1.0), Some(12.0)), "3d");
        assert_eq!(classify_fix(0, la, lo, None, Some(8.0)), "2d");
        assert_eq!(classify_fix(0, la, lo, Some(1.0), Some(5_000.0)), "no_fix");
        assert_eq!(classify_fix(4, la, lo, Some(1.0), Some(8.0)), "no_fix");
    }

    /// As sent by an RM551E: 29 bytes an entry, GPS 4 heard on L1 and L5, one Galileo satellite.
    #[test]
    fn a_satellite_heard_on_two_frequencies_counts_once() {
        let mut raw = vec![4u8];
        for e in [
            "fb000000010000000200000300000002d21a9e40684818433333e74100",
            "fb00000001000000040000030000000210282442eb9d3c439a99e14100",
            "fb00000001000000040000030000000210282442eb9d3c439a99d54100",
            "ff000000020000003101010300000001500aae4176bc9e430000084200",
        ] {
            raw.extend((0..e.len()).step_by(2).map(|i| u8::from_str_radix(&e[i..i + 2], 16).unwrap()));
        }
        let s = parse_gnss_sv_info_ind(&[(0x01, vec![0]), (0x11, raw)]);
        assert_eq!((s.satellites_visible, s.constellations.gps.visible, s.constellations.galileo.visible), (3, 2, 1));
        assert_eq!(s.peak_cn0_db_hz, Some(34.0));
    }

    #[tokio::test]
    async fn best_available_position_req_and_ind_roundtrip() {
        let mock = MockQmiClient::new(|msg_id, req_bytes| {
            let req = parse_tlvs(req_bytes)?;
            match msg_id {
                LOC_REG_EVENTS => {
                    assert_eq!(read_u64_le(&req, 0x01), Some(0x03));
                    assert_eq!(find_tlv(&req, 0x10), Some(b"CELL".as_slice()));
                    assert_eq!(read_u32_le(&req, 0x11), Some(1));
                }
                LOC_START => {
                    assert_eq!(read_u8(&req, 0x01), Some(1));
                    assert_eq!(read_u32_le(&req, 0x10), Some(1));
                    assert_eq!(read_u32_le(&req, 0x13), Some(1000));
                }
                LOC_GET_BEST_AVAILABLE_POSITION => {
                    assert_eq!(read_u32_le(&req, 0x01), Some(99));
                }
                LOC_STOP => {
                    assert_eq!(read_u8(&req, 0x01), Some(1));
                }
                other => return Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
            parse_tlvs(&make_result_ok_tlv())
        });

        reg_events(&mock, LOC_EVENT_MASK_POSITION_REPORT | LOC_EVENT_MASK_GNSS_SV_INFO)
            .await
            .unwrap();
        start_session(&mock, 1, 1, 1000).await.unwrap();
        get_best_available_position_req(&mock, 99).await.unwrap();
        stop_session(&mock, 1).await.unwrap();
        assert_eq!(mock.calls.lock().unwrap().len(), 4);

        // Decode GET_BEST_AVAILABLE_POSITION_IND (0x0067)
        let mut w = TlvWriter::new();
        w.push_u32(0x01, 0); // success
        w.push_u32(0x10, 99); // transaction_id
        w.push_bytes(0x11, &39.1031f64.to_le_bytes()).unwrap();
        w.push_bytes(0x12, &(-84.5120f64).to_le_bytes()).unwrap();
        w.push_bytes(0x13, &7.5f32.to_le_bytes()).unwrap();
        w.push_bytes(0x14, &165.0f32.to_le_bytes()).unwrap();
        w.push_u64(0x16, 1_750_000_000_000);
        w.push_bytes(0x20, &198.4f32.to_le_bytes()).unwrap();
        w.push_bytes(0x29, &[1.7f32, 1.4, 0.9].map(f32::to_le_bytes).concat()).unwrap();
        w.push_bytes(0x2D, &[2, 7, 0, 0x31, 1]).unwrap();
        let (tx_id, rep) = parse_best_available_position_ind(&parse_tlvs(&w.finish()).unwrap());
        assert_eq!(tx_id, Some(99));
        assert_eq!(rep.fix_status, "3d");
        assert!((rep.latitude.unwrap() - 39.1031).abs() < 1e-6);
        assert!((rep.longitude.unwrap() + 84.5120).abs() < 1e-6);
        assert!((rep.altitude_wrt_ellipsoid_m.unwrap() - 165.0).abs() < 1e-4);
        assert_eq!(rep.altitude_msl_m, Some(198.4));
        assert_eq!(rep.dop.unwrap().hdop, 1.4);
        assert_eq!(rep.satellites, vec![7, 305]);
    }
}
