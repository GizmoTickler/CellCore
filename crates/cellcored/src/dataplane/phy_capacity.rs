//! Proactive 5G PHY Capacity & Pre-Congestion Engine.
//!
//! Synthesizes live downlink/uplink PHY throughput ceilings (`Mbps`), pre-congestion
//! signals, RRC camp posture, uplink power headroom, and hardware offload posture
//! purely from cached daemon state (zero extra `/dev/smd11` AT commands or forks).
//!
//! Exposes:
//! - `GET /api/v1/dataplane/phy-capacity` (fast JSON snapshot)
//! - `GET /api/v1/dataplane/phy-capacity/stream` (keep-alive SSE pushing within `<= 100 ms`
//!   on pre-congestion signal changes or `>= 10%` ceiling shifts, plus `5 s` heartbeat)
//! - `POST /api/v1/dataplane/rrc-wake` (non-disruptive 12-byte UDP wake packet + 5G carrier re-sample)
//! - `append_r10_phy_offload_lines` (6 keys appended to `r10-modem-ctl status`)

use std::{
    collections::VecDeque,
    convert::Infallible,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{
        IntoResponse,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use crate::{
    dataplane::DataplaneSnapshot,
    http::{AuthCtx, HttpCtx, StreamLease},
    netlink::{self, NetlinkAddr, NetlinkLink},
    parsers::CarrierComponent,
    qmi::dsp::DspTelemetrySnapshot,
    radio_tuning::{McsDetail, PhyDiagnostics},
    state::{AppState, ModemSnapshot, mono_ms},
};

/// 3GPP TS 38.306 FR1 DL overhead factor (`1 - 0.14 = 0.86`).
const NR_DL_OVERHEAD: f64 = 0.86;
/// 3GPP TS 38.306 FR1 UL overhead factor (`1 - 0.08 = 0.92`).
const NR_UL_OVERHEAD: f64 = 0.92;
/// SINR collapse detection window (`<= 30 s` so 15 s / 30 s poll cadences still detect sudden drops).
const SINR_COLLAPSE_WINDOW: Duration = Duration::from_secs(30);
/// SINR drop threshold (`>= 6.0 dB` within `SINR_COLLAPSE_WINDOW`).
const SINR_COLLAPSE_DELTA_DB: f64 = 6.0;
/// Level-triggered hold duration for transient pre-congestion transitions (`scc_deactivated`,
/// `mimo_rank_drop`, `sinr_collapse`) so all concurrent callers (HTTP, SSE, IPC) observe the same signal.
const PRE_CONGESTION_HOLD: Duration = Duration::from_secs(15);
/// Uplink power-limited headroom threshold (`<= 2.0 dB`).
const UL_POWER_LIMITED_HEADROOM_DB: f64 = 2.0;
/// Thermal sensor fallback threshold when QMI TMD snapshot is absent (`>= 85.0 C`).
const THERMAL_SENSOR_FALLBACK_C: f64 = 85.0;
/// Shared SSE evaluator fallback coalesce interval (change notifications wake immediately;
/// 0 wakeups occur when no SSE subscribers are connected).
const SSE_COALESCE_INTERVAL: Duration = Duration::from_millis(500);
/// Shortest time between two SSE computations, so a burst of change
/// notifications costs one.
const SSE_MIN_COMPUTE_SPACING: Duration = Duration::from_millis(100);
/// SSE heartbeat interval (`5 s`).
const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
/// Relative ceiling shift threshold (`10%`) that triggers an immediate SSE push.
const SSE_CEILING_SHIFT_RATIO: f64 = 0.10;
/// 12-byte minimal DNS header (no questions) used as a non-disruptive RRC wake probe.
const RRC_WAKE_PACKET: [u8; 12] = [
    0xCC, 0x01, // Transaction ID
    0x01, 0x00, // Standard query flags
    0x00, 0x00, // QDCOUNT = 0
    0x00, 0x00, // ANCOUNT = 0
    0x00, 0x00, // NSCOUNT = 0
    0x00, 0x00, // ARCOUNT = 0
];
/// Stage 1 RRC-wake delay before initial CA probe (`250 ms`).
const RRC_WAKE_STAGE1_DELAY: Duration = Duration::from_millis(250);
/// Stage 2 additional delay after second UDP pulse (`+400 ms` = `650 ms` total).
const RRC_WAKE_STAGE2_DELAY: Duration = Duration::from_millis(400);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectionalRateSnapshot {
    pub delivered_bps: Option<u64>,
    pub scheduled_bps: Option<u64>,
    pub sustainable_bps: Option<u64>,
    pub sustainable_range_bps: Option<(u64, u64)>,
    pub basis: String,
    pub age_ms: Option<u64>,
    pub qualified_samples: u32,
    pub confidence: String,
}

impl DirectionalRateSnapshot {
    pub fn from_model(rate: cellcore_model::capacity::DirectionalRate) -> Self {
        Self {
            delivered_bps: rate.delivered_bps,
            scheduled_bps: rate.scheduled_bps,
            sustainable_bps: rate.sustainable_bps,
            sustainable_range_bps: rate.sustainable_range_bps,
            basis: rate.basis.as_str().to_string(),
            age_ms: rate.age_ms,
            qualified_samples: rate.qualified_samples,
            confidence: rate.confidence.as_str().to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PhyCapacitySnapshot {
    pub updated_at_ms: u64,
    pub dl_phy_ceiling_mbps: f64,
    pub ul_phy_ceiling_mbps: f64,
    /// True whenever the ceiling is derived from a 3GPP RF/TDD model rather than a measured speedtest.
    #[serde(default)]
    pub is_estimate: bool,
    /// Confidence of the modeled PHY ceiling: `"high"` (RRC connected + live MCS/rank),
    /// `"medium"` (connected + CQI/SINR or inferred rank), `"low"` (RRC idle / inferred rank), or `"none"` (offline).
    #[serde(default)]
    pub ceiling_confidence: String,
    /// Model input basis: `"scheduled_mcs"` | `"channel_sinr_cqi"` | `"channel_model_idle"` | `"offline"`.
    #[serde(default)]
    pub model_basis: String,
    /// `"none"` | `"scc_deactivated"` | `"mimo_rank_drop"` | `"ul_power_limited"` |
    /// `"sinr_collapse"` | `"thermal_throttle"`
    pub pre_congestion_signal: String,
    /// `"idle_lte_anchor_5g_ready"` | `"active_5g_endc"` | `"active_5g_sa"` |
    /// `"lte_only"` | `"offline"`
    pub rrc_camp_posture: String,
    /// `"CONNECTED"` | `"IDLE_CAMPED"`
    #[serde(default)]
    pub rrc_state: String,
    pub ul_power_headroom_db: Option<f64>,
    #[serde(default)]
    pub ul_max_tx_dbm: Option<f64>,
    #[serde(default)]
    pub ul_power_limited: bool,
    #[serde(default)]
    pub ul_ca_carriers: u8,
    #[serde(default)]
    pub ul_mimo_layers: u8,
    /// `"ipav5"` | `"sfe"` | `"software"`
    pub hw_offload_mode: String,
    pub hw_offload_pct: Option<f64>,
    /// Truthful IPA hardware offload posture:
    /// `"ipa_active"` | `"ipa_dma_ready"` | `"sw_flowtable"` | `"sw_routed"`
    #[serde(default)]
    pub ipa_state: String,
    pub active_carriers: usize,
    pub total_bw_mhz: f64,
    /// Total carriers in the verified CA envelope (including standby-configured SCCs `pcell_state == 1`).
    #[serde(default)]
    pub configured_carriers: usize,
    /// Total aggregated downlink bandwidth (MHz) across all configured carriers in the CA envelope.
    #[serde(default)]
    pub configured_bw_mhz: f64,
    pub mimo_rank: u8,
    /// Physical RF channel max MIMO layer capability (`1..=4` when registered, `0` when offline).
    #[serde(default)]
    pub max_mimo_layers: u8,
    /// Raw scheduler-assigned MIMO rank from `phy.nr5g_active_rank` (or `mimo_rank`).
    #[serde(default)]
    pub scheduled_mimo_rank: Option<u8>,
    pub dl_mcs: Option<u8>,
    pub ul_mcs: Option<u8>,
    /// Raw scheduler-assigned DL MCS index (`dl_mcs_detail.mcs`).
    #[serde(default)]
    pub scheduled_dl_mcs: Option<u8>,
    /// Raw scheduler-assigned UL MCS index (`ul_mcs_detail.mcs`).
    #[serde(default)]
    pub scheduled_ul_mcs: Option<u8>,
    pub dl_bler_pct: Option<f64>,
    pub sinr_db: Option<f64>,
    #[serde(default)]
    pub downlink_rate: Option<DirectionalRateSnapshot>,
    #[serde(default)]
    pub uplink_rate: Option<DirectionalRateSnapshot>,
}

#[derive(Debug, Default)]
struct PhyCapacityTracker {
    prev_scc_count: Option<usize>,
    prev_mimo_rank: Option<u8>,
    scc_drop_at: Option<Instant>,
    rank_drop_at: Option<Instant>,
    sinr_drop_at: Option<Instant>,
    sinr_window: VecDeque<(f64, Instant)>,
}

impl PhyCapacityTracker {
    fn evaluate(
        &mut self,
        now: Instant,
        thermal_throttle: bool,
        ul_headroom_db: Option<f64>,
        sinr_db: Option<f64>,
        scc_count: usize,
        mimo_rank: u8,
    ) -> &'static str {
        while let Some(&(_, ts)) = self.sinr_window.front() {
            if now.saturating_duration_since(ts) > SINR_COLLAPSE_WINDOW {
                self.sinr_window.pop_front();
            } else {
                break;
            }
        }

        let sinr_collapse_now = sinr_db.is_some_and(|cur| {
            self.sinr_window
                .iter()
                .any(|&(old, _)| (old - cur) >= SINR_COLLAPSE_DELTA_DB)
        });
        if sinr_collapse_now {
            self.sinr_drop_at = Some(now);
        }

        if let Some(prev) = self.prev_scc_count {
            if scc_count < prev {
                self.scc_drop_at = Some(now);
            } else if scc_count > prev {
                self.scc_drop_at = None;
            }
        }
        if let Some(prev) = self.prev_mimo_rank
            && mimo_rank > 0
        {
            if mimo_rank < prev {
                self.rank_drop_at = Some(now);
            } else if mimo_rank > prev {
                self.rank_drop_at = None;
            }
        }

        self.prev_scc_count = Some(scc_count);
        if mimo_rank > 0 {
            self.prev_mimo_rank = Some(mimo_rank);
        }
        if let Some(cur) = sinr_db {
            // Avoid pushing duplicate identical samples within 500 ms so repeated API
            // polls never flush out older baseline entries in `sinr_window`.
            let dup_recent = self.sinr_window.back().is_some_and(|&(v, ts)| {
                (v - cur).abs() < 0.05 && now.saturating_duration_since(ts) < Duration::from_millis(500)
            });
            if !dup_recent {
                if self.sinr_window.len() >= 64 {
                    self.sinr_window.pop_front();
                }
                self.sinr_window.push_back((cur, now));
            }
        }

        let active_hold = |ts: Option<Instant>| -> Option<Instant> {
            ts.filter(|&t| now.saturating_duration_since(t) <= PRE_CONGESTION_HOLD)
        };
        let sinr_active = sinr_collapse_now || active_hold(self.sinr_drop_at).is_some();
        let scc_ts = active_hold(self.scc_drop_at);
        let rank_ts = active_hold(self.rank_drop_at);

        if thermal_throttle {
            "thermal_throttle"
        } else if ul_headroom_db.is_some_and(|h| h <= UL_POWER_LIMITED_HEADROOM_DB) {
            "ul_power_limited"
        } else if sinr_active {
            "sinr_collapse"
        } else {
            match (scc_ts, rank_ts) {
                (Some(s), Some(r)) => {
                    if r > s {
                        "mimo_rank_drop"
                    } else {
                        "scc_deactivated"
                    }
                }
                (Some(_), None) => "scc_deactivated",
                (None, Some(_)) => "mimo_rank_drop",
                (None, None) => "none",
            }
        }
    }
}

static PHY_TRACKER: Mutex<PhyCapacityTracker> = Mutex::new(PhyCapacityTracker {
    prev_scc_count: None,
    prev_mimo_rank: None,
    scc_drop_at: None,
    rank_drop_at: None,
    sinr_drop_at: None,
    sinr_window: VecDeque::new(),
});

/// True for TDD bands (`n41`, `n77`, `n78`, `n79`, `n48`, `n38`, `n40`, `B41`, `B48`, ...)
/// or when `duplex_mode` explicitly reports `"TDD"`.
fn is_tdd_band(band: &str, duplex_mode: &str) -> bool {
    if duplex_mode.eq_ignore_ascii_case("TDD") {
        return true;
    }
    if duplex_mode.eq_ignore_ascii_case("FDD") {
        return false;
    }
    let digits: String = band.chars().filter(char::is_ascii_digit).collect();
    let Ok(num) = digits.parse::<u16>() else {
        return false;
    };
    matches!(
        num,
        34 | 38 | 39 | 40 | 41 | 42 | 43 | 46 | 48 | 50 | 51 | 53 | 77 | 78 | 79 | 90 | 96 | 102 | 104
    )
}

/// `(dl_slot_ratio, ul_slot_ratio)` for TDD (~75% DL / 25% UL) vs FDD (100% DL / 100% UL).
fn slot_ratios(band: &str, duplex_mode: &str) -> (f64, f64) {
    if is_tdd_band(band, duplex_mode) {
        (0.75, 0.25)
    } else {
        (1.0, 1.0)
    }
}

/// 3GPP TS 38.214 Table 5.1.3.1-2 (256QAM MCS index -> spectral efficiency in bits/s/Hz).
fn mcs_spectral_efficiency(mcs: &McsDetail) -> f64 {
    const TABLE: [f64; 28] = [
        0.2344, 0.3770, 0.6016, 0.8770, 1.1758, // 0..4  QPSK
        1.4766, 1.6953, 1.9141, 2.1602, 2.4063, // 5..9  16QAM
        2.5703, 2.7305, 3.0293, 3.3223, 3.6094, // 10..14 16/64QAM
        3.9023, 4.2129, 4.5234, 4.8164, 5.1152, // 15..19 64QAM
        5.3320, 5.5547, 5.8906, 6.2266, 6.5703, // 20..24 256QAM
        6.9141, 7.1602, 7.4063, // 25..27 256QAM
    ];
    if let Some(&se) = TABLE.get(usize::from(mcs.mcs)) {
        return se;
    }
    match mcs.mod_order {
        0 => 1.2,
        1 => 2.6,
        2 => 4.8,
        3 => 6.8,
        4 => 7.4,
        _ => 2.5,
    }
}

/// Fallback spectral efficiency (bits/s/Hz) from SINR (dB) using a 3GPP-calibrated
/// Shannon/CQI curve when live MCS is unavailable (e.g. RRC Idle).
fn sinr_spectral_efficiency(sinr_db: f64) -> f64 {
    let lin = 10f64.powf(sinr_db.clamp(-10.0, 35.0) / 10.0);
    (0.75 * (1.0 + lin).log2()).clamp(0.23, 7.41)
}

fn round1(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        (v * 10.0).round() / 10.0
    }
}

fn carrier_is_configured(c: &CarrierComponent) -> bool {
    if c.role.eq_ignore_ascii_case("PCC") {
        return true;
    }
    // In Quectel +QCAINFO and QMI LTE CPHY CA, pcell_state == Some(0) denotes a deconfigured/deactivated SCC.
    c.pcell_state != Some(0)
}

fn carrier_is_active_now(c: &CarrierComponent, rrc_state: &str) -> bool {
    if c.role.eq_ignore_ascii_case("PCC") {
        return true;
    }
    if !carrier_is_configured(c) {
        return false;
    }
    // During RRC IDLE_CAMPED, standby-configured SCCs (pcell_state == Some(1)) remain in the
    // configured envelope (`configured_carriers`) while only the PCC is actively scheduled.
    if rrc_state == "IDLE_CAMPED" && c.pcell_state == Some(1) {
        return false;
    }
    true
}

fn extract_sinr_db(modem: &ModemSnapshot, dp: &DataplaneSnapshot) -> Option<f64> {
    if let Some(s) = modem.serving.as_ref()
        && let Some(v) = s.nsa_nr5g_sinr.or(s.sinr)
    {
        return Some(v);
    }
    if let Some(sig) = dp.nas_signal.as_ref()
        && let Some(v) = sig.nr5g_snr_db.or(sig.lte_snr_db)
    {
        return Some(f64::from(v));
    }
    let vals: Vec<f64> = modem.mimo.sinr.iter().flatten().copied().collect();
    if vals.is_empty() {
        None
    } else {
        Some(vals.iter().sum::<f64>() / vals.len() as f64)
    }
}

fn extract_cqi_spectral_efficiency(
    modem: &ModemSnapshot,
    dp: &DataplaneSnapshot,
    phy: Option<&PhyDiagnostics>,
) -> Option<f64> {
    let prefer_nr = modem
        .serving
        .as_ref()
        .is_some_and(|s| s.rat.starts_with("NR5G"))
        || dp.nas_sys.as_ref().is_some_and(|s| s.nr5g_ps_attached);
    let qmi_cqi = dp
        .nas_cqi
        .as_ref()
        .and_then(|c| c.primary_cqi(prefer_nr))
        .or(dp.qrtr_radio.cqi);
    let phy_cqi = phy
        .and_then(|p| {
            if prefer_nr {
                p.nr5g_csi.as_ref().or(p.lte_csi.as_ref())
            } else {
                p.lte_csi.as_ref().or(p.nr5g_csi.as_ref())
            }
        })
        .and_then(|c| u8::try_from(c.cqi).ok());
    qmi_cqi
        .or(phy_cqi)
        .and_then(crate::qmi::nas::cqi_to_spectral_efficiency_256qam)
}

/// Layers the modem reports for this carrier (`nr5g_mimo_info`), if it does.
fn reported_dl_layers(c: &CarrierComponent) -> Option<u8> {
    c.dl_mimo_layers.filter(|l| *l > 0).map(|l| l.min(4))
}

/// Most layers any carrier can use. What the modem reports counts; receiving
/// on four antennas does not mean that the cell sends four layers. Without a
/// report, the number of antennas that hear the cell is the best guess.
fn extract_max_mimo_layers(
    modem: &ModemSnapshot,
    phy: Option<&PhyDiagnostics>,
    registered: bool,
) -> u8 {
    if !registered {
        return 0;
    }
    if let Some(reported) = modem
        .carriers
        .iter()
        .filter(|c| carrier_is_configured(c))
        .filter_map(reported_dl_layers)
        .max()
    {
        return reported;
    }
    let valid_chains = modem
        .mimo
        .rsrp
        .iter()
        .filter(|v| v.is_some_and(|r| r > -139.0))
        .count();
    let chain_layers: u8 = match valid_chains {
        4.. => 4,
        2..=3 => 2,
        1 => 1,
        _ => 0,
    };
    let phy_max = phy
        .and_then(|p| p.nr5g_mimo_layers.or(p.nr5g_active_rank))
        .and_then(|r| u8::try_from(r.clamp(1, 4)).ok())
        .unwrap_or(0);
    let best = chain_layers.max(phy_max);
    if best > 0 {
        best.clamp(1, 4)
    } else {
        2
    }
}

fn extract_mimo_rank(
    modem: &ModemSnapshot,
    phy: Option<&PhyDiagnostics>,
    registered: bool,
) -> u8 {
    if !registered {
        return 0;
    }
    if let Some(r) = phy.and_then(|p| p.nr5g_active_rank.or(p.nr5g_mimo_layers)) {
        return u8::try_from(r.clamp(1, 4)).unwrap_or(2);
    }
    if let Some(max_layers) = modem
        .carriers
        .iter()
        .filter(|c| carrier_is_configured(c))
        .filter_map(|c| c.dl_mimo_layers)
        .max()
        && max_layers > 0
    {
        return max_layers.clamp(1, 4);
    }
    let valid_chains = modem
        .mimo
        .rsrp
        .iter()
        .filter(|v| v.is_some_and(|r| r > -139.0))
        .count();
    match valid_chains {
        4.. => 4,
        2..=3 => 2,
        1 => 1,
        _ => 2,
    }
}

/// Extract numeric band identifier (`"n41"` -> `Some(41)`, `"B66"` -> `Some(66)`).
fn parse_band_number(band: &str) -> Option<u16> {
    let digits: String = band.chars().filter(char::is_ascii_digit).collect();
    digits.parse::<u16>().ok()
}

/// True for TDD mid-band NR (`n41`, `n77`, `n78`) supporting Rel-17/18 PC1.5 HPUE (`29 dBm`)
/// and `2×2 UL MIMO` on SDX75.
fn is_tdd_midband_nr(band: &str) -> bool {
    let trimmed = band.trim();
    if !trimmed.starts_with(['n', 'N']) {
        return false;
    }
    matches!(parse_band_number(trimmed), Some(41 | 77 | 78))
}

/// 3GPP Rel-17/18 UE max TX power ceiling (`dBm`) by band class:
/// - **PC1.5 HPUE (`29.0 dBm`)** on TDD mid-band NR (`n41`, `n77`, `n78`)
/// - **PC2 (`26.0 dBm`)** on other TDD NR bands and LTE `B41`
/// - **PC3 (`23.0 dBm`)** on FDD bands
fn band_max_tx_dbm(band: &str, duplex_mode: &str) -> f64 {
    if is_tdd_midband_nr(band) {
        return 29.0;
    }
    let trimmed = band.trim();
    let num = parse_band_number(trimmed);
    if is_tdd_band(trimmed, duplex_mode)
        && (trimmed.starts_with(['n', 'N']) || num == Some(41))
    {
        return 26.0;
    }
    23.0
}

/// Resolve per-carrier UL MIMO spatial layers (`1` or `2`):
/// honors explicit modem-reported `ul_mimo_layers` when present, and infers `2×2 UL MIMO`
/// on TDD mid-band (`n41`/`n77`/`n78`) when SINR `>= 12 dB` and UL TX headroom `>= 3 dB`.
fn resolve_carrier_ul_mimo(
    band: &str,
    explicit_ul_layers: Option<u8>,
    sinr_db: Option<f64>,
    ul_headroom_db: Option<f64>,
) -> u8 {
    if let Some(layers) = explicit_ul_layers
        && layers > 0
    {
        return layers.clamp(1, 2);
    }
    if is_tdd_midband_nr(band)
        && sinr_db.is_some_and(|s| s >= 12.0)
        && ul_headroom_db.is_none_or(|h| h >= 3.0)
    {
        2
    } else {
        1
    }
}

/// Derive RRC connection state (`"CONNECTED"` vs `"IDLE_CAMPED"`).
///
/// Precedence:
/// 1. Live user-plane / QMI `0x005A` `tx_rx_in_traffic == Some(true)` (including `>= 250 kbps`
///    cellular WAN throughput or an active speedtest) ALWAYS wins over stale `phy.rrc_state`
///    or `0x00D2` `Idle`.
/// 2. Verified `0x005A` `tx_rx_in_traffic == Some(false)` yields `"IDLE_CAMPED"` unless
///    `serving.state == "CONNECT"`.
/// 3. Vendor-neutral QMI `0x00D2` `dp.nas_rrc_state` applies when `0x005A` is absent.
/// 4. Slow/on-demand AT `phy.rrc_state` applies only when both QMI `0x005A` and `0x00D2`
///    are absent, preventing stale pre-speedtest `"Idle"` snapshots from masking active CA.
fn derive_rrc_state(
    modem: &ModemSnapshot,
    dp: &DataplaneSnapshot,
    phy: Option<&PhyDiagnostics>,
    tx_rx_in_traffic: Option<bool>,
    registered: bool,
) -> &'static str {
    if !registered {
        return "IDLE_CAMPED";
    }
    if tx_rx_in_traffic == Some(true) {
        return "CONNECTED";
    }
    let serving_state_connected = modem.serving.as_ref().is_some_and(|s| {
        let st = s.state.trim();
        st.eq_ignore_ascii_case("CONNECT") || st.eq_ignore_ascii_case("CONNECTED")
    });
    if tx_rx_in_traffic == Some(false) {
        return if serving_state_connected {
            "CONNECTED"
        } else {
            "IDLE_CAMPED"
        };
    }
    let prefer_nr = modem
        .serving
        .as_ref()
        .is_some_and(|s| s.rat.starts_with("NR5G"))
        || dp.nas_sys.as_ref().is_some_and(|s| s.nr5g_ps_attached);
    if let Some(nas_rrc) = dp
        .nas_rrc_state
        .as_ref()
        .and_then(|r| r.effective(prefer_nr))
    {
        return if nas_rrc == crate::qmi::nas::NasRrcState::Connected || serving_state_connected {
            "CONNECTED"
        } else {
            "IDLE_CAMPED"
        };
    }
    if let Some(rrc) = phy.and_then(|p| p.rrc_state.as_ref()) {
        let lower = rrc.state_name.trim().to_ascii_lowercase();
        if lower.contains("idle") || lower.contains("inactive") || lower.contains("camp") {
            return "IDLE_CAMPED";
        }
        if lower.contains("connect") || lower.contains("active") || rrc.state_code >= 2 {
            return "CONNECTED";
        }
    }
    if serving_state_connected {
        "CONNECTED"
    } else {
        "IDLE_CAMPED"
    }
}

fn extract_ul_power_metrics(
    modem: &ModemSnapshot,
    phy: Option<&PhyDiagnostics>,
    registered: bool,
) -> (Option<f64>, Option<f64>) {
    if !registered {
        return (None, None);
    }
    // Determine primary UL band (prefer active PCC carrier, else serving cell / NSA NR band).
    let primary_band = modem
        .carriers
        .iter()
        .find(|c| c.role.eq_ignore_ascii_case("PCC") && !c.band.trim().is_empty())
        .map(|c| (c.band.as_str(), ""))
        .or_else(|| {
            modem.serving.as_ref().map(|s| {
                if let Some(nr) = s.nsa_nr5g_band.as_deref()
                    && !nr.trim().is_empty()
                    && nr.trim() != "-"
                {
                    (nr, "")
                } else {
                    (s.band.as_str(), s.duplex_mode.as_str())
                }
            })
        });
    let modeled_max = primary_band.map(|(b, d)| band_max_tx_dbm(b, d));

    if let Some(d) = phy.and_then(|p| p.nr5g_tx_pwr_detail.as_ref()) {
        let max_dbm = if d.max_dbm > 0 {
            f64::from(d.max_dbm)
        } else {
            modeled_max.unwrap_or(23.0)
        };
        return (Some(round1(max_dbm)), Some(f64::from(d.headroom_db.max(0))));
    }
    let max_dbm = modeled_max.unwrap_or(23.0);
    let headroom = modem
        .serving
        .as_ref()
        .and_then(|s| s.tx_power)
        .filter(|tx| tx.is_finite() && (-50.0..=30.0).contains(tx))
        .map(|tx| round1((max_dbm - tx).max(0.0)));
    (modeled_max.map(round1), headroom)
}

fn derive_rrc_camp_posture(
    modem: &ModemSnapshot,
    dp: &DataplaneSnapshot,
    _phy: Option<&PhyDiagnostics>,
) -> &'static str {
    let Some(serving) = modem.serving.as_ref() else {
        return "offline";
    };
    if !crate::telemetry::is_modem_registered(Some(serving))
        || (modem.answering == Some(true) && modem.identity.cfun != 1)
    {
        return "offline";
    }
    let rat_upper = serving.rat.trim().to_ascii_uppercase();
    if rat_upper.contains("NR5G-SA")
        || dp.nas_sys.as_ref().is_some_and(|s| s.rat == "NR5G-SA")
    {
        return "active_5g_sa";
    }
    let has_active_nr_leg = rat_upper.contains("NR5G-NSA")
        || rat_upper.contains("ENDC")
        || serving
            .nsa_nr5g_band
            .as_deref()
            .is_some_and(|b| !b.trim().is_empty() && b.trim() != "-")
        || modem.carriers.iter().any(|c| {
            carrier_is_configured(c)
                && c.band.trim().starts_with(['n', 'N'])
        })
        || dp.nas_sys.as_ref().is_some_and(|s| s.rat == "NR5G-NSA+SA");
    if has_active_nr_leg {
        return "active_5g_endc";
    }
    let endc_ready = dp
        .nas_sys
        .as_ref()
        .is_some_and(|s| s.endc_available == Some(true) && s.restrict_dcnr != Some(true));
    if endc_ready {
        "idle_lte_anchor_5g_ready"
    } else {
        "lte_only"
    }
}

fn is_thermal_throttling(
    modem: &ModemSnapshot,
    phy: Option<&PhyDiagnostics>,
    dsp: Option<&DspTelemetrySnapshot>,
) -> bool {
    if dsp.is_some_and(|d| d.any_throttling || d.tmd_devices.iter().any(|t| t.current_level > 0)) {
        return true;
    }
    if phy.and_then(|p| p.overheat_ind) == Some(true) {
        return true;
    }
    modem
        .thermals
        .iter()
        .any(|t| t.celsius.is_finite() && t.celsius >= THERMAL_SENSOR_FALLBACK_C)
}

/// Unified hardware offload classification shared with `/api/v1/dataplane/status`
/// via [`crate::dataplane::ipa::classify_ipa_offload`].
fn classify_snapshot_offload(dp: &DataplaneSnapshot) -> (&'static str, &'static str, Option<f64>) {
    let ipa = &dp.kernel.ipa_offload;
    let ipa_hw_present = dp.kernel.ipa_dev_present
        || ipa.hw_type.is_some()
        || ipa.eth_offload_driver.is_some()
        || dp.ipa_ippt_active
        || matches!(ipa.ipa_state.as_str(), "ipa_active" | "ipa_dma_ready" | "hw_active" | "hw_ready_idle")
        || dp.hw_offload_mode == "ipav5";
    let base_pct = dp
        .eth_hardware_offload_pct
        .or(ipa.eth_hardware_offload_pct);
    // If snapshot already carries an explicit active hw_stats or IOSS reading, use the
    // single canonical classifier in `dataplane::ipa`.
    let (mut mode, mut state, mut pct) =
        crate::dataplane::ipa::classify_ipa_offload(crate::dataplane::ipa::IpaClassifyInput {
            ipa_hw_present,
            eth_hwp_rx_packets: ipa.eth_hwp_rx_packets,
            eth_exp_rx_packets: ipa.eth_exp_rx_packets,
            ipa_eth_cons_ring_util: ipa.ipa_eth_cons_ring_util,
            cons_delta: None,
            hw_stats_packets: ipa.hw_stats_packets,
            measured_pct: base_pct,
            sfe_loaded: dp.sfe_loaded || dp.hw_offload_mode == "sfe",
            sw_flowtable_active: dp.flow_offload_active || ipa.ipa_state == "sw_flowtable",
        });
    // Preserve explicit active state/percentage when populated on synthetic or pre-classified snapshots.
    if (ipa.ipa_state == "ipa_active" || ipa.ipa_state == "hw_active")
        || (dp.hw_offload_mode == "ipav5" && base_pct.is_some_and(|p| p > 0.0))
    {
        mode = "ipav5";
        state = "ipa_active";
        pct = base_pct.or(pct);
    } else if pct.is_none() && base_pct.is_some() {
        pct = base_pct;
    }
    (mode, state, pct)
}

pub fn resolve_hw_offload(dp: &DataplaneSnapshot) -> (&'static str, Option<f64>) {
    let (mode, _state, pct) = classify_snapshot_offload(dp);
    (mode, pct)
}

/// Resolve truthful IPAv5.5 / fastpath offload posture using the single unified
/// classifier shared with `/api/v1/dataplane/status`.
pub fn resolve_ipa_state(
    dp: &DataplaneSnapshot,
    hw_offload_mode: &str,
    hw_offload_pct: Option<f64>,
) -> &'static str {
    if hw_offload_mode == "ipav5" && hw_offload_pct.is_some_and(|p| p > 0.0) {
        return "ipa_active";
    }
    if hw_offload_mode == "sfe" {
        return "sw_flowtable";
    }
    let (_mode, state, _pct) = classify_snapshot_offload(dp);
    state
}

#[allow(clippy::too_many_arguments)]
fn compute_with_tracker(
    modem: &ModemSnapshot,
    dp: &DataplaneSnapshot,
    phy: Option<&PhyDiagnostics>,
    dsp: Option<&DspTelemetrySnapshot>,
    hw_offload_mode: &str,
    hw_offload_pct: Option<f64>,
    tracker: &mut PhyCapacityTracker,
    now: Instant,
) -> PhyCapacitySnapshot {
    compute_with_tracker_tx_rx(
        modem,
        dp,
        phy,
        dsp,
        None,
        hw_offload_mode,
        hw_offload_pct,
        tracker,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_with_tracker_tx_rx(
    modem: &ModemSnapshot,
    dp: &DataplaneSnapshot,
    phy: Option<&PhyDiagnostics>,
    dsp: Option<&DspTelemetrySnapshot>,
    tx_rx_in_traffic: Option<bool>,
    hw_offload_mode: &str,
    hw_offload_pct: Option<f64>,
    tracker: &mut PhyCapacityTracker,
    now: Instant,
) -> PhyCapacitySnapshot {
    let posture = derive_rrc_camp_posture(modem, dp, phy);
    let registered = posture != "offline";
    let rrc_state = derive_rrc_state(modem, dp, phy, tx_rx_in_traffic, registered);
    let sinr_db = extract_sinr_db(modem, dp);
    let mimo_rank = extract_mimo_rank(modem, phy, registered);
    let max_mimo_layers = extract_max_mimo_layers(modem, phy, registered);
    let scheduled_mimo_rank = if !registered {
        None
    } else {
        phy.and_then(|p| p.nr5g_active_rank)
            .and_then(|r| u8::try_from(r.clamp(1, 4)).ok())
            .or_else(|| (mimo_rank > 0).then_some(mimo_rank))
    };
    let (ul_max_tx_dbm, ul_headroom_db) = extract_ul_power_metrics(modem, phy, registered);
    let ul_power_limited = ul_headroom_db.is_some_and(|h| h <= UL_POWER_LIMITED_HEADROOM_DB);

    let dl_mcs_detail = phy.and_then(|p| p.nr5g_dl_mcs.as_ref());
    let ul_mcs_detail = phy.and_then(|p| p.nr5g_ul_mcs.as_ref());
    let scheduled_dl_mcs = dl_mcs_detail.map(|m| m.mcs);
    let scheduled_ul_mcs = ul_mcs_detail.map(|m| m.mcs);
    let dl_bler_pct = phy
        .and_then(|p| p.nr5g_dl_bler.or(p.lte_dl_bler))
        .map(|v| v.clamp(0.0, 100.0));
    let ul_bler_pct = phy
        .and_then(|p| p.nr5g_ul_bler)
        .map(|v| v.clamp(0.0, 100.0))
        .or(dl_bler_pct);

    let cqi_se = extract_cqi_spectral_efficiency(modem, dp, phy);
    let sinr_se = sinr_db.map(sinr_spectral_efficiency);
    let channel_se = match (cqi_se, sinr_se) {
        (Some(c), Some(s)) if rrc_state != "CONNECTED" => Some(c.max(s)),
        // Never let an uncorroborated CQI collapse CONNECTED spectral efficiency below
        // 0.65 * sinr_se when live scheduled MCS is absent; confirmed low MCS under load
        // bypasses `channel_se` via `scheduled_dl_se`.
        (Some(c), Some(s)) => Some(c.max(0.65 * s)),
        (Some(c), None) => Some(c),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    };

    let scheduled_dl_se = dl_mcs_detail.map(mcs_spectral_efficiency);
    let scheduled_ul_se = ul_mcs_detail.map(mcs_spectral_efficiency);

    // Guard against tiny idle/keepalive grants (e.g., dl_mcs=3, rank=2 at SINR=22.5 dB)
    // masquerading as the radio's RF channel ceiling.
    let idle_or_keepalive_dl = rrc_state == "IDLE_CAMPED"
        || dl_mcs_detail.is_some_and(|m| {
            m.mcs <= 8
                && (sinr_db.is_some_and(|s| s >= 10.0)
                    || cqi_se.is_some_and(|se| se > mcs_spectral_efficiency(m)))
        });
    let idle_or_keepalive_ul = rrc_state == "IDLE_CAMPED"
        || ul_mcs_detail
            .is_some_and(|m| m.mcs <= 8 && sinr_db.is_some_and(|s| s >= 10.0));

    let dl_se = if !registered {
        0.0
    } else if idle_or_keepalive_dl {
        match (scheduled_dl_se, channel_se) {
            (Some(m), Some(c)) => m.max(c),
            (Some(m), None) => m,
            (None, Some(c)) => c,
            (None, None) => 2.0,
        }
    } else {
        scheduled_dl_se.or(channel_se).unwrap_or(2.0)
    };
    let ul_se = if !registered {
        0.0
    } else if idle_or_keepalive_ul {
        match (scheduled_ul_se, sinr_se) {
            (Some(m), Some(s)) => m.max(s),
            (Some(m), None) => m,
            (None, Some(s)) => s,
            (None, None) => 1.5,
        }
    } else {
        scheduled_ul_se.or(sinr_se).unwrap_or(1.5)
    };

    let dl_bler_scale = (1.0 - dl_bler_pct.unwrap_or(0.0) / 100.0).clamp(0.0, 1.0);
    let ul_bler_scale = (1.0 - ul_bler_pct.unwrap_or(0.0) / 100.0).clamp(0.0, 1.0);

    let default_duplex = modem
        .serving
        .as_ref()
        .map(|s| s.duplex_mode.as_str())
        .unwrap_or("");

    let mut active_carriers = 0usize;
    let mut configured_carriers = 0usize;
    let mut scc_count = 0usize;
    let mut ul_ca_carriers = 0u8;
    let mut ul_mimo_layers = 0u8;
    let mut total_bw_mhz = 0.0f64;
    let mut configured_bw_mhz = 0.0f64;
    let mut dl_mbps = 0.0f64;
    let mut ul_mbps = 0.0f64;

    if registered {
        let configured_list: Vec<&CarrierComponent> = modem
            .carriers
            .iter()
            .filter(|c| carrier_is_configured(c))
            .collect();
        if !configured_list.is_empty() {
            for c in configured_list {
                let bw = c.bandwidth_mhz.unwrap_or(0.0).max(0.0);
                if bw <= 0.0 {
                    continue;
                }
                configured_carriers += 1;
                configured_bw_mhz += bw;
                if !c.role.eq_ignore_ascii_case("PCC") {
                    scc_count += 1;
                }
                if carrier_is_active_now(c, rrc_state) {
                    active_carriers += 1;
                    total_bw_mhz += bw;
                }
                let (dl_ratio, ul_ratio) = slot_ratios(&c.band, "");
                let effective_rank = if let Some(reported) = reported_dl_layers(c) {
                    reported
                } else if idle_or_keepalive_dl {
                    max_mimo_layers.clamp(1, 4)
                } else if max_mimo_layers >= 4 && sinr_db.is_some_and(|s| s >= 12.0) {
                    mimo_rank.max(max_mimo_layers).clamp(1, 4)
                } else {
                    mimo_rank.clamp(1, 4)
                };
                dl_mbps += bw
                    * dl_ratio
                    * f64::from(effective_rank)
                    * dl_se
                    * NR_DL_OVERHEAD
                    * dl_bler_scale;

                if c.ul_configured || c.role.eq_ignore_ascii_case("PCC") {
                    let ul_bw = c.ul_bandwidth_mhz.unwrap_or(bw).max(0.0);
                    if ul_bw > 0.0 {
                        ul_ca_carriers = ul_ca_carriers.saturating_add(1);
                        let c_ul_layers = resolve_carrier_ul_mimo(
                            &c.band,
                            c.ul_mimo_layers,
                            c.sinr.or(sinr_db),
                            ul_headroom_db,
                        );
                        ul_mimo_layers = ul_mimo_layers.max(c_ul_layers);
                        ul_mbps += ul_bw
                            * ul_ratio
                            * f64::from(c_ul_layers)
                            * ul_se
                            * NR_UL_OVERHEAD
                            * ul_bler_scale;
                    }
                }
            }
        } else if let Some(s) = modem.serving.as_ref() {
            let effective_rank = if idle_or_keepalive_dl {
                max_mimo_layers.max(mimo_rank).max(1)
            } else {
                mimo_rank.max(1)
            };
            let bw = s.dl_bandwidth_mhz.unwrap_or(20.0).max(0.0);
            if bw > 0.0 {
                active_carriers += 1;
                configured_carriers += 1;
                total_bw_mhz += bw;
                configured_bw_mhz += bw;
                let (dl_ratio, ul_ratio) = slot_ratios(&s.band, default_duplex);
                let ul_bw = s.ul_bandwidth_mhz.unwrap_or(bw).max(0.0);
                dl_mbps += bw
                    * dl_ratio
                    * f64::from(effective_rank)
                    * dl_se
                    * NR_DL_OVERHEAD
                    * dl_bler_scale;
                if ul_bw > 0.0 {
                    ul_ca_carriers = ul_ca_carriers.saturating_add(1);
                    let c_ul_layers =
                        resolve_carrier_ul_mimo(&s.band, None, sinr_db, ul_headroom_db);
                    ul_mimo_layers = ul_mimo_layers.max(c_ul_layers);
                    ul_mbps += ul_bw
                        * ul_ratio
                        * f64::from(c_ul_layers)
                        * ul_se
                        * NR_UL_OVERHEAD
                        * ul_bler_scale;
                }
            }
            if let Some(nr_band) = s.nsa_nr5g_band.as_deref()
                && !nr_band.trim().is_empty()
                && nr_band.trim() != "-"
            {
                let nr_bw = s.nsa_nr5g_bw_mhz.unwrap_or(40.0).max(0.0);
                if nr_bw > 0.0 {
                    active_carriers += 1;
                    configured_carriers += 1;
                    scc_count += 1;
                    total_bw_mhz += nr_bw;
                    configured_bw_mhz += nr_bw;
                    let (dl_ratio, ul_ratio) = slot_ratios(nr_band, "");
                    dl_mbps += nr_bw
                        * dl_ratio
                        * f64::from(effective_rank)
                        * dl_se
                        * NR_DL_OVERHEAD
                        * dl_bler_scale;
                    ul_ca_carriers = ul_ca_carriers.saturating_add(1);
                    let c_ul_layers = resolve_carrier_ul_mimo(
                        nr_band,
                        None,
                        s.nsa_nr5g_sinr.or(sinr_db),
                        ul_headroom_db,
                    );
                    ul_mimo_layers = ul_mimo_layers.max(c_ul_layers);
                    ul_mbps += nr_bw
                        * ul_ratio
                        * f64::from(c_ul_layers)
                        * ul_se
                        * NR_UL_OVERHEAD
                        * ul_bler_scale;
                }
            }
        }
    }

    let ipa_state = resolve_ipa_state(dp, hw_offload_mode, hw_offload_pct);
    let thermal_throttle = is_thermal_throttling(modem, phy, dsp);
    let signal = tracker.evaluate(
        now,
        thermal_throttle,
        ul_headroom_db,
        sinr_db,
        scc_count,
        mimo_rank,
    );

    let (ceiling_confidence, model_basis) = if !registered {
        ("none", "offline")
    } else if rrc_state == "IDLE_CAMPED" {
        ("low", "channel_model_idle")
    } else if !idle_or_keepalive_dl && scheduled_dl_se.is_some() && scheduled_mimo_rank.is_some() {
        ("high", "scheduled_mcs")
    } else {
        ("medium", "channel_sinr_cqi")
    };

    PhyCapacitySnapshot {
        updated_at_ms: mono_ms(),
        dl_phy_ceiling_mbps: round1(dl_mbps),
        ul_phy_ceiling_mbps: round1(ul_mbps),
        is_estimate: registered,
        ceiling_confidence: ceiling_confidence.to_string(),
        model_basis: model_basis.to_string(),
        pre_congestion_signal: signal.to_string(),
        rrc_camp_posture: posture.to_string(),
        rrc_state: rrc_state.to_string(),
        ul_power_headroom_db: ul_headroom_db.map(round1),
        ul_max_tx_dbm,
        ul_power_limited,
        ul_ca_carriers,
        ul_mimo_layers,
        hw_offload_mode: hw_offload_mode.to_string(),
        hw_offload_pct: hw_offload_pct.map(round1),
        ipa_state: ipa_state.to_string(),
        active_carriers,
        total_bw_mhz: round1(total_bw_mhz),
        configured_carriers,
        configured_bw_mhz: round1(configured_bw_mhz),
        mimo_rank,
        max_mimo_layers,
        scheduled_mimo_rank,
        dl_mcs: scheduled_dl_mcs,
        ul_mcs: scheduled_ul_mcs,
        scheduled_dl_mcs,
        scheduled_ul_mcs,
        dl_bler_pct: dl_bler_pct.map(round1),
        sinr_db: sinr_db.map(round1),
        downlink_rate: None,
        uplink_rate: None,
    }
}

/// Compute a `PhyCapacitySnapshot` from cached modem + dataplane state, updating the
/// process-global `PhyCapacityTracker` for pre-congestion signal transitions.
#[allow(dead_code)]
pub fn compute_phy_capacity(
    modem: &ModemSnapshot,
    dp: &DataplaneSnapshot,
    hw_offload_mode: &str,
    hw_offload_pct: Option<f64>,
) -> PhyCapacitySnapshot {
    compute_phy_capacity_with_diag(modem, dp, None, None, hw_offload_mode, hw_offload_pct)
}

/// Like [`compute_phy_capacity`], enriched with live `PhyDiagnostics` (MCS, BLER,
/// TX power headroom, active rank, RRC state) and `DspTelemetrySnapshot` (QMI TMD).
pub fn compute_phy_capacity_with_diag(
    modem: &ModemSnapshot,
    dp: &DataplaneSnapshot,
    phy: Option<&PhyDiagnostics>,
    dsp: Option<&DspTelemetrySnapshot>,
    hw_offload_mode: &str,
    hw_offload_pct: Option<f64>,
) -> PhyCapacitySnapshot {
    let mut tracker = PHY_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
    compute_with_tracker(
        modem,
        dp,
        phy,
        dsp,
        hw_offload_mode,
        hw_offload_pct,
        &mut tracker,
        Instant::now(),
    )
}

/// Data was flowing when the modem's modulation was last read.
static MCS_READ_UNDER_LOAD: AtomicBool = AtomicBool::new(false);

/// Called with each new `PhyDiagnostics` reading.
pub fn note_phy_reading(live_wan_traffic: bool) {
    MCS_READ_UNDER_LOAD.store(live_wan_traffic, Ordering::Release);
}

/// While data flows, the modulation of an idle moment (small grants, robust
/// coding) says nothing about the link: leave it to the signal quality.
fn drop_idle_dl_mcs(phy: &mut PhyDiagnostics, live_wan_traffic: bool, read_under_load: bool) {
    if live_wan_traffic && !read_under_load {
        phy.nr5g_dl_mcs = None;
    }
}

/// Compute cached directional counter rates from `TrafficRuntime` without issuing
/// AT commands or splitting offloaded transit across upload/download.
pub fn observed_directional_rates(
    tr: &crate::state::TrafficRuntime,
    dp: &DataplaneSnapshot,
    now_wall_ms: u64,
) -> (Option<DirectionalRateSnapshot>, Option<DirectionalRateSnapshot>) {
    let sample_wall_ms = tr.history.back().map(|p| p.ts);
    let primary_iface = tr.primary_iface.as_str();
    let iface_stat = tr.interfaces.iter().find(|i| i.name == primary_iface);
    let has_cellular_links = dp.links.iter().any(|l| is_cellular_wan_iface(&l.name));
    let link_ok = if has_cellular_links {
        dp.links
            .iter()
            .any(|l| l.name == primary_iface && l.up && l.lower_up)
    } else {
        true
    };
    let primary_matches = is_cellular_wan_iface(primary_iface) && iface_stat.is_some();
    let iface_up = link_ok
        && iface_stat.is_some_and(|i| {
            !matches!(
                i.state.to_ascii_lowercase().as_str(),
                "down" | "dormant" | "notpresent" | "lowerlayerdown"
            )
        });

    let (rx_bytes, rx_bps, tx_bytes, tx_bps) = iface_stat
        .map(|i| (i.rx.bytes_total, i.rx.bps, i.tx.bytes_total, i.tx.bps))
        .unwrap_or((0, 0, 0, 0));

    let dl = cellcore_model::capacity::observe_primary_counter(
        now_wall_ms,
        sample_wall_ms,
        primary_matches,
        iface_up,
        rx_bytes,
        rx_bps,
    )
    .map(DirectionalRateSnapshot::from_model);

    let ul = cellcore_model::capacity::observe_primary_counter(
        now_wall_ms,
        sample_wall_ms,
        primary_matches,
        iface_up,
        tx_bytes,
        tx_bps,
    )
    .map(DirectionalRateSnapshot::from_model);

    (dl, ul)
}

/// Synthesize the current `PhyCapacitySnapshot` directly from cached `AppState`
/// and `dataplane::current_snapshot()` (zero AT commands or subprocess forks).
pub async fn current_phy_capacity(app: &AppState) -> PhyCapacitySnapshot {
    let dp = crate::dataplane::current_snapshot().await;
    let mut phy = app.phy_diag.read().await.clone();
    let dsp = app.dsp_telemetry.read().await.clone();
    let live_wan_traffic = app.has_live_wan_traffic().await;
    drop_idle_dl_mcs(&mut phy, live_wan_traffic, MCS_READ_UNDER_LOAD.load(Ordering::Acquire));
    let (downlink_rate, uplink_rate) = {
        let tr = app.traffic.read().await;
        let now_wall_ms = crate::auth::now_secs().saturating_mul(1_000);
        observed_directional_rates(&tr, &dp, now_wall_ms)
    };
    let carried_mbps = downlink_rate
        .as_ref()
        .and_then(|r| r.delivered_bps)
        .map_or(0.0, |bps| bps as f64 / 1e6);
    let tx_rx_in_traffic = if live_wan_traffic {
        Some(true)
    } else {
        crate::qmi::nas::latest_extended_radio()
            .tx_rx
            .map(|tr| tr.in_traffic)
    };
    let (mode, pct) = resolve_hw_offload(&dp);
    // Borrowed, not cloned, and taken last: nothing below awaits.
    let modem = app.modem.read().await;
    let mut tracker = PHY_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
    let mut cap = compute_with_tracker_tx_rx(
        &modem,
        &dp,
        Some(&phy),
        Some(&dsp),
        tx_rx_in_traffic,
        mode,
        pct,
        &mut tracker,
        Instant::now(),
    );
    // A limit below what the link carries right now cannot be right.
    if cap.is_estimate && carried_mbps > 0.0 {
        cap.dl_phy_ceiling_mbps = cap.dl_phy_ceiling_mbps.max(round1(carried_mbps));
    }
    cap.downlink_rate = downlink_rate;
    cap.uplink_rate = uplink_rate;
    cap
}

/// Append the 6 PHY capacity & hardware offload keys to `r10-modem-ctl status` output.
pub fn append_r10_phy_offload_lines(out: &mut String, cap: &PhyCapacitySnapshot) {
    let _ = writeln!(out, "dl_phy_ceiling_mbps={:.1}", cap.dl_phy_ceiling_mbps);
    let _ = writeln!(out, "ul_phy_ceiling_mbps={:.1}", cap.ul_phy_ceiling_mbps);
    let _ = writeln!(out, "pre_congestion_signal={}", cap.pre_congestion_signal);
    match cap.ul_power_headroom_db {
        Some(v) => {
            let _ = writeln!(out, "ul_power_headroom_db={v:.1}");
        }
        None => out.push_str("ul_power_headroom_db=\n"),
    }
    let _ = writeln!(out, "hw_offload_mode={}", cap.hw_offload_mode);
    match cap.hw_offload_pct {
        Some(v) => {
            let _ = writeln!(out, "hw_offload_pct={v:.1}");
        }
        None => out.push_str("hw_offload_pct=\n"),
    }
}

fn ceiling_shifted_10pct(prev: f64, cur: f64) -> bool {
    if prev <= 0.0 && cur <= 0.0 {
        return false;
    }
    if prev <= 0.0 || cur <= 0.0 {
        return true;
    }
    ((cur - prev).abs() / prev) >= SSE_CEILING_SHIFT_RATIO
}

fn rate_shifted(prev: &Option<DirectionalRateSnapshot>, cur: &Option<DirectionalRateSnapshot>) -> bool {
    match (prev.as_ref().and_then(|r| r.delivered_bps), cur.as_ref().and_then(|r| r.delivered_bps)) {
        (None, None) => false,
        (Some(a), Some(b)) => ceiling_shifted_10pct(a as f64, b as f64),
        _ => true,
    }
}

fn should_push_sse_update(prev: &PhyCapacitySnapshot, cur: &PhyCapacitySnapshot) -> bool {
    prev.pre_congestion_signal != cur.pre_congestion_signal
        || prev.rrc_camp_posture != cur.rrc_camp_posture
        || prev.rrc_state != cur.rrc_state
        || prev.ipa_state != cur.ipa_state
        || prev.active_carriers != cur.active_carriers
        || prev.configured_carriers != cur.configured_carriers
        || (prev.total_bw_mhz - cur.total_bw_mhz).abs() >= 0.5
        || ceiling_shifted_10pct(prev.dl_phy_ceiling_mbps, cur.dl_phy_ceiling_mbps)
        || ceiling_shifted_10pct(prev.ul_phy_ceiling_mbps, cur.ul_phy_ceiling_mbps)
        || rate_shifted(&prev.downlink_rate, &cur.downlink_rate)
        || rate_shifted(&prev.uplink_rate, &cur.uplink_rate)
}

struct PhySseHub {
    tx: tokio::sync::broadcast::Sender<Arc<String>>,
    notify: tokio::sync::Notify,
    started: AtomicBool,
}

static PHY_SSE_HUB: OnceLock<PhySseHub> = OnceLock::new();

fn sse_hub() -> &'static PhySseHub {
    PHY_SSE_HUB.get_or_init(|| {
        let (tx, _) = tokio::sync::broadcast::channel(16);
        PhySseHub {
            tx,
            notify: tokio::sync::Notify::new(),
            started: AtomicBool::new(false),
        }
    })
}

/// Wake the shared PHY-capacity SSE fan-out coordinator when modem, PHY, or dataplane state changes.
pub fn notify_phy_capacity_changed() {
    if let Some(hub) = PHY_SSE_HUB.get() {
        hub.notify.notify_waiters();
    }
}

fn ensure_sse_fanout_started(app: AppState) {
    let hub = sse_hub();
    if hub
        .started
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    tokio::spawn(async move {
        let mut last_snap: Option<PhyCapacitySnapshot> = None;
        let mut last_push = Instant::now();
        let mut last_compute: Option<tokio::time::Instant> = None;
        loop {
            if hub.tx.receiver_count() == 0 {
                // Zero wakeups while no Flight Deck SSE clients are connected.
                hub.notify.notified().await;
                last_snap = None;
                continue;
            }
            tokio::select! {
                _ = hub.notify.notified() => {}
                _ = tokio::time::sleep(SSE_COALESCE_INTERVAL) => {}
            }
            if hub.tx.receiver_count() == 0 {
                continue;
            }
            // The first change after a quiet spell is computed at once; a burst
            // shares one computation. Changes made meanwhile are covered, as the
            // state is read after the wait.
            if let Some(at) = last_compute {
                tokio::time::sleep_until(at + SSE_MIN_COMPUTE_SPACING).await;
            }
            last_compute = Some(tokio::time::Instant::now());
            let cur = current_phy_capacity(&app).await;
            let changed = last_snap
                .as_ref()
                .is_none_or(|prev| should_push_sse_update(prev, &cur));
            if changed || last_push.elapsed() >= SSE_HEARTBEAT_INTERVAL {
                if let Ok(json) = serde_json::to_string(&cur) {
                    let _ = hub.tx.send(Arc::new(json));
                }
                last_snap = Some(cur);
                last_push = Instant::now();
            }
        }
    });
}

/// `GET /api/v1/dataplane/phy-capacity`: fast JSON PHY capacity & pre-congestion snapshot.
pub async fn get_phy_capacity(State(ctx): State<HttpCtx>) -> impl IntoResponse {
    Json(current_phy_capacity(&ctx.app).await)
}

/// `GET /api/v1/dataplane/phy-capacity/stream`: change-driven shared-fanout SSE stream
/// computing one snapshot across all connected tabs, plus `5 s` heartbeat.
///
/// Ends when the session or API token that opened it is revoked or expires.
pub async fn stream_phy_capacity(
    State(ctx): State<HttpCtx>,
    who: Option<Extension<AuthCtx>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let lease = StreamLease::new(&ctx.app, who.as_ref().map(|w| &w.0), &headers);
    let app = ctx.app;
    let hub = sse_hub();
    let rx = hub.tx.subscribe();
    ensure_sse_fanout_started(app.clone());
    hub.notify.notify_waiters();

    let initial = current_phy_capacity(&app).await;
    let initial_json = serde_json::to_string(&initial).unwrap_or_else(|_| "{}".to_string());
    let stream = stream::unfold(
        (Some(initial_json), rx, lease),
        |(first, mut rx, mut lease)| async move {
            if let Some(json) = first {
                let ev = Event::default().event("phy_capacity").data(json);
                return Some((Ok::<Event, Infallible>(ev), (None, rx, lease)));
            }
            loop {
                let msg = tokio::select! {
                    biased;
                    () = lease.ended() => return None,
                    msg = rx.recv() => msg,
                };
                match msg {
                    Ok(payload) => {
                        let ev = Event::default().event("phy_capacity").data((*payload).clone());
                        return Some((Ok::<Event, Infallible>(ev), (None, rx, lease)));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(SSE_HEARTBEAT_INTERVAL)
            .text("heartbeat"),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CellularWanBinding {
    iface: String,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
}

#[derive(Serialize)]
struct WakeRfSnapshotFrame<'a> {
    channel: &'static str,
    modem: &'a ModemSnapshot,
}

fn is_cellular_wan_iface(name: &str) -> bool {
    name.starts_with("rmnet_data") || name.starts_with("wwan") || name.starts_with("ccmni")
}

fn parse_routable_wan_v4(a: &NetlinkAddr) -> Option<Ipv4Addr> {
    if a.scope != 0 && a.scope != 200 {
        return None;
    }
    let ip = a.address.parse::<Ipv4Addr>().ok()?;
    (!ip.is_unspecified() && !ip.is_loopback() && !ip.is_link_local() && !ip.is_multicast())
        .then_some(ip)
}

fn parse_routable_wan_v6(a: &NetlinkAddr) -> Option<Ipv6Addr> {
    if a.scope != 0 && a.scope != 200 {
        return None;
    }
    let ip = a.address.parse::<Ipv6Addr>().ok()?;
    (!ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_unicast_link_local()
        && !ip.is_multicast())
    .then_some(ip)
}

/// Resolve the active L3 cellular WAN interface (`rmnet_data*` / `wwan*` / `ccmni*`)
/// that is `UP + LOWER_UP` with at least one routable WAN IPv4/IPv6 address.
fn resolve_active_cellular_wan(
    links: &[NetlinkLink],
    addrs: &[NetlinkAddr],
) -> Option<CellularWanBinding> {
    let mut candidates: Vec<&NetlinkLink> = links
        .iter()
        .filter(|l| is_cellular_wan_iface(&l.name) && l.up && l.lower_up)
        .collect();
    candidates.sort_by(|a, b| a.name.cmp(&b.name));
    candidates.into_iter().find_map(|link| {
        let mut ipv4 = None;
        let mut ipv6 = None;
        for addr in addrs.iter().filter(|a| a.ifindex == link.ifindex) {
            if ipv4.is_none() {
                ipv4 = parse_routable_wan_v4(addr);
            }
            if ipv6.is_none() {
                ipv6 = parse_routable_wan_v6(addr);
            }
        }
        (ipv4.is_some() || ipv6.is_some()).then(|| CellularWanBinding {
            iface: link.name.clone(),
            ipv4,
            ipv6,
        })
    })
}

fn detect_active_cellular_wan(dp: &DataplaneSnapshot) -> Option<CellularWanBinding> {
    if let (Ok(links), Ok(addrs)) = (netlink::list_links(), netlink::list_addrs())
        && let Some(binding) = resolve_active_cellular_wan(&links, &addrs)
    {
        return Some(binding);
    }
    resolve_active_cellular_wan(&dp.links, &dp.addrs)
}

fn setsockopt_bindtodevice(fd: libc::c_int, iface: &str) -> std::io::Result<()> {
    let c_if = std::ffi::CString::new(iface).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid cellular WAN interface name: {iface}"),
        )
    })?;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr() as *const libc::c_void,
            c_if.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Bind a UDP wake socket strictly to the active cellular WAN interface via
/// `SO_BINDTODEVICE`. If `SO_BINDTODEVICE` returns `EPERM`/`PermissionDenied` in
/// unprivileged sandboxes, fall back to binding the cellular interface's own source IP;
/// NEVER fall back to an unbound `0.0.0.0` / `[::]` socket that could route out `br-lan`.
async fn bind_rrc_wake_socket_with<F>(
    binding: &CellularWanBinding,
    bind_to_dev: F,
) -> Result<(UdpSocket, SocketAddr), String>
where
    F: FnOnce(libc::c_int, &str) -> std::io::Result<()>,
{
    let (source_ip, unspecified, target): (IpAddr, SocketAddr, SocketAddr) =
        if let Some(v4) = binding.ipv4 {
            (
                IpAddr::V4(v4),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
            )
        } else if let Some(v6) = binding.ipv6 {
            (
                IpAddr::V6(v6),
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
                SocketAddr::from((Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), 53)),
            )
        } else {
            return Err(format!(
                "Cellular WAN interface {} has no routable IP address",
                binding.iface
            ));
        };

    let sock = UdpSocket::bind(unspecified)
        .await
        .map_err(|e| format!("UDP bind failed: {e}"))?;
    match bind_to_dev(sock.as_raw_fd(), &binding.iface) {
        Ok(()) => Ok((sock, target)),
        Err(err)
            if err.kind() == std::io::ErrorKind::PermissionDenied
                || err.raw_os_error() == Some(libc::EPERM) =>
        {
            drop(sock);
            let src_sock = UdpSocket::bind(SocketAddr::new(source_ip, 0))
                .await
                .map_err(|e| {
                    format!(
                        "SO_BINDTODEVICE({}) EPERM and cellular source IP {} bind failed: {e}",
                        binding.iface, source_ip
                    )
                })?;
            Ok((src_sock, target))
        }
        Err(err) => Err(format!("SO_BINDTODEVICE({}) failed: {err}", binding.iface)),
    }
}

async fn send_rrc_wake_pulse(sock: &UdpSocket, target: SocketAddr) -> Result<usize, String> {
    tokio::time::timeout(Duration::from_secs(1), sock.send_to(&RRC_WAKE_PACKET, target))
        .await
        .map_err(|_| "UDP wake packet timed out".to_string())?
        .map_err(|e| format!("UDP send failed: {e}"))
}

/// 2-stage `[250 ms, 650 ms]` RRC-wake & CA discovery orchestration.
///
/// Stage 1 sends the initial UDP pulse, waits `stage1_delay` (`250 ms`), and probes CA.
/// If `carriers <= 1`, Stage 2 sends a second small UDP pulse on the bound cellular socket,
/// waits `stage2_delay` (`+400 ms`, `650 ms` total), and probes CA once more.
async fn execute_two_stage_rrc_wake<FSend, FutSend, FProbe, FutProbe>(
    stage1_delay: Duration,
    stage2_delay: Duration,
    mut send_pulse: FSend,
    mut probe_ca: FProbe,
) -> Result<(usize, u8, usize), String>
where
    FSend: FnMut() -> FutSend,
    FutSend: std::future::Future<Output = Result<usize, String>>,
    FProbe: FnMut() -> FutProbe,
    FutProbe: std::future::Future<Output = usize>,
{
    let mut sent_bytes = send_pulse().await?;
    if !stage1_delay.is_zero() {
        tokio::time::sleep(stage1_delay).await;
    }
    let mut carriers = probe_ca().await;
    let mut stages = 1u8;
    if carriers <= 1 {
        if let Ok(extra) = send_pulse().await {
            sent_bytes += extra;
        }
        if !stage2_delay.is_zero() {
            tokio::time::sleep(stage2_delay).await;
        }
        carriers = probe_ca().await;
        stages = 2;
    }
    Ok((sent_bytes, stages, carriers))
}

fn broadcast_wake_rf_snapshot(app: &AppState, modem: &ModemSnapshot) {
    app.broadcast_frame(&WakeRfSnapshotFrame {
        channel: "rf_snapshot",
        modem,
    });
}

/// `POST /api/v1/dataplane/rrc-wake`: non-disruptive 12-byte UDP wake packet bound strictly
/// to the active cellular WAN interface + 2-stage `[250 ms, 650 ms]` 5G CA re-sample and
/// immediate `rf_snapshot` WebSocket broadcast. Refuses with `409 Conflict` if failover is
/// active on 5G, or `503 Service Unavailable` (`wanUp: false`) when no active cellular WAN
/// interface with a routable address exists (never routes wake packets out `br-lan`).
pub async fn post_rrc_wake(State(ctx): State<HttpCtx>) -> impl IntoResponse {
    let current = current_phy_capacity(&ctx.app).await;
    let on_active_5g = matches!(
        current.rrc_camp_posture.as_str(),
        "active_5g_sa" | "active_5g_endc"
    );
    if crate::obs::failover::is_active() && on_active_5g {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "status": "error",
                "code": "failover_active_5g",
                "error": "RRC wake refused: failover is active and modem is already on active 5G",
                "capacity": current,
            })),
        )
            .into_response();
    }

    let dp = crate::dataplane::current_snapshot().await;
    let Some(binding) = detect_active_cellular_wan(&dp) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "error",
                "code": "wan_down",
                "woke": false,
                "wanUp": false,
                "error": "RRC wake refused: no active cellular WAN interface with routable IP",
                "capacity": current,
            })),
        )
            .into_response();
    };

    let (sock, target) = match bind_rrc_wake_socket_with(&binding, setsockopt_bindtodevice).await {
        Ok(pair) => pair,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({
                    "status": "error",
                    "woke": false,
                    "wanUp": true,
                    "iface": binding.iface,
                    "error": e,
                    "capacity": current,
                })),
            )
                .into_response();
        }
    };

    let stage1_delay = if cfg!(test) {
        Duration::ZERO
    } else {
        RRC_WAKE_STAGE1_DELAY
    };
    let stage2_delay = if cfg!(test) {
        Duration::ZERO
    } else {
        RRC_WAKE_STAGE2_DELAY
    };

    let (sent_bytes, probe_stages, _) = match execute_two_stage_rrc_wake(
        stage1_delay,
        stage2_delay,
        || {
            let sock_ref = &sock;
            let app = &ctx.app;
            async move {
                let n = send_rrc_wake_pulse(sock_ref, target).await?;
                app.wake_rf_loop();
                Ok(n)
            }
        },
        || async {
            crate::telemetry::query_vendor_hal_ca(&ctx.app, crate::smd::Priority::Interactive)
                .await
                .map_or(0, |c| c.len())
        },
    )
    .await
    {
        Ok(res) => res,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({
                    "status": "error",
                    "woke": false,
                    "wanUp": true,
                    "iface": binding.iface,
                    "error": e,
                    "capacity": current,
                })),
            )
                .into_response();
        }
    };

    {
        let modem = ctx.app.modem.read().await;
        broadcast_wake_rf_snapshot(&ctx.app, &modem);
    }
    let refreshed = current_phy_capacity(&ctx.app).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ok",
            "woke": true,
            "wanUp": true,
            "iface": binding.iface,
            "sentBytes": sent_bytes,
            "probeStages": probe_stages,
            "target": target.to_string(),
            "capacity": refreshed,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        parsers::{ServingCellInfo, TempSensor},
        qmi::{dsp::TmdDeviceInfo, nas::SysInfoSnapshot},
        radio_tuning::{RrcStateInfo, TxPowerDetail},
    };

    fn nr_sa_modem(band: &str, duplex: &str, bw_mhz: f64, sinr: f64, mimo_layers: u8) -> ModemSnapshot {
        let mut m = ModemSnapshot {
            answering: Some(true),
            serving: Some(ServingCellInfo {
                state: "CONNECT".into(),
                rat: "NR5G-SA".into(),
                duplex_mode: duplex.into(),
                band: band.into(),
                dl_bandwidth_mhz: Some(bw_mhz),
                ul_bandwidth_mhz: Some(bw_mhz),
                sinr: Some(sinr),
                ..Default::default()
            }),
            carriers: vec![CarrierComponent {
                role: "PCC".into(),
                arfcn: 521_310,
                bandwidth_code: 14,
                bandwidth_mhz: Some(bw_mhz),
                band: band.into(),
                pci: Some(589),
                pcell_state: Some(1),
                ul_configured: true,
                ul_arfcn: Some(521_310),
                ul_bandwidth_mhz: Some(bw_mhz),
                dl_mimo_layers: Some(mimo_layers),
                ul_mimo_layers: Some(1),
                ..Default::default()
            }],
            ..Default::default()
        };
        m.identity.cfun = 1;
        m
    }

    #[test]
    fn tdd_and_fdd_ceilings_reflect_slot_ratios_mimo_mcs_sinr_and_bler() {
        let dp = DataplaneSnapshot::default();
        let now = Instant::now();

        // 100 MHz TDD n41, 4x4 MIMO, MCS 27 (7.4063 bps/Hz), 0% BLER
        let m_tdd = nr_sa_modem("n41", "TDD", 100.0, 22.0, 4);
        let phy_mcs = PhyDiagnostics {
            nr5g_active_rank: Some(4),
            nr5g_dl_mcs: Some(McsDetail { mcs: 27, mod_order: 3, modulation: "256QAM".into() }),
            nr5g_ul_mcs: Some(McsDetail { mcs: 20, mod_order: 2, modulation: "64QAM".into() }),
            nr5g_dl_bler: Some(0.0),
            ..Default::default()
        };
        let mut tr = PhyCapacityTracker::default();
        let cap_tdd = compute_with_tracker(&m_tdd, &dp, Some(&phy_mcs), None, "ipav5", Some(98.5), &mut tr, now);
        // Expected DL: 100 * 0.75 * 4 * 7.4063 * 0.86 = 1910.8 Mbps
        assert!((cap_tdd.dl_phy_ceiling_mbps - 1910.8).abs() < 1.0, "{cap_tdd:?}");
        // Expected UL: 100 * 0.25 * 1 * 5.3320 * 0.92 = 122.6 Mbps
        assert!((cap_tdd.ul_phy_ceiling_mbps - 122.6).abs() < 1.0, "{cap_tdd:?}");
        assert_eq!(cap_tdd.active_carriers, 1);
        assert_eq!(cap_tdd.total_bw_mhz, 100.0);
        assert_eq!(cap_tdd.mimo_rank, 4);
        assert_eq!(cap_tdd.dl_mcs, Some(27));
        assert_eq!(cap_tdd.ul_mcs, Some(20));

        // 20% BLER scales ceiling down by 0.8x
        let mut phy_bler = phy_mcs.clone();
        phy_bler.nr5g_dl_bler = Some(20.0);
        let cap_bler = compute_with_tracker(&m_tdd, &dp, Some(&phy_bler), None, "ipav5", Some(98.5), &mut tr, now);
        assert!((cap_bler.dl_phy_ceiling_mbps - cap_tdd.dl_phy_ceiling_mbps * 0.8).abs() < 1.0, "{cap_bler:?}");

        // FDD n71 (20 MHz, 2x2 MIMO) uses 100% DL / 100% UL slot ratio and SINR fallback when MCS is None
        let m_fdd = nr_sa_modem("n71", "FDD", 20.0, 15.0, 2);
        let mut tr_fdd = PhyCapacityTracker::default();
        let cap_fdd = compute_with_tracker(&m_fdd, &dp, None, None, "sfe", None, &mut tr_fdd, now);
        let se_15db = sinr_spectral_efficiency(15.0);
        let want_dl = round1(20.0 * 1.0 * 2.0 * se_15db * NR_DL_OVERHEAD);
        let want_ul = round1(20.0 * 1.0 * 1.0 * se_15db * NR_UL_OVERHEAD);
        assert_eq!(cap_fdd.dl_phy_ceiling_mbps, want_dl);
        assert_eq!(cap_fdd.ul_phy_ceiling_mbps, want_ul);
        assert_eq!(cap_fdd.dl_mcs, None);
        assert_eq!(cap_fdd.sinr_db, Some(15.0));
    }

    #[test]
    fn detects_all_six_pre_congestion_signals() {
        let dp = DataplaneSnapshot::default();
        let t0 = Instant::now();

        // 1. "none"
        let mut m = nr_sa_modem("n41", "TDD", 100.0, 20.0, 4);
        m.carriers.push(CarrierComponent {
            role: "SCC".into(),
            arfcn: 501_390,
            bandwidth_mhz: Some(80.0),
            band: "n41".into(),
            pcell_state: Some(2),
            dl_mimo_layers: Some(4),
            ..Default::default()
        });
        let mut tr = PhyCapacityTracker::default();
        let c0 = compute_with_tracker(&m, &dp, None, None, "ipav5", Some(99.0), &mut tr, t0);
        assert_eq!(c0.pre_congestion_signal, "none");
        assert_eq!(c0.active_carriers, 2);

        // 2. "scc_deactivated" (SCC drops from 1 -> 0)
        m.carriers[1].pcell_state = Some(0);
        let c1 = compute_with_tracker(&m, &dp, None, None, "ipav5", Some(99.0), &mut tr, t0 + Duration::from_millis(200));
        assert_eq!(c1.pre_congestion_signal, "scc_deactivated");
        assert_eq!(c1.active_carriers, 1);

        // 3. "mimo_rank_drop" (rank drops 4 -> 2)
        m.carriers[0].dl_mimo_layers = Some(2);
        let c2 = compute_with_tracker(&m, &dp, None, None, "ipav5", Some(99.0), &mut tr, t0 + Duration::from_millis(400));
        assert_eq!(c2.pre_congestion_signal, "mimo_rank_drop");

        // 4. "sinr_collapse" (>= 6.0 dB drop within <= 2 s: 20 dB -> 12 dB)
        m.serving.as_mut().unwrap().sinr = Some(12.0);
        let c3 = compute_with_tracker(&m, &dp, None, None, "ipav5", Some(99.0), &mut tr, t0 + Duration::from_millis(800));
        assert_eq!(c3.pre_congestion_signal, "sinr_collapse");

        // 5. "ul_power_limited" (headroom_db <= 2.0)
        let phy_ul = PhyDiagnostics {
            nr5g_active_rank: Some(2),
            nr5g_tx_pwr_detail: Some(TxPowerDetail {
                pusch_dbm: 25,
                pucch_dbm: 20,
                max_dbm: 26,
                srs_dbm: 0,
                headroom_db: 1,
            }),
            ..Default::default()
        };
        let c4 = compute_with_tracker(&m, &dp, Some(&phy_ul), None, "ipav5", Some(99.0), &mut tr, t0 + Duration::from_secs(4));
        assert_eq!(c4.pre_congestion_signal, "ul_power_limited");
        assert_eq!(c4.ul_power_headroom_db, Some(1.0));

        // 6. "thermal_throttle" (highest priority via QMI TMD or thermal sensor)
        let dsp = DspTelemetrySnapshot {
            any_throttling: true,
            tmd_devices: vec![TmdDeviceInfo {
                name: "pa".into(),
                max_level: 3,
                current_level: 2,
                requested_level: 2,
                throttling: true,
            }],
            ..Default::default()
        };
        let c5 = compute_with_tracker(&m, &dp, Some(&phy_ul), Some(&dsp), "ipav5", Some(99.0), &mut tr, t0 + Duration::from_secs(5));
        assert_eq!(c5.pre_congestion_signal, "thermal_throttle");

        // Fallback thermal sensor >= 85 C also triggers thermal_throttle
        m.thermals.push(TempSensor { sensor: "pa".into(), celsius: 86.5, domain: "rf".into() });
        let c6 = compute_with_tracker(&m, &dp, None, None, "ipav5", None, &mut tr, t0 + Duration::from_secs(6));
        assert_eq!(c6.pre_congestion_signal, "thermal_throttle");
    }

    #[test]
    fn derives_all_five_rrc_camp_postures() {
        let mut dp = DataplaneSnapshot::default();
        let now = Instant::now();
        let mut tr = PhyCapacityTracker::default();

        // 1. "offline"
        let offline_m = ModemSnapshot::default();
        let c_off = compute_with_tracker(&offline_m, &dp, None, None, "software", None, &mut tr, now);
        assert_eq!(c_off.rrc_camp_posture, "offline");
        assert_eq!(c_off.dl_phy_ceiling_mbps, 0.0);

        // 2. "active_5g_sa"
        let sa_m = nr_sa_modem("n41", "TDD", 100.0, 18.0, 4);
        assert_eq!(derive_rrc_camp_posture(&sa_m, &dp, None), "active_5g_sa");

        // 3. "active_5g_endc"
        let mut endc_m = ModemSnapshot {
            answering: Some(true),
            serving: Some(ServingCellInfo {
                state: "CONNECT".into(),
                rat: "NR5G-NSA".into(),
                band: "B66".into(),
                nsa_nr5g_band: Some("n41".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        endc_m.identity.cfun = 1;
        assert_eq!(derive_rrc_camp_posture(&endc_m, &dp, None), "active_5g_endc");

        // 4. "idle_lte_anchor_5g_ready"
        let mut lte_idle = ModemSnapshot {
            answering: Some(true),
            serving: Some(ServingCellInfo {
                state: "NOCONN".into(),
                rat: "LTE".into(),
                band: "B66".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        lte_idle.identity.cfun = 1;
        dp.nas_sys = Some(SysInfoSnapshot {
            lte_srv_status: Some(2),
            lte_ps_attached: true,
            endc_available: Some(true),
            restrict_dcnr: Some(false),
            registered: true,
            rat: "NR5G-NSA",
            ..Default::default()
        });
        let phy_idle = PhyDiagnostics {
            rrc_state: Some(RrcStateInfo { rat: "LTE".into(), state_code: 1, state_name: "Idle".into() }),
            ..Default::default()
        };
        assert_eq!(
            derive_rrc_camp_posture(&lte_idle, &dp, Some(&phy_idle)),
            "idle_lte_anchor_5g_ready"
        );

        // 5. "lte_only"
        dp.nas_sys = Some(SysInfoSnapshot {
            lte_srv_status: Some(2),
            lte_ps_attached: true,
            endc_available: Some(false),
            registered: true,
            rat: "LTE",
            ..Default::default()
        });
        assert_eq!(derive_rrc_camp_posture(&lte_idle, &dp, Some(&phy_idle)), "lte_only");
    }

    #[test]
    fn appends_exact_six_r10_phy_offload_lines() {
        let cap = PhyCapacitySnapshot {
            updated_at_ms: 1000,
            dl_phy_ceiling_mbps: 1420.5,
            ul_phy_ceiling_mbps: 118.2,
            pre_congestion_signal: "ul_power_limited".into(),
            rrc_camp_posture: "active_5g_sa".into(),
            rrc_state: "CONNECTED".into(),
            ul_power_headroom_db: Some(1.5),
            ul_max_tx_dbm: Some(29.0),
            ul_power_limited: true,
            ul_ca_carriers: 2,
            ul_mimo_layers: 2,
            hw_offload_mode: "ipav5".into(),
            hw_offload_pct: Some(98.4),
            active_carriers: 2,
            total_bw_mhz: 140.0,
            mimo_rank: 4,
            dl_mcs: Some(24),
            ul_mcs: Some(18),
            dl_bler_pct: Some(1.2),
            sinr_db: Some(19.5),
            ..Default::default()
        };
        let mut out = String::new();
        append_r10_phy_offload_lines(&mut out, &cap);
        assert_eq!(
            out,
            "dl_phy_ceiling_mbps=1420.5\n\
             ul_phy_ceiling_mbps=118.2\n\
             pre_congestion_signal=ul_power_limited\n\
             ul_power_headroom_db=1.5\n\
             hw_offload_mode=ipav5\n\
             hw_offload_pct=98.4\n"
        );

        // Missing optional fields render as empty values (matching r10-modem-ctl status contract).
        let mut cap_none = cap;
        cap_none.ul_power_headroom_db = None;
        cap_none.hw_offload_pct = None;
        let mut out2 = String::new();
        append_r10_phy_offload_lines(&mut out2, &cap_none);
        assert!(out2.contains("ul_power_headroom_db=\n"), "{out2}");
        assert!(out2.contains("hw_offload_pct=\n"), "{out2}");
        assert_eq!(out2.lines().count(), 6);
    }

    #[test]
    fn sse_update_triggers_on_signal_change_or_10pct_ceiling_shift() {
        let base = PhyCapacitySnapshot {
            updated_at_ms: 1,
            dl_phy_ceiling_mbps: 1000.0,
            ul_phy_ceiling_mbps: 100.0,
            pre_congestion_signal: "none".into(),
            rrc_camp_posture: "active_5g_sa".into(),
            rrc_state: "CONNECTED".into(),
            ul_power_headroom_db: Some(8.0),
            ul_max_tx_dbm: Some(29.0),
            ul_power_limited: false,
            ul_ca_carriers: 2,
            ul_mimo_layers: 2,
            hw_offload_mode: "ipav5".into(),
            hw_offload_pct: Some(99.0),
            active_carriers: 2,
            total_bw_mhz: 140.0,
            mimo_rank: 4,
            dl_mcs: Some(22),
            ul_mcs: Some(16),
            dl_bler_pct: Some(0.5),
            sinr_db: Some(18.0),
            ..Default::default()
        };
        let mut small = base.clone();
        small.dl_phy_ceiling_mbps = 950.0; // 5% shift
        assert!(!should_push_sse_update(&base, &small));

        let mut big_dl = base.clone();
        big_dl.dl_phy_ceiling_mbps = 890.0; // 11% shift
        assert!(should_push_sse_update(&base, &big_dl));

        let mut sig = base.clone();
        sig.pre_congestion_signal = "sinr_collapse".into();
        assert!(should_push_sse_update(&base, &sig));
    }

    #[test]
    fn rel17_ul_ca_2x2_ul_mimo_pc15_hpue_and_rrc_state() {
        let dp = DataplaneSnapshot::default();
        let now = Instant::now();
        let mut tr = PhyCapacityTracker::default();

        // 2CC UL-CA: n41 100 MHz TDD (PCC, inferred 2x2 UL MIMO at SINR 20 dB + 9 dB headroom)
        //          + n25 15 MHz FDD (UL SCC, 1x1 UL MIMO)
        let mut m = nr_sa_modem("n41", "TDD", 100.0, 20.0, 4);
        m.serving.as_mut().unwrap().tx_power = Some(20.0); // 29.0 - 20.0 = 9.0 dB headroom (PC1.5 HPUE)
        m.carriers[0].ul_mimo_layers = None; // allow 2x2 UL MIMO inference on n41
        m.carriers.push(CarrierComponent {
            role: "SCC".into(),
            arfcn: 396_000,
            bandwidth_mhz: Some(15.0),
            band: "n25".into(),
            pcell_state: Some(2),
            ul_configured: true,
            ul_bandwidth_mhz: Some(15.0),
            dl_mimo_layers: Some(4),
            ul_mimo_layers: Some(1),
            ..Default::default()
        });
        let phy = PhyDiagnostics {
            nr5g_active_rank: Some(4),
            nr5g_ul_mcs: Some(McsDetail { mcs: 20, mod_order: 2, modulation: "64QAM".into() }),
            rrc_state: Some(RrcStateInfo { rat: "NR5G".into(), state_code: 2, state_name: "Connected".into() }),
            ..Default::default()
        };
        let cap = compute_with_tracker(&m, &dp, Some(&phy), None, "ipav5", Some(99.0), &mut tr, now);
        assert_eq!(cap.ul_ca_carriers, 2);
        assert_eq!(cap.ul_mimo_layers, 2);
        assert_eq!(cap.ul_max_tx_dbm, Some(29.0));
        assert_eq!(cap.ul_power_headroom_db, Some(9.0));
        assert!(!cap.ul_power_limited);
        assert_eq!(cap.rrc_state, "CONNECTED");
        // Expected UL:
        // n41: 100 * 0.25 * 2 * 5.3320 * 0.92 = 245.272 Mbps
        // n25:  15 * 1.00 * 1 * 5.3320 * 0.92 =  73.5816 Mbps
        // Total = 318.9 Mbps
        assert!((cap.ul_phy_ceiling_mbps - 318.9).abs() < 1.0, "{cap:?}");

        // Power-limited on PC1.5 (tx=28 dBm -> 1 dB headroom <= 2 dB) drops inferred 2x2 UL MIMO to 1x1!
        m.serving.as_mut().unwrap().tx_power = Some(28.0);
        let cap_pl = compute_with_tracker(&m, &dp, Some(&phy), None, "ipav5", Some(99.0), &mut tr, now);
        assert_eq!(cap_pl.ul_power_headroom_db, Some(1.0));
        assert!(cap_pl.ul_power_limited);
        assert_eq!(cap_pl.ul_mimo_layers, 1);
        assert_eq!(cap_pl.pre_congestion_signal, "ul_power_limited");

        // PC2 (26 dBm) on LTE B41 / TDD n79, PC3 (23 dBm) on FDD n71
        assert_eq!(band_max_tx_dbm("n41", "TDD"), 29.0);
        assert_eq!(band_max_tx_dbm("n77", "TDD"), 29.0);
        assert_eq!(band_max_tx_dbm("n78", "TDD"), 29.0);
        assert_eq!(band_max_tx_dbm("B41", "TDD"), 26.0);
        assert_eq!(band_max_tx_dbm("n79", "TDD"), 26.0);
        assert_eq!(band_max_tx_dbm("n71", "FDD"), 23.0);

        // Idle camped RRC state
        let phy_idle = PhyDiagnostics {
            rrc_state: Some(RrcStateInfo { rat: "NR5G".into(), state_code: 1, state_name: "Idle".into() }),
            ..Default::default()
        };
        let cap_idle = compute_with_tracker(&m, &dp, Some(&phy_idle), None, "ipav5", None, &mut tr, now);
        assert_eq!(cap_idle.rrc_state, "IDLE_CAMPED");
    }

    #[test]
    fn an_idle_modulation_reading_does_not_limit_a_busy_link() {
        let mcs15 = McsDetail { mcs: 15, mod_order: 2, modulation: "64QAM".into() };
        let read = |live, under_load| {
            let mut phy = PhyDiagnostics { nr5g_dl_mcs: Some(mcs15.clone()), ..Default::default() };
            drop_idle_dl_mcs(&mut phy, live, under_load);
            phy.nr5g_dl_mcs.map(|m| m.mcs)
        };
        assert_eq!(read(true, false), None, "read while idle, used under load");
        assert_eq!(read(true, true), Some(15), "really low under load: counts");
        assert_eq!(read(false, false), Some(15));
        let m = nr_sa_modem("n41", "TDD", 100.0, 23.0, 2);
        let ceiling = |mcs| {
            let phy = PhyDiagnostics { nr5g_dl_mcs: mcs, ..Default::default() };
            compute_with_tracker_tx_rx(&m, &DataplaneSnapshot::default(), Some(&phy), None, Some(true), "ipav5", None, &mut PhyCapacityTracker::default(), Instant::now()).dl_phy_ceiling_mbps
        };
        assert!(ceiling(None) > 1.3 * ceiling(Some(mcs15.clone())));
    }

    #[tokio::test]
    async fn the_limit_is_never_below_what_the_link_carries() {
        let sbx = crate::paths::TestSandbox::new("phy-floor");
        let app = AppState::for_tests(sbx.root.clone(), crate::auth::AuthStore::new(sbx.root.join("sessions")));
        *app.modem.write().await = nr_sa_modem("n41", "TDD", 20.0, 10.0, 1);
        let before = current_phy_capacity(&app).await.dl_phy_ceiling_mbps;
        assert!(before > 0.0 && before < 900.0, "{before}");
        // Stale traffic history (e.g. ts: 1) must NOT clamp the PHY ceiling.
        {
            let mut tr = app.traffic.write().await;
            tr.interfaces.push(crate::state::TrafficInterfaceStats {
                name: "rmnet_data1".into(),
                state: "up".into(),
                rx: crate::state::TrafficDirectionStats {
                    bytes_total: 100_000_000,
                    bps: 900_000_000,
                    ..Default::default()
                },
                tx: Default::default(),
            });
            tr.history.push_back(crate::state::TrafficHistoryPoint { ts: 1, rx_bps: 900_000_000, tx_bps: 0 });
        }
        let stale_cap = current_phy_capacity(&app).await;
        assert_eq!(stale_cap.dl_phy_ceiling_mbps, before);
        assert_eq!(stale_cap.downlink_rate, None);

        // Fresh traffic sample clamps the ceiling and populates downlinkRate without scheduled/sustainable.
        let now_ms = crate::auth::now_secs() * 1_000;
        app.traffic.write().await.history.push_back(crate::state::TrafficHistoryPoint {
            ts: now_ms,
            rx_bps: 900_000_000,
            tx_bps: 0,
        });
        let fresh_cap = current_phy_capacity(&app).await;
        assert_eq!(fresh_cap.dl_phy_ceiling_mbps, 900.0);
        let dl = fresh_cap.downlink_rate.as_ref().expect("fresh downlinkRate");
        assert_eq!(dl.delivered_bps, Some(900_000_000));
        assert_eq!(dl.scheduled_bps, None);
        assert_eq!(dl.sustainable_bps, None);
        assert_eq!(dl.sustainable_range_bps, None);
        assert_eq!(dl.qualified_samples, 0);
        assert_eq!(dl.basis, "primaryInterfaceCounter");
        assert_eq!(fresh_cap.uplink_rate, None);
    }

    #[test]
    fn v7_05_directional_rates_handle_staleness_offload_and_mismatches() {
        use crate::state::{TrafficDirectionStats, TrafficHistoryPoint, TrafficInterfaceStats, TrafficRuntime};
        let dp = DataplaneSnapshot::default();
        let mut tr = TrafficRuntime {
            primary_iface: "rmnet_data1".into(),
            transit_bps: 500_000_000,
            interfaces: vec![TrafficInterfaceStats {
                name: "rmnet_data1".into(),
                state: "up".into(),
                rx: TrafficDirectionStats {
                    bytes_total: 10_000,
                    bps: 120_000_000,
                    ..Default::default()
                },
                tx: TrafficDirectionStats {
                    bytes_total: 0,
                    bps: 0,
                    ..Default::default()
                },
            }],
            ..Default::default()
        };
        tr.history.push_back(TrafficHistoryPoint {
            ts: 10_000,
            rx_bps: 120_000_000,
            tx_bps: 0,
        });

        // Fresh sample (1,000 ms old): DL present, UL zero-reading omitted; transit not split.
        let (dl, ul) = observed_directional_rates(&tr, &dp, 11_000);
        assert_eq!(dl.as_ref().and_then(|r| r.delivered_bps), Some(120_000_000));
        assert_eq!(dl.as_ref().and_then(|r| r.age_ms), Some(1_000));
        assert_eq!(ul, None);

        // Stale sample (> 2,000 ms) -> None.
        assert_eq!(observed_directional_rates(&tr, &dp, 12_001), (None, None));
        // Future sample -> None.
        assert_eq!(observed_directional_rates(&tr, &dp, 9_999), (None, None));
        // Down interface -> None.
        tr.interfaces[0].state = "down".into();
        assert_eq!(observed_directional_rates(&tr, &dp, 11_000), (None, None));
        // Interface mismatch -> None.
        tr.interfaces[0].state = "up".into();
        tr.primary_iface = "rmnet_data0".into();
        assert_eq!(observed_directional_rates(&tr, &dp, 11_000), (None, None));
    }

    #[test]
    fn four_antennas_do_not_double_the_two_layers_the_modem_reports() {
        let dp = DataplaneSnapshot::default();
        let now = Instant::now();
        // Quiet n41 cell with two layers: the modem rests two antennas, then wakes them.
        let mut m = nr_sa_modem("n41", "TDD", 100.0, 23.0, 2);
        m.serving.as_mut().unwrap().state = "NOCONN".into();
        let mut ceiling = |rsrp: Vec<Option<f64>>, layers: Option<u8>| {
            m.mimo.rsrp = rsrp;
            m.carriers[0].dl_mimo_layers = layers;
            let c = compute_with_tracker(&m, &dp, None, None, "ipav5", None, &mut PhyCapacityTracker::default(), now);
            (c.dl_phy_ceiling_mbps, c.max_mimo_layers)
        };
        let two = vec![Some(-78.0), Some(-73.0), None, None];
        let four = vec![Some(-77.0), Some(-70.0), Some(-74.0), Some(-69.0)];
        let quiet = ceiling(two, Some(2));
        assert_eq!(quiet.1, 2);
        assert_eq!(ceiling(four.clone(), Some(2)), quiet);
        // A cell that does send four layers counts as four, also with resting antennas.
        assert_eq!(ceiling(vec![Some(-78.0), Some(-73.0), None, None], Some(4)).1, 4);
        // No report: judged by the antennas.
        assert_eq!(ceiling(four, None).1, 4);
    }

    #[test]
    fn idle_keepalive_mcs_and_rank2_never_depress_4chain_rf_channel_ceiling() {
        let dp = DataplaneSnapshot::default();
        let now = Instant::now();
        let mut tr = PhyCapacityTracker::default();

        // Live bug reproduction: IDLE_CAMPED 4-chain n41 100 MHz cell at SINR=22.5 dB
        // with tiny keepalive grant dl_mcs=3, ul_mcs=23, nr5g_active_rank=2.
        let mut m = nr_sa_modem("n41", "TDD", 100.0, 22.5, 4);
        m.serving.as_mut().unwrap().state = "NOCONN".into();
        m.carriers[0].dl_mimo_layers = None;
        m.carriers[0].ul_mimo_layers = None;
        m.mimo.rsrp = vec![Some(-84.0), Some(-85.0), Some(-86.0), Some(-87.0)];
        let phy = PhyDiagnostics {
            nr5g_active_rank: Some(2),
            nr5g_dl_mcs: Some(McsDetail {
                mcs: 3,
                mod_order: 0,
                modulation: "QPSK".into(),
            }),
            nr5g_ul_mcs: Some(McsDetail {
                mcs: 23,
                mod_order: 3,
                modulation: "256QAM".into(),
            }),
            rrc_state: Some(RrcStateInfo {
                rat: "NR5G".into(),
                state_code: 1,
                state_name: "Idle".into(),
            }),
            ..Default::default()
        };

        let cap = compute_with_tracker(&m, &dp, Some(&phy), None, "ipav5", Some(0.0), &mut tr, now);
        assert_eq!(cap.rrc_state, "IDLE_CAMPED");
        assert!(
            cap.dl_phy_ceiling_mbps > 800.0,
            "expected true 4x4 RF ceiling > 800 Mbps, got {}",
            cap.dl_phy_ceiling_mbps
        );
        assert!(
            cap.dl_phy_ceiling_mbps > cap.ul_phy_ceiling_mbps,
            "DL ceiling ({}) must exceed UL ceiling ({})",
            cap.dl_phy_ceiling_mbps,
            cap.ul_phy_ceiling_mbps
        );
        assert_eq!(cap.max_mimo_layers, 4);
        assert_eq!(cap.scheduled_mimo_rank, Some(2));
        assert_eq!(cap.dl_mcs, Some(3));
        assert_eq!(cap.ul_mcs, Some(23));
        assert_eq!(cap.scheduled_dl_mcs, Some(3));
        assert_eq!(cap.scheduled_ul_mcs, Some(23));

        // 4CC NR5G-SA standby envelope: PCC active (1), 4 configured carriers (>= 200 MHz, 2 UL-CA).
        let qcainfo_4cc = concat!(
            "+QCAINFO: \"PCC\",501390,12,\"NR5G BAND 41\",589\r\n",
            "+QCAINFO: \"SCC\",426530,0,\"NR5G BAND 66\",1,654,1,0,346500\r\n",
            "+QCAINFO: \"SCC\",393410,0,\"NR5G BAND 25\",1,654,0,-,-\r\n",
            "+QCAINFO: \"SCC\",521310,11,\"NR5G BAND 41\",1,589,0,-,-\r\n",
        );
        m.carriers = crate::parsers::parse_carrier_aggregation(qcainfo_4cc);
        let cap_4cc_idle =
            compute_with_tracker(&m, &dp, Some(&phy), None, "ipav5", Some(0.0), &mut tr, now);
        assert_eq!(cap_4cc_idle.active_carriers, 1);
        assert_eq!(cap_4cc_idle.total_bw_mhz, 100.0);
        assert_eq!(cap_4cc_idle.configured_carriers, 4);
        assert!(cap_4cc_idle.configured_bw_mhz >= 200.0);
        assert_eq!(cap_4cc_idle.ul_ca_carriers, 2);
        assert!(cap_4cc_idle.dl_phy_ceiling_mbps > cap.dl_phy_ceiling_mbps);
    }

    #[test]
    fn resolves_all_four_truthful_ipa_states() {
        // 1. "ipa_active": IPAv5 actively offloading
        let dp_active = DataplaneSnapshot {
            hw_offload_mode: "ipav5".into(),
            eth_hardware_offload_pct: Some(98.5),
            ..Default::default()
        };
        assert_eq!(resolve_ipa_state(&dp_active, "ipav5", Some(98.5)), "ipa_active");

        // 2. "ipa_dma_ready": IPAv5 DMA pipes ready on idle link (0% traffic)
        let mut dp_dma = DataplaneSnapshot {
            hw_offload_mode: "software".into(),
            eth_hardware_offload_pct: Some(0.0),
            ..Default::default()
        };
        dp_dma.kernel.ipa_dev_present = true;
        dp_dma.kernel.ipa_offload.hw_type = Some("IPA_HW_v5_5".into());
        dp_dma.kernel.ipa_offload.eth_offload_driver = Some("RTK8125B".into());
        dp_dma.kernel.ipa_offload.ipa_state = "hw_ready_idle".into();
        let (mode, pct) = resolve_hw_offload(&dp_dma);
        assert_eq!(mode, "ipav5");
        assert_eq!(resolve_ipa_state(&dp_dma, mode, pct), "ipa_dma_ready");

        // 3. "sw_flowtable": SFE or nftables software flowtable active
        let dp_sfe = DataplaneSnapshot {
            sfe_loaded: true,
            ..Default::default()
        };
        assert_eq!(resolve_ipa_state(&dp_sfe, "sfe", Some(0.0)), "sw_flowtable");

        let dp_ft = DataplaneSnapshot {
            flow_offload_active: true,
            ..Default::default()
        };
        assert_eq!(resolve_ipa_state(&dp_ft, "software", None), "sw_flowtable");

        // 4. "sw_routed": plain software kernel routing with no IPA / SFE / flowtable
        let dp_sw = DataplaneSnapshot::default();
        assert_eq!(resolve_ipa_state(&dp_sw, "software", None), "sw_routed");
    }

    #[test]
    fn tx_rx_in_traffic_and_serving_connect_override_0x00d2_idle() {
        use crate::qmi::nas::{NasRrcState, RrcStateSnapshot};

        let mut dp = DataplaneSnapshot {
            nas_rrc_state: Some(RrcStateSnapshot {
                lte: None,
                nr5g: Some(NasRrcState::Idle),
            }),
            ..Default::default()
        };

        let mut m = nr_sa_modem("n41", "TDD", 100.0, 22.0, 4);
        m.serving.as_mut().unwrap().state = "NOCONN".into();

        // 0x005A in_traffic == Some(true) MUST yield CONNECTED even when 0x00D2 says Idle.
        assert_eq!(derive_rrc_state(&m, &dp, None, Some(true), true), "CONNECTED");

        // Verified serving state CONNECT MUST yield CONNECTED even when 0x00D2 says Idle.
        m.serving.as_mut().unwrap().state = "CONNECT".into();
        assert_eq!(derive_rrc_state(&m, &dp, None, None, true), "CONNECTED");

        // 0x005A in_traffic == Some(false) blocks bogus 0x00D2 Connected when serving is NOCONN.
        m.serving.as_mut().unwrap().state = "NOCONN".into();
        dp.nas_rrc_state = Some(RrcStateSnapshot {
            lte: None,
            nr5g: Some(NasRrcState::Connected),
        });
        assert_eq!(derive_rrc_state(&m, &dp, None, Some(false), true), "IDLE_CAMPED");
        // Without 0x005A, valid 0x00D2 Connected still promotes to CONNECTED.
        assert_eq!(derive_rrc_state(&m, &dp, None, None, true), "CONNECTED");

        // Stale AT `phy.rrc_state == Some("Idle")` MUST NOT short-circuit live QMI 0x005A
        // `in_traffic == Some(true)` (or >= 250 kbps WAN traffic) OR live 0x00D2 Connected.
        let stale_idle_phy = PhyDiagnostics {
            rrc_state: Some(RrcStateInfo {
                rat: "NR5G".into(),
                state_code: 1,
                state_name: "Idle".into(),
            }),
            ..Default::default()
        };
        assert_eq!(
            derive_rrc_state(&m, &dp, Some(&stale_idle_phy), Some(true), true),
            "CONNECTED"
        );
        assert_eq!(
            derive_rrc_state(&m, &dp, Some(&stale_idle_phy), None, true),
            "CONNECTED"
        );

        // Active-carrier & total-bandwidth transitions (1CC 100 MHz -> 4CA 200 MHz) push SSE immediately.
        let idle_snap = PhyCapacitySnapshot {
            rrc_state: "CONNECTED".into(),
            active_carriers: 1,
            total_bw_mhz: 100.0,
            configured_carriers: 4,
            configured_bw_mhz: 200.0,
            dl_phy_ceiling_mbps: 1407.0,
            ul_phy_ceiling_mbps: 315.0,
            ..Default::default()
        };
        let mut active_4ca = idle_snap.clone();
        active_4ca.active_carriers = 4;
        active_4ca.total_bw_mhz = 200.0;
        assert!(should_push_sse_update(&idle_snap, &active_4ca));
    }

    #[test]
    fn uncorroborated_qmi_cqi_is_bounded_in_idle_and_connected_while_mcs_under_load_applies() {
        use crate::qmi::nas::{CqiInfoSnapshot, Nr5gCcCqi};

        let now = Instant::now();
        let mut tr = PhyCapacityTracker::default();
        // Low uncorroborated QMI CQI=1 (0.1523 bps/Hz) at high SINR=22.0 dB (sinr_se ≈ 5.50).
        let dp = DataplaneSnapshot {
            nas_cqi: Some(CqiInfoSnapshot {
                lte_cqi: vec![],
                nr5g_cc_cqi: vec![Nr5gCcCqi {
                    cc_index: 0,
                    cw0_cqi: Some(1),
                    cw1_cqi: None,
                }],
            }),
            ..Default::default()
        };

        let sinr_se = sinr_spectral_efficiency(22.0);
        // 1. IDLE_CAMPED with dl_mcs_detail == None: uses cqi_se.max(sinr_se) == sinr_se.
        let mut m_idle = nr_sa_modem("n41", "TDD", 100.0, 22.0, 4);
        m_idle.serving.as_mut().unwrap().state = "NOCONN".into();
        let cap_idle =
            compute_with_tracker(&m_idle, &dp, None, None, "ipav5", Some(95.0), &mut tr, now);
        let expected_idle = round1(100.0 * 0.75 * 4.0 * sinr_se * NR_DL_OVERHEAD);
        assert_eq!(cap_idle.rrc_state, "IDLE_CAMPED");
        assert!(
            (cap_idle.dl_phy_ceiling_mbps - expected_idle).abs() < 1.0,
            "idle ceiling {} should match sinr_se ceiling {}",
            cap_idle.dl_phy_ceiling_mbps,
            expected_idle
        );

        // 2. CONNECTED with dl_mcs_detail == None: floor is >= 0.65 * sinr_se.
        let m_conn = nr_sa_modem("n41", "TDD", 100.0, 22.0, 4);
        let cap_conn =
            compute_with_tracker(&m_conn, &dp, None, None, "ipav5", Some(95.0), &mut tr, now);
        let expected_floor = round1(100.0 * 0.75 * 4.0 * (0.65 * sinr_se) * NR_DL_OVERHEAD);
        assert_eq!(cap_conn.rrc_state, "CONNECTED");
        assert!(
            (cap_conn.dl_phy_ceiling_mbps - expected_floor).abs() < 1.0,
            "connected ceiling {} should respect 0.65 * sinr_se floor {}",
            cap_conn.dl_phy_ceiling_mbps,
            expected_floor
        );

        // 3. CONNECTED with confirmed dl_mcs_detail under load (MCS 10 = 2.5703 bps/Hz < 0.65 * sinr_se):
        // confirmed MCS under load IS allowed below 0.65 * sinr_se.
        let phy_load = PhyDiagnostics {
            nr5g_active_rank: Some(4),
            nr5g_dl_mcs: Some(McsDetail {
                mcs: 10,
                mod_order: 1,
                modulation: "16QAM".into(),
            }),
            ..Default::default()
        };
        let cap_load = compute_with_tracker(
            &m_conn,
            &dp,
            Some(&phy_load),
            None,
            "ipav5",
            Some(95.0),
            &mut tr,
            now,
        );
        let expected_load = round1(100.0 * 0.75 * 4.0 * 2.5703 * NR_DL_OVERHEAD);
        assert!(
            (cap_load.dl_phy_ceiling_mbps - expected_load).abs() < 1.0,
            "confirmed MCS under load {} should match {}",
            cap_load.dl_phy_ceiling_mbps,
            expected_load
        );
        assert!(cap_load.dl_phy_ceiling_mbps < expected_floor);
    }

    #[test]
    fn resolves_only_up_cellular_wan_interfaces_and_rejects_lan_or_simless() {
        let mk_link = |ifindex: i32, name: &str, up: bool, lower_up: bool| NetlinkLink {
            ifindex,
            name: name.into(),
            up,
            lower_up,
            mtu: 1420,
            kind: None,
            rmnet_mux_id: None,
            master_index: None,
        };
        let mk_addr = |ifindex: i32, family: u8, addr: &str, scope: u8| NetlinkAddr {
            ifindex,
            family,
            address: addr.into(),
            prefix_len: if family == libc::AF_INET as u8 { 24 } else { 64 },
            scope,
        };

        // SIM-less / LAN-only host (`br-lan` + down `rmnet_data0`): MUST return None (never br-lan!).
        let lan_only_links = vec![
            mk_link(2, "br-lan", true, true),
            mk_link(3, "eth0", true, true),
            mk_link(8, "rmnet_data0", false, false),
        ];
        let lan_only_addrs = vec![
            mk_addr(2, libc::AF_INET as u8, "192.168.1.1", 0),
            mk_addr(8, libc::AF_INET as u8, "10.0.0.2", 0),
        ];
        assert_eq!(resolve_active_cellular_wan(&lan_only_links, &lan_only_addrs), None);

        // Link-local-only cellular interface does not count as routable WAN.
        let ll_links = vec![mk_link(8, "rmnet_data0", true, true)];
        let ll_addrs = vec![mk_addr(8, libc::AF_INET6 as u8, "fe80::1", 253)];
        assert_eq!(resolve_active_cellular_wan(&ll_links, &ll_addrs), None);

        // Active UP+LOWER_UP rmnet_data1 / wwan0 / ccmni0 with routable IPv4/IPv6 resolves cleanly.
        let cell_links = vec![
            mk_link(2, "br-lan", true, true),
            mk_link(9, "rmnet_data1", true, true),
        ];
        let cell_addrs = vec![
            mk_addr(2, libc::AF_INET as u8, "192.168.10.1", 0),
            mk_addr(9, libc::AF_INET as u8, "192.0.0.2", 0),
            mk_addr(9, libc::AF_INET6 as u8, "2001:db8:1::1", 0),
        ];
        let bound = resolve_active_cellular_wan(&cell_links, &cell_addrs).expect("active rmnet");
        assert_eq!(bound.iface, "rmnet_data1");
        assert_eq!(bound.ipv4, Some(Ipv4Addr::new(192, 0, 0, 2)));
        assert_eq!(bound.ipv6, Some("2001:db8:1::1".parse().unwrap()));

        for iface in ["rmnet_data0", "wwan0", "ccmni0"] {
            assert!(is_cellular_wan_iface(iface));
        }
        for non_cell in ["br-lan", "eth0", "lo", "wg0"] {
            assert!(!is_cellular_wan_iface(non_cell));
        }
    }

    #[tokio::test]
    async fn rrc_wake_socket_binding_handles_so_bindtodevice_eperm_and_never_falls_back_to_any() {
        // 1. Successful SO_BINDTODEVICE binds and returns target.
        let binding = CellularWanBinding {
            iface: "rmnet_data0".into(),
            ipv4: Some(Ipv4Addr::new(192, 0, 0, 2)),
            ipv6: None,
        };
        let mut called_iface = String::new();
        let (_sock, target) = bind_rrc_wake_socket_with(&binding, |_fd, iface| {
            called_iface = iface.to_string();
            Ok(())
        })
        .await
        .expect("bindtodevice ok");
        assert_eq!(called_iface, "rmnet_data0");
        assert_eq!(target, SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)));

        // 2. EPERM falls back to binding the cellular source IP directly (simulated with local 127.0.0.1).
        let local_binding = CellularWanBinding {
            iface: "rmnet_data0".into(),
            ipv4: Some(Ipv4Addr::LOCALHOST),
            ipv6: None,
        };
        let (fallback_sock, _) = bind_rrc_wake_socket_with(&local_binding, |_fd, _iface| {
            Err(std::io::Error::from_raw_os_error(libc::EPERM))
        })
        .await
        .expect("EPERM should bind cellular source IP");
        assert_eq!(
            fallback_sock.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "fallback socket must bind cellular source IP, never 0.0.0.0"
        );

        // 3. EPERM with non-local cellular IP fails closed instead of falling back to 0.0.0.0.
        let non_local = CellularWanBinding {
            iface: "rmnet_data0".into(),
            ipv4: Some(Ipv4Addr::new(203, 0, 113, 9)),
            ipv6: None,
        };
        assert!(
            bind_rrc_wake_socket_with(&non_local, |_fd, _iface| {
                Err(std::io::Error::from_raw_os_error(libc::EPERM))
            })
            .await
            .is_err()
        );

        // 4. Non-EPERM SO_BINDTODEVICE error (e.g., ENODEV) fails closed immediately.
        assert!(
            bind_rrc_wake_socket_with(&local_binding, |_fd, _iface| {
                Err(std::io::Error::from_raw_os_error(libc::ENODEV))
            })
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn two_stage_rrc_wake_runs_stage2_only_when_stage1_has_at_most_one_carrier() {
        assert_eq!(RRC_WAKE_STAGE1_DELAY, Duration::from_millis(250));
        assert_eq!(
            RRC_WAKE_STAGE1_DELAY + RRC_WAKE_STAGE2_DELAY,
            Duration::from_millis(650)
        );

        // Case A: Stage 1 sees 1 carrier -> Stage 2 pulse + second probe run and discover 4CC.
        let mut pulses_a = 0usize;
        let mut probes_a = 0usize;
        let (bytes_a, stages_a, carriers_a) = execute_two_stage_rrc_wake(
            Duration::ZERO,
            Duration::ZERO,
            || {
                pulses_a += 1;
                async { Ok(RRC_WAKE_PACKET.len()) }
            },
            || {
                probes_a += 1;
                let n = if probes_a == 1 { 1 } else { 4 };
                async move { n }
            },
        )
        .await
        .expect("2-stage wake ok");
        assert_eq!(pulses_a, 2);
        assert_eq!(probes_a, 2);
        assert_eq!(stages_a, 2);
        assert_eq!(bytes_a, 24);
        assert_eq!(carriers_a, 4);

        // Case B: Stage 1 already discovers 3CC -> stops after 1 stage (12 bytes, 1 probe).
        let mut pulses_b = 0usize;
        let mut probes_b = 0usize;
        let (bytes_b, stages_b, carriers_b) = execute_two_stage_rrc_wake(
            Duration::ZERO,
            Duration::ZERO,
            || {
                pulses_b += 1;
                async { Ok(RRC_WAKE_PACKET.len()) }
            },
            || {
                probes_b += 1;
                async { 3 }
            },
        )
        .await
        .expect("1-stage wake ok");
        assert_eq!(pulses_b, 1);
        assert_eq!(probes_b, 1);
        assert_eq!(stages_b, 1);
        assert_eq!(bytes_b, 12);
        assert_eq!(carriers_b, 3);
    }

    #[tokio::test]
    async fn broadcast_wake_rf_snapshot_emits_rf_snapshot_frame() {
        let dir = std::env::temp_dir().join(format!(
            "cellcore-rrc-wake-ws-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let auth = crate::auth::AuthStore::new(dir.join("sessions"));
        let app = AppState::for_tests(dir.clone(), auth);
        let mut rx = app.ws_tx.subscribe();
        let modem = nr_sa_modem("n41", "TDD", 100.0, 21.0, 4);
        broadcast_wake_rf_snapshot(&app, &modem);
        let raw = rx.recv().await.expect("rf_snapshot frame broadcast");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(parsed["channel"], "rf_snapshot");
        assert_eq!(parsed["modem"]["carriers"].as_array().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn post_rrc_wake_returns_wan_down_without_sending_when_no_cellular_wan() {
        use axum::response::IntoResponse;

        let dir = std::env::temp_dir().join(format!(
            "cellcore-rrc-wake-nowan-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let auth = crate::auth::AuthStore::new(dir.join("sessions"));
        let app = AppState::for_tests(dir.clone(), auth);
        let ctx = HttpCtx {
            app,
            enforce_uhttpd_loopback: false,
        };
        let resp = post_rrc_wake(State(ctx)).await.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
            .await
            .expect("body bytes");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json response");
        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "wan_down");
        assert_eq!(json["wanUp"], false);
        assert_eq!(json["woke"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pre_congestion_is_level_triggered_across_callers_and_catches_15s_sinr_drop() {
        let dp = DataplaneSnapshot::default();
        let t0 = Instant::now();
        let mut tr = PhyCapacityTracker::default();
        let mut m = nr_sa_modem("n41", "TDD", 100.0, 22.0, 4);
        m.carriers.push(CarrierComponent {
            role: "SCC".into(),
            arfcn: 501_390,
            bandwidth_mhz: Some(80.0),
            band: "n41".into(),
            pcell_state: Some(2),
            dl_mimo_layers: Some(4),
            ..Default::default()
        });

        let c0 = compute_with_tracker(&m, &dp, None, None, "ipav5", Some(100.0), &mut tr, t0);
        assert_eq!(c0.pre_congestion_signal, "none");
        assert!(c0.is_estimate);

        // Drop SCC -> both caller 1 and caller 2 within hold window observe scc_deactivated.
        m.carriers[1].pcell_state = Some(0);
        let c1 = compute_with_tracker(&m, &dp, None, None, "ipav5", Some(100.0), &mut tr, t0 + Duration::from_secs(1));
        let c2 = compute_with_tracker(&m, &dp, None, None, "ipav5", Some(100.0), &mut tr, t0 + Duration::from_secs(2));
        assert_eq!(c1.pre_congestion_signal, "scc_deactivated");
        assert_eq!(c2.pre_congestion_signal, "scc_deactivated");

        // After 15 s hold expires, clears to none, and a 15 s-later SINR collapse (>= 6 dB) still fires!
        let c_after = compute_with_tracker(&m, &dp, None, None, "ipav5", Some(100.0), &mut tr, t0 + Duration::from_secs(17));
        assert_eq!(c_after.pre_congestion_signal, "none");
        m.serving.as_mut().unwrap().sinr = Some(14.0);
        let c_sinr = compute_with_tracker(&m, &dp, None, None, "ipav5", Some(100.0), &mut tr, t0 + Duration::from_secs(28));
        assert_eq!(c_sinr.pre_congestion_signal, "sinr_collapse");
    }
}
