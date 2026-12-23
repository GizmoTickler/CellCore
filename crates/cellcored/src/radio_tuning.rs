//! RF, Carrier Aggregation (CA), 4×4 MIMO, UL 256QAM, C-DRX / RRC-Inactive latency,
//! frequency steering, Dual-SIM switching, and band-priority tuning over Quectel
//! `AT+QNWCFG` / `AT+QNWPREFCFG` / `AT+QUIMSLOT`, plus live SDX75 PHY/MAC/QoS/Security
//! diagnostics (`CSI`, `TX Power + HPUE Headroom`, `Pathloss`, `DL/UL MCS`, `SSB Beams`,
//! `5QI / QoS`, `AMBR`, `Air Cipher / Integrity`, `RRC State`, `C-RNTI`, `MIMO layers`, `SFE`).

use std::{
    sync::atomic::{AtomicI8, Ordering},
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{admin::bad, http::HttpCtx, smd::Priority};

const READ_TIMEOUT: Duration = Duration::from_secs(4);
const WRITE_TIMEOUT: Duration = Duration::from_secs(6);

/// Max NR-ARFCN value per 3GPP TS 38.104 (0..=3,279,165).
const MAX_NR_ARFCN: u32 = 3_279_165;

/// Cached `AT+QMAP="SFE"` state (`-1` = unknown, `0` = off, `1` = on) so background
/// 30 s PHY polls never hammer slow `at_fwd`.
static SFE_AT_CACHE: AtomicI8 = AtomicI8::new(-1);

/// Process-global cache of the active `AT+QNWCFG="nr5g_earfcn_lock"` frequency lock list
/// so cell-lock dead-man's-switch, scheduler, and keep-or-revert trials detect and restore
/// `nr_arfcn`-only frequency locks without polling `/dev/smd11` on every tick.
static SAVED_NR_ARFCN_LOCK: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn set_cached_nr_arfcn_lock(list: Vec<String>) {
    *SAVED_NR_ARFCN_LOCK.lock().unwrap_or_else(|e| e.into_inner()) = list;
}

/// Store the channel lock the owner wants (empty: none), so a release by the schedule or the
/// dead-man, a fresh modem read or a restart cannot lose it.
pub(crate) async fn remember_nr_arfcn_lock(app: &crate::state::AppState, list: &[String]) {
    let snap = {
        let mut s = app.settings.write().await;
        if s.cell_lock_nr_arfcn == list {
            return;
        }
        s.cell_lock_nr_arfcn = list.to_vec();
        s.clone()
    };
    if let Err(e) = crate::state::save_json_atomic_async(crate::handlers::SETTINGS_JSON_PATH, snap, 0o600).await {
        app.push_daemon_log(format!("The 5G channel lock could not be saved to the settings: {e}"));
    }
}

/// The channel lock in force or waiting to return: the stored one, else what the modem last reported.
pub(crate) async fn cached_nr_arfcn_lock(app: &crate::state::AppState) -> Vec<String> {
    let saved = app.settings.read().await.cell_lock_nr_arfcn.clone();
    if !saved.is_empty() {
        return saved;
    }
    if let Some((tuning, _, _)) = app.tuning_cache.read().await.as_ref()
        && !tuning.nr5g_earfcn_lock.is_empty()
    {
        return tuning.nr5g_earfcn_lock.clone();
    }
    SAVED_NR_ARFCN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// True when any PCI/cell lock (`cell_lock_nr5g`, `cell_lock_lte`) OR `nr_arfcn`-only
/// frequency lock (`nr5g_earfcn_lock`) is configured.
pub(crate) fn has_cell_locks(cfg: &crate::state::DaemonSettings, nr_arfcn: &[String]) -> bool {
    !cfg.cell_lock_nr5g.is_empty() || !cfg.cell_lock_lte.is_empty() || !nr_arfcn.is_empty()
}

/// Query the live `AT+QNWCFG="nr5g_earfcn_lock"` list from the modem and update the cache.
pub(crate) async fn read_live_nr_arfcn_lock(app: &crate::state::AppState) -> Option<Vec<String>> {
    let r = app
        .smd
        .exec(r#"AT+QNWCFG="nr5g_earfcn_lock""#, Priority::Background, READ_TIMEOUT)
        .await
        .ok()
        .filter(|r| r.ok)?;
    let list = parse_arfcn_list(&r.body, "nr5g_earfcn_lock");
    set_cached_nr_arfcn_lock(list.clone());
    Some(list)
}

/// Write (or clear when empty) `AT+QNWCFG="nr5g_earfcn_lock"` and update the cache.
pub(crate) async fn write_nr_arfcn_lock(
    app: &crate::state::AppState,
    list: &[String],
    prio: Priority,
) -> Result<(), String> {
    let val = validate_arfcn_list(list, "nr5gEarfcnLock")?;
    let cmd = format!(r#"AT+QNWCFG="nr5g_earfcn_lock",{val}"#);
    match app.smd.exec(&cmd, prio, WRITE_TIMEOUT).await {
        Ok(r) if r.ok => {
            let canonical = arfcn_pairs(&val);
            set_cached_nr_arfcn_lock(canonical);
            Ok(())
        }
        Ok(r) => {
            // RM551E-GL returns ERROR when clearing `nr5g_earfcn_lock` with `,0` if already unset.
            let already_cleared = val == "0"
                && app
                    .smd
                    .exec(r#"AT+QNWCFG="nr5g_earfcn_lock""#, prio, READ_TIMEOUT)
                    .await
                    .ok()
                    .filter(|q| q.ok)
                    .is_some_and(|q| parse_arfcn_list(&q.body, "nr5g_earfcn_lock").is_empty());
            if already_cleared {
                set_cached_nr_arfcn_lock(Vec::new());
                Ok(())
            } else {
                Err(format!("nr5g_earfcn_lock rejected by modem: {}", r.body.trim()))
            }
        }
        Err(e) => Err(format!("nr5g_earfcn_lock AT command failed: {e}")),
    }
}

/// Maximum active QMI TMD thermal mitigation level (`0` = none).
pub fn dsp_thermal_mitigation_level(dsp: &crate::qmi::dsp::DspTelemetrySnapshot) -> u8 {
    let max_dev = dsp
        .tmd_devices
        .iter()
        .map(|d| d.current_level)
        .max()
        .unwrap_or(0);
    if max_dev > 0 {
        max_dev
    } else if dsp.any_throttling {
        1
    } else {
        0
    }
}

/// Annotate a 5G MIMO rank drop with active QMI TMD thermal mitigation and/or SAR RF backoff
/// context when `dsp_telemetry` reports active backoff (`thermal_mitigation > 0` or `sar_rf_state > 0`).
pub fn annotate_mimo_rank_drop_warning(
    prev_rank: u32,
    cur_rank: u32,
    dsp: &crate::qmi::dsp::DspTelemetrySnapshot,
) -> Option<String> {
    if prev_rank <= 1 || cur_rank == 0 || cur_rank >= prev_rank {
        return None;
    }
    let thermal_level = dsp_thermal_mitigation_level(dsp);
    let sar_state = dsp.sar_rf_state.filter(|&s| s > 0);
    let base = format!("5G MIMO rank dropped from {prev_rank}x{prev_rank} to {cur_rank}x{cur_rank}");
    let active_devs: Vec<&str> = dsp
        .tmd_devices
        .iter()
        .filter(|d| d.throttling || d.current_level > 0)
        .map(|d| d.name.as_str())
        .collect();
    let dev_suffix = if active_devs.is_empty() {
        String::new()
    } else {
        format!(" [{}]", active_devs.join(", "))
    };
    let msg = match (thermal_level > 0, sar_state) {
        (true, Some(sar)) => format!(
            "{base} (correlated with active thermal mitigation level {thermal_level}{dev_suffix} and SAR backoff state {sar})"
        ),
        (true, None) => format!(
            "{base} (correlated with active thermal mitigation level {thermal_level}{dev_suffix})"
        ),
        (false, Some(sar)) => format!(
            "{base} (correlated with active SAR backoff state {sar})"
        ),
        (false, None) => base,
    };
    Some(msg)
}

/// Readings in a row, taken while data flows, before a layer count is believed.
const RANK_SETTLE_READINGS: u8 = 3;

/// The scheduler picks the layers for each transmission and drops to one when there is little to
/// send, so single readings go up and down all day. Only a count that holds under load counts.
#[derive(Debug, Default)]
struct RankWatch {
    settled: u32,
    candidate: u32,
    seen: u8,
}

impl RankWatch {
    const fn new() -> Self {
        Self { settled: 0, candidate: 0, seen: 0 }
    }

    /// `(before, now)` once a lower count has settled.
    fn observe(&mut self, rank: u32, loaded: bool) -> Option<(u32, u32)> {
        if !loaded || rank == 0 {
            return None;
        }
        if rank == self.candidate {
            self.seen = self.seen.saturating_add(1);
        } else {
            (self.candidate, self.seen) = (rank, 1);
        }
        if self.seen < RANK_SETTLE_READINGS || rank == self.settled {
            return None;
        }
        let before = std::mem::replace(&mut self.settled, rank);
        (rank < before).then_some((before, rank))
    }
}

static RANK_WATCH: std::sync::Mutex<RankWatch> = std::sync::Mutex::new(RankWatch::new());

fn warn_on_lasting_rank_drop(
    app: &crate::state::AppState,
    phy: &mut PhyDiagnostics,
    dsp: &crate::qmi::dsp::DspTelemetrySnapshot,
    loaded: bool,
) {
    let Some(rank) = phy.nr5g_active_rank.or(phy.nr5g_mimo_layers) else { return };
    let drop = RANK_WATCH.lock().unwrap_or_else(|e| e.into_inner()).observe(rank, loaded);
    let Some((prev, cur)) = drop else { return };
    let Some(warn) = annotate_mimo_rank_drop_warning(prev, cur, dsp) else { return };
    let thermal_level = dsp_thermal_mitigation_level(dsp);
    phy.mimo_rank_drop_warning = Some(warn.clone());
    app.push_daemon_log(&warn);
    crate::obs::emit(
        crate::obs::EventKind::AntennaDegraded,
        crate::obs::Severity::Warning,
        warn,
        serde_json::json!({
            "previousRank": prev,
            "currentRank": cur,
            "thermalMitigation": thermal_level,
            "sarRfState": dsp.sar_rf_state,
            "thermalCorrelated": thermal_level > 0 || dsp.sar_rf_state.is_some_and(|s| s > 0),
        }),
    );
}

pub fn set_cached_sfe_state(enabled: Option<bool>) {
    let val = match enabled {
        Some(true) => 1,
        Some(false) => 0,
        None => -1,
    };
    SFE_AT_CACHE.store(val, Ordering::Relaxed);
}

fn get_cached_sfe_state() -> Option<bool> {
    match SFE_AT_CACHE.load(Ordering::Relaxed) {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

/// Non-disruptive SDX75 telemetry counters enabled once on boot so live PHY/QoS/Security
/// metrics are populated immediately without affecting the RF link.
const PHY_ENABLE_KEYS: &[&str] = &[
    "nr5g_tx_pwr",
    "nr5g_pathloss",
    "nr5g_dlMCS",
    "nr5g_ulMCS",
    "ssb_beam_id",
    "used_algo",
    "nr5g_mimo_layers",
    "nr5g_mimo",
    "rrc_time_info",
    "freq_info",
    "c_rnti",
    "rrc_state",
    "csi_ctrl",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CsiMetrics {
    pub mcs: i32,
    pub ri: i32,
    pub cqi: i32,
    pub pmi: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxPowerDetail {
    pub pusch_dbm: i32,
    pub pucch_dbm: i32,
    pub max_dbm: i32,
    pub srs_dbm: i32,
    pub headroom_db: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McsDetail {
    pub mcs: u8,
    pub mod_order: u8,
    pub modulation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SsbBeamEntry {
    pub pci: i32,
    pub beam_id: i32,
    pub serving_beam_id: i32,
    pub rsrp_dbm: i32,
    pub rsrq_db: i32,
    pub is_serving: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QosBearerEntry {
    pub cid: u8,
    pub apn: String,
    pub qfi: u8,
    pub five_qi: u8,
    pub priority_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmbrEntry {
    pub apn: String,
    pub ul_mbps: u64,
    pub dl_mbps: u64,
    #[serde(default)]
    pub ul_unlimited: bool,
    #[serde(default)]
    pub dl_unlimited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AirSecurityInfo {
    pub rat: String,
    pub cipher_id: u8,
    pub cipher_name: String,
    pub integrity_id: u8,
    pub integrity_name: String,
    /// True ONLY when RRC is `CONNECTED` and the air cipher is null (`NEA0`/`EEA0`).
    pub null_cipher_alert: bool,
    /// The alert was raised while the modem was not registered (attach or
    /// limited service). Not a reason to stay silent: a rogue cell holding
    /// the modem RRC-connected in limited service with a null cipher looks
    /// exactly like this.
    #[serde(default)]
    pub unregistered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RrcStateInfo {
    pub rat: String,
    pub state_code: u8,
    pub state_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RadioTuningState {
    pub lte_ca_enabled: Option<bool>,
    pub nr_ca_enabled: Option<bool>,
    pub lte4mimo_enabled: Option<bool>,
    pub nr4mimo_enabled: Option<bool>,
    pub nr_ul256qam_fr1: Option<bool>,
    pub nr_ul256qam_fr2: Option<bool>,
    pub dss_enabled: Option<bool>,
    pub nrdc_enabled: Option<bool>,
    pub rat_acq_order: Option<String>,
    pub lte_cdrx_enabled: Option<bool>,
    pub nr_cdrx_enabled: Option<bool>,
    pub rrc_inactive_enabled: Option<bool>,
    pub data_centric: Option<bool>,
    pub overheat_ind_enabled: Option<bool>,
    pub lte_band_priority: Vec<String>,
    pub nr5g_band_priority: Vec<String>,
    pub nr5g_pref_freq_list: Vec<String>,
    pub nr5g_earfcn_lock: Vec<String>,
    pub event_a3_enabled: Option<bool>,
    pub event_a3_offset: Option<i8>,
    pub sim_slot: Option<u8>,
    pub sim_det_enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RrcResidencySecs {
    pub connected: u64,
    pub idle: u64,
    pub inactive: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PhyDiagnostics {
    pub nr5g_csi: Option<CsiMetrics>,
    pub lte_csi: Option<CsiMetrics>,
    pub nr5g_mimo_layers: Option<u32>,
    pub nr5g_active_rank: Option<u32>,
    pub nr5g_tx_pwr: Option<String>,
    pub nr5g_tx_pwr_detail: Option<TxPowerDetail>,
    pub nr5g_pathloss_db: Option<i32>,
    pub nr5g_dl_mcs: Option<McsDetail>,
    pub nr5g_ul_mcs: Option<McsDetail>,
    pub ssb_beams: Vec<SsbBeamEntry>,
    pub qos_bearers: Vec<QosBearerEntry>,
    pub ambr_caps: Vec<AmbrEntry>,
    pub nr5g_ambr: Option<String>,
    pub air_security: Option<AirSecurityInfo>,
    pub rrc_state: Option<RrcStateInfo>,
    pub rrc_time_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rrc_residency: Option<RrcResidencySecs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nr5g_dl_bler: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nr5g_ul_bler: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lte_dl_bler: Option<f64>,
    pub c_rnti: Option<u32>,
    pub overheat_ind: Option<bool>,
    pub sfe_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mimo_rank_drop_warning: Option<String>,
}

/// Accept either `["501390:30", "521310:30"]`, `["501390"]`, or legacy `[501390]`.
fn deserialize_opt_arfcn_list<'de, D>(de: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ArfcnEntry {
        Str(String),
        Num(u32),
    }
    let opt = Option::<Vec<ArfcnEntry>>::deserialize(de)?;
    Ok(opt.map(|items| {
        items
            .into_iter()
            .map(|e| match e {
                ArfcnEntry::Str(s) => s,
                ArfcnEntry::Num(n) => n.to_string(),
            })
            .collect()
    }))
}

/// A set of tuning fields to write. Also the record of a tuning trial
/// ([`crate::revert::Pending::tuning`]): there it is stored in canonical form
/// (see [`canonical_map`]), `null` for fields the change does not touch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadioTuningPatch {
    pub lte_ca_enabled: Option<bool>,
    pub nr_ca_enabled: Option<bool>,
    pub lte4mimo_enabled: Option<bool>,
    pub nr4mimo_enabled: Option<bool>,
    pub nr_ul256qam_fr1: Option<bool>,
    pub nr_ul256qam_fr2: Option<bool>,
    pub dss_enabled: Option<bool>,
    pub nrdc_enabled: Option<bool>,
    pub rat_acq_order: Option<String>,
    pub lte_cdrx_enabled: Option<bool>,
    pub nr_cdrx_enabled: Option<bool>,
    pub rrc_inactive_enabled: Option<bool>,
    pub data_centric: Option<bool>,
    pub overheat_ind_enabled: Option<bool>,
    pub lte_band_priority: Option<Vec<String>>,
    pub nr5g_band_priority: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_arfcn_list")]
    pub nr5g_pref_freq_list: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_arfcn_list")]
    pub nr5g_earfcn_lock: Option<Vec<String>>,
    pub event_a3_enabled: Option<bool>,
    pub event_a3_offset: Option<i8>,
    pub sim_slot: Option<u8>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadioTuningHttpPatch {
    pub lte_ca_enabled: Option<bool>,
    pub nr_ca_enabled: Option<bool>,
    pub lte4mimo_enabled: Option<bool>,
    pub nr4mimo_enabled: Option<bool>,
    pub nr_ul256qam_fr1: Option<bool>,
    pub nr_ul256qam_fr2: Option<bool>,
    pub dss_enabled: Option<bool>,
    pub nrdc_enabled: Option<bool>,
    pub rat_acq_order: Option<String>,
    pub lte_cdrx_enabled: Option<bool>,
    pub nr_cdrx_enabled: Option<bool>,
    pub rrc_inactive_enabled: Option<bool>,
    pub data_centric: Option<bool>,
    pub overheat_ind_enabled: Option<bool>,
    pub lte_band_priority: Option<Vec<String>>,
    pub nr5g_band_priority: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_arfcn_list")]
    pub nr5g_pref_freq_list: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_arfcn_list")]
    pub nr5g_earfcn_lock: Option<Vec<String>>,
    pub event_a3_enabled: Option<bool>,
    pub event_a3_offset: Option<i16>,
    pub sim_slot: Option<u8>,
    pub sar_backoff_lock_zero: Option<bool>,
    #[serde(default)]
    #[allow(dead_code)]
    pub force: Option<bool>,
    /// Keep-or-revert: apply on trial and put every changed field back unless
    /// POST /api/v1/cellular/revert/confirm arrives within this many seconds
    /// (counted from when the link is back after the radio cycle). Not with
    /// `simSlot` or `sarBackoffLockZero`.
    #[serde(default)]
    pub confirm_seconds: Option<u32>,
    /// `true`: the same with the default window (90 s).
    #[serde(default)]
    pub commit_confirm: Option<bool>,
    /// With a window: cycle the radio (`AT+CFUN=0/1`) after the writes, so
    /// settings that only apply after a radio cycle are in effect, and judged,
    /// during the window. Default `true`.
    #[serde(default)]
    pub radio_cycle: Option<bool>,
}

/// The trial part of a tuning request: window and radio cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrialAsk {
    window: Option<u32>,
    radio_cycle: bool,
}

impl RadioTuningHttpPatch {
    fn split(self) -> Result<(RadioTuningPatch, Option<bool>, TrialAsk), String> {
        let window = crate::revert::requested_window(self.confirm_seconds, self.commit_confirm)?;
        let ask = TrialAsk { window, radio_cycle: self.radio_cycle.unwrap_or(true) };
        let a3_off = match self.event_a3_offset {
            Some(v) => Some(validate_event_a3_offset(i32::from(v))?),
            None => None,
        };
        Ok((
            RadioTuningPatch {
                lte_ca_enabled: self.lte_ca_enabled,
                nr_ca_enabled: self.nr_ca_enabled,
                lte4mimo_enabled: self.lte4mimo_enabled,
                nr4mimo_enabled: self.nr4mimo_enabled,
                nr_ul256qam_fr1: self.nr_ul256qam_fr1,
                nr_ul256qam_fr2: self.nr_ul256qam_fr2,
                dss_enabled: self.dss_enabled,
                nrdc_enabled: self.nrdc_enabled,
                rat_acq_order: self.rat_acq_order,
                lte_cdrx_enabled: self.lte_cdrx_enabled,
                nr_cdrx_enabled: self.nr_cdrx_enabled,
                rrc_inactive_enabled: self.rrc_inactive_enabled,
                data_centric: self.data_centric,
                overheat_ind_enabled: self.overheat_ind_enabled,
                lte_band_priority: self.lte_band_priority,
                nr5g_band_priority: self.nr5g_band_priority,
                nr5g_pref_freq_list: self.nr5g_pref_freq_list,
                nr5g_earfcn_lock: self.nr5g_earfcn_lock,
                event_a3_enabled: self.event_a3_enabled,
                event_a3_offset: a3_off,
                sim_slot: self.sim_slot,
            },
            self.sar_backoff_lock_zero,
            ask,
        ))
    }
}

impl RadioTuningPatch {
    pub(crate) fn is_empty(&self) -> bool {
        self.lte_ca_enabled.is_none()
            && self.nr_ca_enabled.is_none()
            && self.lte4mimo_enabled.is_none()
            && self.nr4mimo_enabled.is_none()
            && self.nr_ul256qam_fr1.is_none()
            && self.nr_ul256qam_fr2.is_none()
            && self.dss_enabled.is_none()
            && self.nrdc_enabled.is_none()
            && self.rat_acq_order.is_none()
            && self.lte_cdrx_enabled.is_none()
            && self.nr_cdrx_enabled.is_none()
            && self.rrc_inactive_enabled.is_none()
            && self.data_centric.is_none()
            && self.overheat_ind_enabled.is_none()
            && self.lte_band_priority.is_none()
            && self.nr5g_band_priority.is_none()
            && self.nr5g_pref_freq_list.is_none()
            && self.nr5g_earfcn_lock.is_none()
            && self.event_a3_enabled.is_none()
            && self.event_a3_offset.is_none()
            && self.sim_slot.is_none()
    }
}

fn bad_gateway(msg: impl Into<String>, applied: Vec<String>) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        Json(serde_json::json!({
            "status": "error",
            "error": msg.into(),
            "applied": applied,
        })),
    )
        .into_response()
}

/// Extract the trimmed value tail after `"<key>",` on the first matching `+Q*:` response line.
pub(crate) fn extract_keyed_tail(body: &str, key: &str) -> Option<String> {
    extract_all_keyed_tails(body, key).into_iter().next()
}

/// Extract all trimmed value tails after `"<key>",` across multi-line `+Q*:` responses.
pub(crate) fn extract_all_keyed_tails(body: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\",").to_ascii_lowercase();
    let mut out = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pos) = lower.find(&needle) {
            let tail = trimmed[pos + needle.len()..].trim();
            if !tail.is_empty() {
                out.push(tail.to_string());
            }
        }
    }
    out
}

fn parse_first_int(body: &str, key: &str) -> Option<i32> {
    let tail = extract_keyed_tail(body, key)?;
    let tok = tail.split(',').next()?.trim().trim_matches('"');
    tok.parse::<i32>().ok()
}

fn parse_ints(tail: &str) -> Vec<i32> {
    tail.split(',')
        .filter_map(|s| s.trim().trim_matches('"').parse::<i32>().ok())
        .collect()
}

fn parse_bool_normal(body: &str, key: &str) -> Option<bool> {
    match parse_first_int(body, key)? {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

// `disable_lte_ca`, `disable_nr_ca`, and `dis_4mimo_enable` report 0 when active.
fn parse_bool_inverted(body: &str, key: &str) -> Option<bool> {
    match parse_first_int(body, key)? {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

fn parse_two_bools(body: &str, key: &str) -> (Option<bool>, Option<bool>) {
    let Some(tail) = extract_keyed_tail(body, key) else {
        return (None, None);
    };
    let mut parts = tail.split(',').map(|s| s.trim().trim_matches('"').parse::<i32>().ok());
    let first = match parts.next().flatten() {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    };
    let second = match parts.next().flatten() {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    };
    (first, second)
}

fn parse_band_priority(body: &str, key: &str) -> Vec<String> {
    let Some(tail) = extract_keyed_tail(body, key) else {
        return Vec::new();
    };
    let clean = tail.trim_matches('"').trim();
    if clean.is_empty() || clean == "0" {
        return Vec::new();
    }
    clean
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
        .map(str::to_string)
        .collect()
}

/// Default 3GPP NR subcarrier spacing (kHz) when an ARFCN is given without `:scs`.
pub(crate) fn default_nr_scs_khz(arfcn: u32) -> u16 {
    if arfcn >= 2_016_667 {
        120 // FR2 mmWave
    } else if (524_000..=538_000).contains(&arfcn) {
        15 // FR1 FDD n7 (2620-2690 MHz DL)
    } else if arfcn >= 499_200 {
        30 // FR1 mid-band TDD (n41, n48, n77, n78, n79)
    } else {
        15 // FR1 FDD low/mid bands (n71, n5, n12, n25, n66, n2)
    }
}

/// Parse `+QNWCFG: "<key>",<count>,<arfcn1>:<scs1>[:<arfcn2>:<scs2>...]` (or legacy comma-separated ARFCNs; count=0 when unset).
pub(crate) fn parse_arfcn_list(body: &str, key: &str) -> Vec<String> {
    let Some(tail) = extract_keyed_tail(body, key) else {
        return Vec::new();
    };
    let mut parts = tail.splitn(2, ',');
    let Some(count) = parts
        .next()
        .and_then(|s| s.trim().trim_matches('"').parse::<usize>().ok())
    else {
        return Vec::new();
    };
    if count == 0 {
        return Vec::new();
    }
    let Some(rest) = parts.next().map(|s| s.trim().trim_matches('"')) else {
        return Vec::new();
    };
    let limit = count.min(32);
    if rest.contains(':') {
        let nums: Vec<u32> = rest
            .split([':', ','])
            .filter_map(|s| s.trim().trim_matches('"').parse::<u32>().ok())
            .collect();
        let mut out = Vec::new();
        for &[arfcn, scs] in nums.as_chunks::<2>().0.iter().take(limit) {
            if arfcn > 0 && arfcn <= MAX_NR_ARFCN && matches!(scs, 15 | 30 | 60 | 120) {
                out.push(format!("{arfcn}:{scs}"));
            }
        }
        out
    } else {
        rest.split(',')
            .filter_map(|s| s.trim().trim_matches('"').parse::<u32>().ok())
            .filter(|&v| v > 0 && v <= MAX_NR_ARFCN)
            .take(limit)
            .map(|v| format!("{v}:{}", default_nr_scs_khz(v)))
            .collect()
    }
}

/// Validate 3GPP TS 38.331 Event A3 offset (`-30..=30` half-dB steps).
pub fn validate_event_a3_offset(raw: i32) -> Result<i8, String> {
    if !(-30..=30).contains(&raw) {
        return Err(format!(
            "eventA3Offset {raw} out of range (-30..=30 half-dB steps per 3GPP TS 38.331)"
        ));
    }
    Ok(raw as i8)
}

/// Parse `+QNWCFG: "event_a3_offset",<enable>,<offset>`.
pub(crate) fn parse_event_a3(body: &str) -> (Option<bool>, Option<i8>) {
    let Some(tail) = extract_keyed_tail(body, "event_a3_offset") else {
        return (None, None);
    };
    let vals = parse_ints(&tail);
    let enabled = vals.first().and_then(|&v| match v {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    });
    let offset = vals
        .get(1)
        .and_then(|&v| validate_event_a3_offset(v).ok());
    (enabled, offset)
}

/// Parse `+QUIMSLOT: <slot>` (1 or 2).
pub(crate) fn parse_quimslot(body: &str) -> Option<u8> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("+QUIMSLOT:") {
            let tok = rest.trim().split(',').next()?.trim().trim_matches('"');
            if let Ok(slot) = tok.parse::<u8>()
                && (1..=2).contains(&slot)
            {
                return Some(slot);
            }
        }
    }
    None
}

/// Parse `+QSIMDET: <enable>,<insert_level>`.
pub(crate) fn parse_qsimdet(body: &str) -> Option<bool> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("+QSIMDET:") {
            let tok = rest.trim().split(',').next()?.trim().trim_matches('"');
            return match tok.parse::<i32>().ok()? {
                1 => Some(true),
                0 => Some(false),
                _ => None,
            };
        }
    }
    None
}

pub(crate) fn parse_csi(body: &str, key: &str) -> Option<CsiMetrics> {
    let tail = extract_keyed_tail(body, key)?;
    let vals = parse_ints(&tail);
    if vals.len() < 4 {
        return None;
    }
    if !(0..=31).contains(&vals[0]) || !(0..=8).contains(&vals[1]) || !(0..=15).contains(&vals[2]) {
        return None;
    }
    // Baseband reports all zeros (or RI=0 + CQI=0) when no active CSI report exists
    // (e.g., RRC idle); omit rather than exporting bogus zeros as measurements.
    if vals[1] == 0 && vals[2] == 0 {
        return None;
    }
    Some(CsiMetrics {
        mcs: vals[0],
        ri: vals[1],
        cqi: vals[2],
        pmi: vals[3],
    })
}

/// Parse `+QNWCFG: "nr5g_mimo_layers",1,2` (enabled, layers) or legacy single-int `4`.
pub(crate) fn parse_mimo_layers(body: &str) -> Option<u32> {
    let tail = extract_keyed_tail(body, "nr5g_mimo_layers")?;
    let vals = parse_ints(&tail);
    match vals.as_slice() {
        [1, layers, ..] if (1..=8).contains(layers) => Some(*layers as u32),
        [0, ..] => None,
        [single] if (1..=8).contains(single) => Some(*single as u32),
        _ => None,
    }
}

/// Parse `+QNWCFG: "nr5g_mimo",1,<rank>` (or single-int `<rank>`).
pub(crate) fn parse_nr5g_mimo_rank(body: &str) -> Option<u32> {
    let tail = extract_keyed_tail(body, "nr5g_mimo")?;
    let vals = parse_ints(&tail);
    match vals.as_slice() {
        [1, rank, ..] if (1..=8).contains(rank) => Some(*rank as u32),
        [0, ..] => None,
        [single] if (1..=8).contains(single) => Some(*single as u32),
        _ => None,
    }
}

/// Parse `+QNWCFG: "rrc_time_info",...` into a compact human summary.
pub(crate) fn parse_rrc_time_info(body: &str) -> Option<String> {
    let tails = extract_all_keyed_tails(body, "rrc_time_info");
    if tails.is_empty() {
        return None;
    }
    let mut segments = Vec::new();
    for tail in tails {
        let parts: Vec<&str> = tail.split(',').map(|s| s.trim().trim_matches('"')).collect();
        if parts.is_empty() || parts[0] == "0" {
            continue;
        }
        if parts.len() >= 4
            && parts[0] == "1"
            && parts[1].bytes().any(|b| b.is_ascii_alphabetic())
        {
            let rat = parts[1];
            let conn = parts[2].parse::<u64>().ok();
            let idle = parts[3].parse::<u64>().ok();
            let inact = parts.get(4).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            if let (Some(c), Some(i)) = (conn, idle) {
                if c == 0 && i == 0 && inact == 0 {
                    continue;
                }
                if inact > 0 {
                    segments.push(format!("{rat} Connected {c}s · Idle {i}s · Inactive {inact}s"));
                } else {
                    segments.push(format!("{rat} Connected {c}s · Idle {i}s"));
                }
                continue;
            }
        }
        let nums: Vec<u64> = parts.iter().filter_map(|s| s.parse::<u64>().ok()).collect();
        match nums.as_slice() {
            [1, lte_c, lte_i, nr_c, nr_i, ..] => {
                if *nr_c > 0 || *nr_i > 0 {
                    segments.push(format!("NR5G Connected {nr_c}s · Idle {nr_i}s"));
                } else if *lte_c > 0 || *lte_i > 0 {
                    segments.push(format!("LTE Connected {lte_c}s · Idle {lte_i}s"));
                }
            }
            [1, conn, idle, inact] => {
                if *conn > 0 || *idle > 0 || *inact > 0 {
                    if *inact > 0 {
                        segments.push(format!("Connected {conn}s · Idle {idle}s · Inactive {inact}s"));
                    } else {
                        segments.push(format!("Connected {conn}s · Idle {idle}s"));
                    }
                }
            }
            [1, conn, idle] => {
                if *conn > 0 || *idle > 0 {
                    segments.push(format!("Connected {conn}s · Idle {idle}s"));
                }
            }
            _ => {
                let clean = tail.trim_matches('"').trim();
                if !clean.is_empty() && clean != "0" && clean != "1,0,0" && clean != "1,0,0,0" {
                    segments.push(clean.to_string());
                }
            }
        }
    }
    (!segments.is_empty()).then(|| segments.join(" | "))
}

/// Parse `+QNWCFG: "rrc_time_info",...` into numeric cumulative residency seconds
/// (`connected`, `idle`, `inactive`) for Prometheus `cellcore_rrc_residency_seconds_total`.
pub(crate) fn parse_rrc_residency_secs(body: &str) -> Option<RrcResidencySecs> {
    let tails = extract_all_keyed_tails(body, "rrc_time_info");
    if tails.is_empty() {
        return None;
    }
    let mut tot = RrcResidencySecs::default();
    let mut parsed_any = false;
    for tail in tails {
        let parts: Vec<&str> = tail.split(',').map(|s| s.trim().trim_matches('"')).collect();
        if parts.is_empty() || parts[0] == "0" {
            continue;
        }
        if parts.len() >= 4
            && parts[0] == "1"
            && parts[1].bytes().any(|b| b.is_ascii_alphabetic())
            && let (Ok(c), Ok(i)) = (parts[2].parse::<u64>(), parts[3].parse::<u64>())
        {
            let inact = parts.get(4).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            tot.connected = tot.connected.saturating_add(c);
            tot.idle = tot.idle.saturating_add(i);
            tot.inactive = tot.inactive.saturating_add(inact);
            parsed_any = true;
            continue;
        }
        let nums: Vec<u64> = parts.iter().filter_map(|s| s.parse::<u64>().ok()).collect();
        match nums.as_slice() {
            [1, lte_c, lte_i, nr_c, nr_i, ..] => {
                tot.connected = tot.connected.saturating_add(*lte_c).saturating_add(*nr_c);
                tot.idle = tot.idle.saturating_add(*lte_i).saturating_add(*nr_i);
                if let Some(&inact) = nums.get(5) {
                    tot.inactive = tot.inactive.saturating_add(inact);
                }
                parsed_any = true;
            }
            [1, conn, idle, inact] => {
                tot.connected = tot.connected.saturating_add(*conn);
                tot.idle = tot.idle.saturating_add(*idle);
                tot.inactive = tot.inactive.saturating_add(*inact);
                parsed_any = true;
            }
            [1, conn, idle] => {
                tot.connected = tot.connected.saturating_add(*conn);
                tot.idle = tot.idle.saturating_add(*idle);
                parsed_any = true;
            }
            _ => {}
        }
    }
    parsed_any.then_some(tot)
}

/// Parse optional BLER percentage from `+QNWCFG: "<key>",1,<bler_pct>` (clamped to `0..=100`).
pub(crate) fn parse_bler_pct(body: &str, key: &str) -> Option<f64> {
    let tail = extract_keyed_tail(body, key)?;
    let parts: Vec<&str> = tail.split(',').map(|s| s.trim().trim_matches('"')).collect();
    let cand = match parts.as_slice() {
        ["1", v, ..] => v.parse::<f64>().ok(),
        ["0", ..] => None,
        [v] => v.parse::<f64>().ok(),
        _ => None,
    }?;
    (cand.is_finite() && (0.0..=100.0).contains(&cand)).then_some((cand * 100.0).round() / 100.0)
}

pub(crate) fn resolve_overheat_ind(dsp: &crate::qmi::dsp::DspTelemetrySnapshot) -> Option<bool> {
    if dsp.any_throttling {
        Some(true)
    } else if dsp.qrtr_available {
        Some(false)
    } else {
        None
    }
}

/// Parse `+QNWCFG: "nr5g_tx_pwr",1,24,18,26,0` -> `(enabled, pusch, pucch, max, srs)`.
pub(crate) fn parse_nr5g_tx_pwr_detail(body: &str) -> Option<TxPowerDetail> {
    let tail = extract_keyed_tail(body, "nr5g_tx_pwr")?;
    let vals = parse_ints(&tail);
    if vals.len() < 5 || vals[0] != 1 {
        return None;
    }
    let (pusch, pucch, max_dbm, srs) = (vals[1], vals[2], vals[3], vals[4]);
    if pusch <= -100 || max_dbm <= 0 || max_dbm > 40 {
        return None;
    }
    Some(TxPowerDetail {
        pusch_dbm: pusch,
        pucch_dbm: pucch,
        max_dbm,
        srs_dbm: srs,
        headroom_db: (max_dbm - pusch).max(0),
    })
}

pub(crate) fn parse_nr5g_tx_pwr(body: &str) -> Option<String> {
    if let Some(d) = parse_nr5g_tx_pwr_detail(body) {
        return Some(format!("{} / {} dBm (HPUE +{} dB)", d.pusch_dbm, d.max_dbm, d.headroom_db));
    }
    // A numeric list that did not validate above (no uplink: max 0) is not a
    // reading; shown as is it read as "1,22,7,0,3". Free text is passed on.
    extract_keyed_tail(body, "nr5g_tx_pwr")
        .map(|s| s.trim_matches('"').trim().to_string())
        .filter(|s| !s.is_empty() && s != "-32768" && !s.contains(','))
}

/// With no registered cell there is no link for the per-link readings to
/// describe: whatever CSI, MCS, rank, pathloss, transmit power or BLER the
/// modem still reports is left over (or from an attach attempt). Measured
/// beams (none tagged serving) and the RRC state stay.
///
/// The null-cipher alert is not cleared here. It already needs RRC
/// CONNECTED in the same poll (`parse_used_algo`), so with no RRC
/// connection it never fires on stale cipher readings. RRC connected while
/// unregistered (attach, limited service) keeps the alert and marks it
/// `unregistered`: a fake base station holding the modem in limited service
/// with a null cipher is exactly that case.
pub(crate) fn scrub_phy_without_cell(phy: &mut PhyDiagnostics, registered: bool) {
    if registered {
        return;
    }
    phy.nr5g_csi = None;
    phy.lte_csi = None;
    phy.nr5g_mimo_layers = None;
    phy.nr5g_active_rank = None;
    phy.nr5g_tx_pwr = None;
    phy.nr5g_tx_pwr_detail = None;
    phy.nr5g_pathloss_db = None;
    phy.nr5g_dl_mcs = None;
    phy.nr5g_ul_mcs = None;
    phy.nr5g_dl_bler = None;
    phy.nr5g_ul_bler = None;
    phy.lte_dl_bler = None;
    phy.mimo_rank_drop_warning = None;
    if let Some(sec) = phy.air_security.as_mut() {
        sec.unregistered = sec.null_cipher_alert;
    }
    // Measured beams stay, but none of them serves the modem.
    for b in &mut phy.ssb_beams {
        b.is_serving = false;
    }
}

/// Parse `+QNWCFG: "nr5g_pathloss",1,114` -> `114 dB`.
pub(crate) fn parse_pathloss_db(body: &str) -> Option<i32> {
    let tail = extract_keyed_tail(body, "nr5g_pathloss")?;
    let vals = parse_ints(&tail);
    match vals.as_slice() {
        [1, pl, ..] if (20..=200).contains(pl) => Some(*pl),
        _ => None,
    }
}

fn modulation_name_dl(order: u8) -> &'static str {
    match order {
        0 => "QPSK",
        1 => "16QAM",
        2 => "64QAM",
        3 => "256QAM",
        4 => "1024QAM",
        _ => "Unknown",
    }
}

/// NR uplink modulation order reported by Quectel `+QNWCFG="nr5g_ulMCS"` is shifted
/// by +1 relative to downlink because NR UL includes pi/2-BPSK at 0 and caps at 256QAM.
fn modulation_name_ul(order: u8) -> &'static str {
    match order {
        0 => "pi/2-BPSK",
        1 => "QPSK",
        2 => "16QAM",
        3 => "64QAM",
        4 => "256QAM",
        _ => "Unknown",
    }
}

/// Parse `+QNWCFG: "nr5g_dlMCS",1,31,3` or `+QNWCFG: "nr5g_ulMCS",1,7,2`.
pub(crate) fn parse_mcs_detail(body: &str, key: &str) -> Option<McsDetail> {
    let tail = extract_keyed_tail(body, key)?;
    let vals = parse_ints(&tail);
    if vals.len() < 3 || vals[0] != 1 {
        return None;
    }
    let mcs = u8::try_from(vals[1]).ok().filter(|&v| v <= 31)?;
    let order = u8::try_from(vals[2]).ok().filter(|&v| v <= 4)?;
    let modulation = if key.eq_ignore_ascii_case("nr5g_ulMCS") {
        modulation_name_ul(order)
    } else {
        modulation_name_dl(order)
    };
    Some(McsDetail {
        mcs,
        mod_order: order,
        modulation: modulation.to_string(),
    })
}

/// Parse multi-line `+QNWCFG: "ssb_beam_id",1,<serving_beam>,<beam_id>,<rsrp>,<rsrq>,<pci>`.
pub(crate) fn parse_ssb_beams(body: &str) -> Vec<SsbBeamEntry> {
    let mut out = Vec::new();
    for tail in extract_all_keyed_tails(body, "ssb_beam_id") {
        let vals = parse_ints(&tail);
        if vals.len() < 6 || vals[0] != 1 {
            continue;
        }
        let serving_beam_id = vals[1];
        let beam_id = vals[2];
        let rsrp_dbm = vals[3];
        let rsrq_db = vals[4];
        let pci = vals[5];
        if !(-160..=-20).contains(&rsrp_dbm) || !(0..=1007).contains(&pci) {
            continue;
        }
        out.push(SsbBeamEntry {
            pci,
            beam_id,
            serving_beam_id,
            rsrp_dbm,
            rsrq_db,
            is_serving: beam_id == serving_beam_id && out.iter().all(|e: &SsbBeamEntry| !e.is_serving),
        });
    }
    // Sort serving beam first, then strongest RSRP
    out.sort_by(|a, b| b.is_serving.cmp(&a.is_serving).then_with(|| b.rsrp_dbm.cmp(&a.rsrp_dbm)));
    out
}

fn five_qi_label(five_qi: u8) -> &'static str {
    match five_qi {
        1 => "Conversational Voice",
        2 => "Conversational Video",
        5 => "IMS Signaling",
        6 => "Postpaid Priority (5QI 6)",
        7 => "Standard Interactive (5QI 7)",
        8 => "Deprioritized (5QI 8)",
        9 => "Best-Effort / FWA (5QI 9)",
        _ => "Custom QoS Flow",
    }
}

/// Parse multi-line `+QNWCFG: "nr5g_qos",<cid>,"<apn>",<qfi>,<5qi>`.
pub(crate) fn parse_nr5g_qos(body: &str) -> Vec<QosBearerEntry> {
    let mut out = Vec::new();
    for tail in extract_all_keyed_tails(body, "nr5g_qos") {
        let parts: Vec<&str> = tail.split(',').map(|s| s.trim().trim_matches('"')).collect();
        if parts.len() < 4 {
            continue;
        }
        let (Ok(cid), Ok(qfi), Ok(five_qi)) = (
            parts[0].parse::<u8>(),
            parts[2].parse::<u8>(),
            parts[3].parse::<u8>(),
        ) else {
            continue;
        };
        let apn = parts[1].to_string();
        if apn.is_empty() {
            continue;
        }
        out.push(QosBearerEntry {
            cid,
            apn,
            qfi,
            five_qi,
            priority_label: five_qi_label(five_qi).to_string(),
        });
    }
    out
}

fn ambr_to_mbps(unit: u32, val: u64) -> u64 {
    // 3GPP TS 24.501 Session-AMBR unit encoding:
    // 1=1Kbps, 2=4Kbps, 3=16Kbps, 4=64Kbps, 5=256Kbps, 6=1Mbps, 7=4Mbps, 8=16Mbps, 9=64Mbps, 10=256Mbps, 11=1Gbps
    match unit {
        1 => val / 1000,
        2 => (val * 4) / 1000,
        3 => (val * 16) / 1000,
        4 => (val * 64) / 1000,
        5 => (val * 256) / 1000,
        6 => val,
        7 => val * 4,
        8 => val * 16,
        9 => val * 64,
        10 => val * 256,
        11 => val * 1000,
        _ => val,
    }
}

/// `u32::MAX / 1_000_000 == 4294`: Qualcomm SDX75 reports unlimited 3GPP Session-AMBR
/// (`0xFFFF_FFFF` bps) as `unit=6, val=4294` Mbps (or raw `4294967` kbps / `4294967295` bps).
fn ambr_is_unlimited(unit: u32, val: u64, mbps: u64) -> bool {
    (unit == 6 && matches!(val, 4294 | 4295))
        || val >= 4_294_000_000
        || (unit == 1 && val >= 4_294_000)
        || mbps == 4294
}

fn is_signaling_apn(apn: &str) -> bool {
    matches!(
        apn.trim().to_ascii_lowercase().as_str(),
        "ims" | "sos" | "xcap" | "hos" | "mms" | "ut" | "supl"
    )
}

fn format_ambr_rate(mbps: u64, unlimited: bool) -> String {
    if unlimited {
        "Unlimited".to_string()
    } else {
        format!("{mbps} Mbps")
    }
}

/// Parse multi-line `+QNWCFG: "nr5g_ambr","<apn>",<ul_unit>,<ul_val>,<dl_unit>,<dl_val>`.
pub(crate) fn parse_nr5g_ambr_list(body: &str) -> Vec<AmbrEntry> {
    let mut out = Vec::new();
    for tail in extract_all_keyed_tails(body, "nr5g_ambr") {
        let parts: Vec<&str> = tail.split(',').map(|s| s.trim().trim_matches('"')).collect();
        if parts.len() < 5 {
            continue;
        }
        let apn = parts[0].to_string();
        if apn.is_empty() {
            continue;
        }
        let (Ok(ul_u), Ok(ul_v), Ok(dl_u), Ok(dl_v)) = (
            parts[1].parse::<u32>(),
            parts[2].parse::<u64>(),
            parts[3].parse::<u32>(),
            parts[4].parse::<u64>(),
        ) else {
            continue;
        };
        let ul_mbps = ambr_to_mbps(ul_u, ul_v);
        let dl_mbps = ambr_to_mbps(dl_u, dl_v);
        let ul_unlimited = ambr_is_unlimited(ul_u, ul_v, ul_mbps);
        let dl_unlimited = ambr_is_unlimited(dl_u, dl_v, dl_mbps);
        out.push(AmbrEntry {
            apn,
            ul_mbps: if ul_unlimited { 0 } else { ul_mbps },
            dl_mbps: if dl_unlimited { 0 } else { dl_mbps },
            ul_unlimited,
            dl_unlimited,
        });
    }
    out
}

/// Parse `+QNWCFG: "rrc_state",1,"NR5G",1`.
pub(crate) fn parse_rrc_state(body: &str) -> Option<RrcStateInfo> {
    let tail = extract_keyed_tail(body, "rrc_state")?;
    let parts: Vec<&str> = tail.split(',').map(|s| s.trim().trim_matches('"')).collect();
    if parts.len() < 3 || parts[0] != "1" {
        return None;
    }
    let rat = parts[1].to_string();
    let code = parts[2].parse::<u8>().ok()?;
    let state_name = match code {
        0 => "Disconnected",
        1 => "Idle",
        2 => "Connected",
        3 => "Inactive",
        _ => "Unknown",
    }
    .to_string();
    Some(RrcStateInfo {
        rat,
        state_code: code,
        state_name,
    })
}

/// Parse `+QNWCFG: "used_algo",1,<rat_code>,<cipher_id>,<integrity_id>`.
/// Cross-checks `rrc_state` so null-cipher alerts NEVER fire on RRC Idle (`0,0`).
pub(crate) fn parse_used_algo(body: &str, rrc: Option<&RrcStateInfo>) -> Option<AirSecurityInfo> {
    let tail = extract_keyed_tail(body, "used_algo")?;
    let vals = parse_ints(&tail);
    if vals.len() < 4 || vals[0] != 1 {
        return None;
    }
    let rat_code = vals[1];
    let cipher_id = u8::try_from(vals[2]).ok()?;
    let integrity_id = u8::try_from(vals[3]).ok()?;
    let is_nr = rat_code == 12;
    let rat = match rat_code {
        12 => "NR5G".to_string(),
        7 => "LTE".to_string(),
        other => format!("RAT-{other}"),
    };
    let prefix = if is_nr { "NEA" } else { "EEA" };
    let int_prefix = if is_nr { "NIA" } else { "EIA" };
    let cipher_name = match cipher_id {
        0 => format!("{prefix}0 (Null)"),
        1 => format!("128-{prefix}1 (SNOW 3G)"),
        2 => format!("128-{prefix}2 (AES-CTR)"),
        3 => format!("128-{prefix}3 (ZUC)"),
        other => format!("{prefix}{other}"),
    };
    let integrity_name = match integrity_id {
        0 => format!("{int_prefix}0 (None)"),
        1 => format!("128-{int_prefix}1 (SNOW 3G)"),
        2 => format!("128-{int_prefix}2 (AES-CMAC)"),
        3 => format!("128-{int_prefix}3 (ZUC)"),
        other => format!("{int_prefix}{other}"),
    };
    let is_connected = rrc.is_some_and(|r| r.state_code == 2);
    Some(AirSecurityInfo {
        rat,
        cipher_id,
        cipher_name,
        integrity_id,
        integrity_name,
        null_cipher_alert: is_connected && cipher_id == 0,
        unregistered: false,
    })
}

/// Parse `+QNWCFG: "c_rnti",1,12,47956`.
pub(crate) fn parse_c_rnti(body: &str) -> Option<u32> {
    let tail = extract_keyed_tail(body, "c_rnti")?;
    let vals = parse_ints(&tail);
    if vals.len() < 3 || vals[0] != 1 {
        return None;
    }
    u32::try_from(vals[2]).ok().filter(|&v| v > 0)
}

fn parse_sfe_enabled(body: &str) -> Option<bool> {
    let tail = extract_keyed_tail(body, "SFE")?;
    let val = tail.split(',').next()?.trim().trim_matches('"').to_ascii_lowercase();
    match val.as_str() {
        "enable" | "enabled" | "1" => Some(true),
        "disable" | "disabled" | "0" => Some(false),
        _ => None,
    }
}

pub fn validate_rat_acq_order(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.is_empty() {
        return Err("ratAcqOrder must not be empty (expected e.g. NR5G:LTE:WCDMA)".into());
    }
    let mut seen: Vec<&'static str> = Vec::new();
    for tok in trimmed.split(':') {
        let canonical = match tok.trim() {
            "NR5G" => "NR5G",
            "LTE" => "LTE",
            "WCDMA" => "WCDMA",
            other => {
                return Err(format!(
                    "invalid RAT in ratAcqOrder: {other:?} (allowed: NR5G, LTE, WCDMA)"
                ));
            }
        };
        if seen.contains(&canonical) {
            return Err(format!("duplicate RAT {canonical} in ratAcqOrder"));
        }
        seen.push(canonical);
    }
    Ok(seen.join(":"))
}

pub fn validate_band_priority(list: &[String], label: &str) -> Result<String, String> {
    if list.len() > 16 {
        return Err(format!("{label} accepts at most 16 bands"));
    }
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for item in list {
        let clean = item.trim();
        if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid band number {item:?} in {label}"));
        }
        let Ok(num) = clean.parse::<u16>() else {
            return Err(format!("invalid band number {item:?} in {label}"));
        };
        if !(1..=261).contains(&num) {
            return Err(format!("band {num} out of range (1..=261) in {label}"));
        }
        let s = num.to_string();
        if out.contains(&s) {
            return Err(format!("duplicate band {s} in {label}"));
        }
        out.push(s);
    }
    if out.is_empty() {
        Ok("0".into())
    } else {
        Ok(out.join(":"))
    }
}

pub fn validate_arfcn_list(list: &[String], label: &str) -> Result<String, String> {
    if list.len() > 32 {
        return Err(format!("{label} accepts at most 32 ARFCNs"));
    }
    let mut seen_arfcns: Vec<u32> = Vec::with_capacity(list.len());
    let mut pairs: Vec<String> = Vec::with_capacity(list.len());
    for raw in list {
        let clean = raw.trim();
        if clean.is_empty() {
            continue;
        }
        let (arfcn_s, scs_opt) = match clean.split_once(':') {
            Some((a, s)) => (a.trim(), Some(s.trim())),
            None => (clean, None),
        };
        let Ok(arfcn) = arfcn_s.parse::<u32>() else {
            return Err(format!("invalid NR-ARFCN {raw:?} in {label} (expected e.g. 501390:30)"));
        };
        if arfcn == 0 || arfcn > MAX_NR_ARFCN {
            return Err(format!("ARFCN {arfcn} out of range (1..={MAX_NR_ARFCN}) in {label}"));
        }
        let scs = match scs_opt {
            Some(s) => match s.parse::<u16>() {
                Ok(v) if matches!(v, 15 | 30 | 60 | 120) => v,
                _ => {
                    return Err(format!(
                        "invalid SCS {s:?} for ARFCN {arfcn} in {label} (allowed: 15, 30, 60, 120 kHz)"
                    ));
                }
            },
            None => default_nr_scs_khz(arfcn),
        };
        if seen_arfcns.contains(&arfcn) {
            return Err(format!("duplicate ARFCN {arfcn} in {label}"));
        }
        seen_arfcns.push(arfcn);
        pairs.push(format!("{arfcn}:{scs}"));
    }
    if pairs.is_empty() {
        Ok("0".into())
    } else {
        Ok(format!("{},{}", pairs.len(), pairs.join(":")))
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_phy_from_bodies(
    nr5g_csi: &str,
    lte_csi: &str,
    mimo_layers: &str,
    nr5g_mimo: &str,
    tx_pwr: &str,
    ambr: &str,
    overheat: Option<bool>,
    sfe: Option<bool>,
    pathloss: &str,
    dl_mcs: &str,
    ul_mcs: &str,
    ssb_beam: &str,
    qos: &str,
    rrc: &str,
    rrc_time: &str,
    used_algo: &str,
    c_rnti: &str,
) -> PhyDiagnostics {
    let rrc_state = parse_rrc_state(rrc);
    let nr5g_mimo_layers = parse_mimo_layers(mimo_layers);
    let raw_rank = parse_nr5g_mimo_rank(nr5g_mimo);
    let nr5g_active_rank = match (raw_rank, nr5g_mimo_layers) {
        (Some(r), Some(l)) => Some(r.max(l)),
        (r, l) => r.or(l),
    };
    let ambr_caps = parse_nr5g_ambr_list(ambr);
    let primary_ambr = ambr_caps
        .iter()
        .find(|a| !is_signaling_apn(&a.apn))
        .or_else(|| ambr_caps.first());
    let ambr_summary = if let Some(first) = primary_ambr {
        Some(format!(
            "DL {} / UL {} ({})",
            format_ambr_rate(first.dl_mbps, first.dl_unlimited),
            format_ambr_rate(first.ul_mbps, first.ul_unlimited),
            first.apn
        ))
    } else {
        extract_keyed_tail(ambr, "nr5g_ambr")
            .map(|s| s.trim_matches('"').trim().to_string())
            .filter(|s| !s.is_empty())
    };
    PhyDiagnostics {
        nr5g_csi: parse_csi(nr5g_csi, "nr5g_csi"),
        lte_csi: parse_csi(lte_csi, "lte_csi"),
        nr5g_mimo_layers,
        nr5g_active_rank,
        nr5g_tx_pwr: parse_nr5g_tx_pwr(tx_pwr),
        nr5g_tx_pwr_detail: parse_nr5g_tx_pwr_detail(tx_pwr),
        nr5g_pathloss_db: parse_pathloss_db(pathloss),
        nr5g_dl_mcs: parse_mcs_detail(dl_mcs, "nr5g_dlMCS"),
        nr5g_ul_mcs: parse_mcs_detail(ul_mcs, "nr5g_ulMCS"),
        ssb_beams: parse_ssb_beams(ssb_beam),
        qos_bearers: parse_nr5g_qos(qos),
        ambr_caps,
        nr5g_ambr: ambr_summary,
        air_security: parse_used_algo(used_algo, rrc_state.as_ref()),
        rrc_state,
        rrc_time_summary: parse_rrc_time_info(rrc_time),
        rrc_residency: parse_rrc_residency_secs(rrc_time),
        nr5g_dl_bler: parse_bler_pct(dl_mcs, "nr5g_dl_bler"),
        nr5g_ul_bler: parse_bler_pct(ul_mcs, "nr5g_ul_bler"),
        lte_dl_bler: parse_bler_pct(lte_csi, "lte_dl_bler"),
        c_rnti: parse_c_rnti(c_rnti),
        overheat_ind: overheat,
        sfe_enabled: sfe,
        mimo_rank_drop_warning: None,
    }
}

pub(crate) fn parse_snapshot(resps: &[Option<String>]) -> (RadioTuningState, PhyDiagnostics) {
    let body = |idx: usize| resps.get(idx).and_then(|o| o.as_deref()).unwrap_or("");
    let (ul256_fr1, ul256_fr2) = parse_two_bools(body(4), "nr5g_ul_256qam");
    let (a3_en, a3_off) = parse_event_a3(body(31));

    // `"overheat_ind"` in AT+QNWCFG is whether overheat URC reporting is enabled, NOT live throttling!
    let overheat_cfg_enabled = parse_bool_normal(body(19), "overheat_ind");
    let sfe = parse_sfe_enabled(body(20));
    let tuning = RadioTuningState {
        lte_ca_enabled: parse_bool_inverted(body(0), "disable_lte_ca"),
        nr_ca_enabled: parse_bool_inverted(body(1), "disable_nr_ca"),
        lte4mimo_enabled: parse_bool_inverted(body(2), "dis_4mimo_enable"),
        nr4mimo_enabled: parse_bool_normal(body(3), "nr5g_4mimo_enable"),
        nr_ul256qam_fr1: ul256_fr1,
        nr_ul256qam_fr2: ul256_fr2,
        dss_enabled: parse_bool_normal(body(5), "dss_enable"),
        nrdc_enabled: parse_bool_normal(body(6), "nrdc_mode"),
        rat_acq_order: extract_keyed_tail(body(7), "rat_acq_order")
            .map(|s| s.trim_matches('"').trim().to_string())
            .filter(|s| !s.is_empty()),
        lte_cdrx_enabled: parse_bool_normal(body(8), "lte_cdrx"),
        nr_cdrx_enabled: parse_bool_normal(body(9), "nr5g_cdrx"),
        rrc_inactive_enabled: parse_bool_normal(body(10), "rrc_inactive"),
        data_centric: parse_bool_normal(body(11), "ue_usage_setting"),
        overheat_ind_enabled: overheat_cfg_enabled,
        lte_band_priority: parse_band_priority(body(12), "lte_band_priority"),
        nr5g_band_priority: parse_band_priority(body(13), "nr5g_band_priority"),
        nr5g_pref_freq_list: parse_arfcn_list(body(29), "nr5g_pref_freq_list"),
        nr5g_earfcn_lock: parse_arfcn_list(body(30), "nr5g_earfcn_lock"),
        event_a3_enabled: a3_en,
        event_a3_offset: a3_off,
        sim_slot: parse_quimslot(body(32)),
        sim_det_enabled: parse_qsimdet(body(33)),
    };

    let phy = parse_phy_from_bodies(
        body(14),
        body(15),
        body(16),
        body(34),
        body(17),
        body(18),
        None,
        sfe,
        body(21),
        body(22),
        body(23),
        body(24),
        body(25),
        body(26),
        body(35),
        body(27),
        body(28),
    );

    (tuning, phy)
}

const READ_CMDS: &[&str] = &[
    r#"AT+QNWCFG="disable_lte_ca""#,       // 0
    r#"AT+QNWCFG="disable_nr_ca""#,        // 1
    r#"AT+QNWCFG="dis_4mimo_enable""#,     // 2
    r#"AT+QNWCFG="nr5g_4mimo_enable""#,    // 3
    r#"AT+QNWCFG="nr5g_ul_256qam""#,       // 4
    r#"AT+QNWCFG="dss_enable""#,           // 5
    r#"AT+QNWPREFCFG="nrdc_mode""#,        // 6
    r#"AT+QNWPREFCFG="rat_acq_order""#,    // 7
    r#"AT+QNWCFG="lte_cdrx""#,             // 8
    r#"AT+QNWCFG="nr5g_cdrx""#,            // 9
    r#"AT+QNWCFG="rrc_inactive""#,         // 10
    r#"AT+QNWPREFCFG="ue_usage_setting""#, // 11
    r#"AT+QNWCFG="lte_band_priority""#,    // 12
    r#"AT+QNWCFG="nr5g_band_priority""#,   // 13
    r#"AT+QNWCFG="nr5g_csi""#,             // 14
    r#"AT+QNWCFG="lte_csi""#,              // 15
    r#"AT+QNWCFG="nr5g_mimo_layers""#,     // 16
    r#"AT+QNWCFG="nr5g_tx_pwr""#,          // 17
    r#"AT+QNWCFG="nr5g_ambr""#,            // 18
    r#"AT+QNWCFG="overheat_ind""#,         // 19
    r#"AT+QMAP="SFE""#,                    // 20
    r#"AT+QNWCFG="nr5g_pathloss""#,        // 21
    r#"AT+QNWCFG="nr5g_dlMCS""#,           // 22
    r#"AT+QNWCFG="nr5g_ulMCS""#,           // 23
    r#"AT+QNWCFG="ssb_beam_id""#,          // 24
    r#"AT+QNWCFG="nr5g_qos""#,             // 25
    r#"AT+QNWCFG="rrc_state""#,            // 26
    r#"AT+QNWCFG="used_algo""#,            // 27
    r#"AT+QNWCFG="c_rnti""#,               // 28
    r#"AT+QNWCFG="nr5g_pref_freq_list""#,  // 29
    r#"AT+QNWCFG="nr5g_earfcn_lock""#,     // 30
    r#"AT+QNWCFG="event_a3_offset""#,      // 31
    "AT+QUIMSLOT?",                        // 32
    "AT+QSIMDET?",                         // 33
    r#"AT+QNWCFG="nr5g_mimo""#,            // 34
    r#"AT+QNWCFG="rrc_time_info""#,        // 35
];

const PHY_POLL_CMDS: &[&str] = &[
    r#"AT+QNWCFG="nr5g_csi""#,         // 0
    r#"AT+QNWCFG="lte_csi""#,          // 1
    r#"AT+QNWCFG="nr5g_mimo_layers""#, // 2
    r#"AT+QNWCFG="nr5g_mimo""#,        // 3
    r#"AT+QNWCFG="nr5g_tx_pwr""#,      // 4
    r#"AT+QNWCFG="nr5g_ambr""#,        // 5
    r#"AT+QMAP="SFE""#,                // 6
    r#"AT+QNWCFG="nr5g_pathloss""#,    // 7
    r#"AT+QNWCFG="nr5g_dlMCS""#,       // 8
    r#"AT+QNWCFG="nr5g_ulMCS""#,       // 9
    r#"AT+QNWCFG="ssb_beam_id""#,      // 10
    r#"AT+QNWCFG="nr5g_qos""#,         // 11
    r#"AT+QNWCFG="rrc_state""#,        // 12
    r#"AT+QNWCFG="rrc_time_info""#,    // 13
    r#"AT+QNWCFG="used_algo""#,        // 14
    r#"AT+QNWCFG="c_rnti""#,           // 15
];

/// `PHY_POLL_CMDS` indices that only answer with a data session up.
const PHY_CONNECTED_ONLY: [usize; 4] = [5, 11, 14, 15];
/// Most `AT+QNWCFG` reads joined with `;` into one line.
const PHY_JOIN_MAX: usize = 6;
/// AT device open count when the modem refused a joined PHY line (0: never).
static PHY_JOIN_REFUSED_OPEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The `AT+QNWCFG` key of a PHY poll command (`None` for `AT+QMAP="SFE"`).
fn phy_key(idx: usize) -> Option<&'static str> {
    PHY_POLL_CMDS[idx].strip_prefix("AT+QNWCFG=\"")?.strip_suffix('"')
}

/// Group the PHY poll's reads into AT lines: `AT+QNWCFG` reads joined up to
/// `PHY_JOIN_MAX` per line (the connected-only ones on lines of their own, at
/// the end, as they are the likeliest to fail), other commands alone.
/// Without `join` every read is its own line, as before.
pub(crate) fn plan_phy_lines(active: &[usize], join: bool) -> Vec<Vec<usize>> {
    if !join {
        return active.iter().map(|&i| vec![i]).collect();
    }
    let mut lines: Vec<Vec<usize>> = active.iter().filter(|&&i| phy_key(i).is_none()).map(|&i| vec![i]).collect();
    for connected_only in [false, true] {
        let keys: Vec<usize> = active
            .iter()
            .copied()
            .filter(|&i| phy_key(i).is_some() && PHY_CONNECTED_ONLY.contains(&i) == connected_only)
            .collect();
        lines.extend(keys.chunks(PHY_JOIN_MAX).map(<[usize]>::to_vec));
    }
    lines
}

/// The AT command of one planned line.
fn phy_line_command(line: &[usize]) -> String {
    match line {
        [idx] => PHY_POLL_CMDS[*idx].to_string(),
        _ => {
            let keys: Vec<&str> = line.iter().filter_map(|&i| phy_key(i)).collect();
            format!("AT+QNWCFG=\"{}\"", keys.join("\";+QNWCFG=\""))
        }
    }
}

/// The lines of a joined reply that answer `key` (`+QNWCFG: "<key>",...`),
/// as the command alone would have returned them; `None` when there are none.
pub(crate) fn qnwcfg_reply_lines(body: &str, key: Option<&str>) -> Option<String> {
    let needle = format!("\"{}\"", key?);
    let own: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| l.strip_prefix("+QNWCFG:").is_some_and(|t| t.trim_start().starts_with(&needle)))
        .collect();
    (!own.is_empty()).then(|| own.join("\n"))
}

/// Enable non-disruptive SDX75 PHY telemetry counters once on startup (and post-SSR).
pub async fn enable_phy_telemetry_counters(app: &crate::state::AppState) {
    let cmds: Vec<(String, Duration)> = PHY_ENABLE_KEYS
        .iter()
        .map(|k| (format!(r#"AT+QNWCFG="{k}",1"#), READ_TIMEOUT))
        .collect();
    let _ = app.smd.exec_batch(cmds, Priority::Telemetry).await;
}

type PhyContextKey = (String, i32, u64, String);

static LAST_PHY_CONTEXT: std::sync::Mutex<Option<PhyContextKey>> = std::sync::Mutex::new(None);

pub(crate) fn should_retain_idle_qos_ambr(
    poll_connected_only: bool,
    is_registered: bool,
    prev_ctx: Option<&PhyContextKey>,
    cur_ctx: &PhyContextKey,
) -> bool {
    !poll_connected_only && is_registered && prev_ctx.is_none_or(|prev| prev == cur_ctx)
}

/// Lightweight PHY-only poll used by the 30 s background loop to keep Prometheus
/// metrics warm without querying all 36 tuning keys.
/// Skips `lte_csi` on `NR5G-SA`, caches `AT+QMAP="SFE"` in `SFE_AT_CACHE`, and
/// gates connected-only PHY commands (`nr5g_ambr`, `nr5g_qos`, `used_algo`, `c_rnti`)
/// on `RRC=Connected` or active WebSocket subscribers.
pub async fn poll_phy_telemetry(app: &crate::state::AppState) -> Result<PhyDiagnostics, String> {
    let (skip_lte_csi, rrc_connected_serving, is_registered, sim_slot, bearer_apns) = {
        let m = app.modem.read().await;
        let skip_lte = m.serving.as_ref().is_some_and(|s| s.rat == "NR5G-SA");
        let conn = m
            .serving
            .as_ref()
            .is_some_and(|s| s.state.eq_ignore_ascii_case("CONNECT"));
        let reg = m.identity.cfun == 1 && crate::telemetry::is_modem_registered(m.serving.as_ref());
        let apns: String = m
            .bearers
            .iter()
            .map(|b| b.apn.trim())
            .filter(|a| !a.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        (skip_lte, conn, reg, m.identity.sim_slot, apns)
    };
    let iccid = app.secrets.read().await.iccid.clone();
    let sim_switched_ms = app.sim_switched_at_ms.load(Ordering::Acquire);
    let cur_ctx: PhyContextKey = (iccid, sim_slot, sim_switched_ms, bearer_apns);
    let prev_ctx = {
        let mut g = LAST_PHY_CONTEXT.lock().unwrap_or_else(|e| e.into_inner());
        let prev = g.clone();
        *g = Some(cur_ctx.clone());
        prev
    };
    let (prev_rrc_conn, prev_qos, prev_ambr_caps, prev_ambr_str) = {
        let p = app.phy_diag.read().await;
        (
            p.rrc_state.as_ref().is_some_and(|r| r.state_code == 2),
            p.qos_bearers.clone(),
            p.ambr_caps.clone(),
            p.nr5g_ambr.clone(),
        )
    };
    let poll_connected_only =
        rrc_connected_serving || prev_rrc_conn || app.ws_tx.receiver_count() > 0;
    let native_mode = crate::dataplane::is_native_mode();
    let cached_sfe = if native_mode {
        Some(crate::dataplane::is_sfe_loaded())
    } else {
        get_cached_sfe_state()
    };

    let mut active_indices = Vec::with_capacity(PHY_POLL_CMDS.len());
    for idx in 0..PHY_POLL_CMDS.len() {
        if idx == 1 && skip_lte_csi {
            continue;
        }
        if idx == 6 && cached_sfe.is_some() {
            continue;
        }
        if !poll_connected_only && PHY_CONNECTED_ONLY.contains(&idx) {
            continue;
        }
        active_indices.push(idx);
    }

    let port_opens = app.smd.stats().port_opens.load(Ordering::Relaxed);
    let join = PHY_JOIN_REFUSED_OPEN.load(Ordering::Relaxed) != port_opens.max(1);
    let lines = plan_phy_lines(&active_indices, join);
    let cmds: Vec<(String, Duration)> = lines.iter().map(|l| (phy_line_command(l), READ_TIMEOUT)).collect();
    let results = app
        .smd
        .exec_batch(cmds, Priority::Telemetry)
        .await
        .map_err(|e| format!("AT queue error: {e}"))?;
    let mut bodies: Vec<Option<String>> = vec![None; PHY_POLL_CMDS.len()];
    let mut retry: Vec<usize> = Vec::new();
    for (line, res) in lines.iter().zip(results) {
        if let [idx] = line.as_slice() {
            if let Ok(resp) = res
                && resp.ok
            {
                bodies[*idx] = Some(resp.body);
            }
            continue;
        }
        // A joined line: hand each key its own reply lines. An ERROR ends
        // the line at the key that failed, so the keys without a reply are
        // asked again one by one, and while this port stays open the reads
        // are not joined again.
        // (A timeout or a dead channel is no refusal: those keys stay empty,
        // as their separate commands would have.)
        let Ok(resp) = res else { continue };
        if !resp.ok {
            PHY_JOIN_REFUSED_OPEN.store(port_opens.max(1), Ordering::Relaxed);
        }
        for &idx in line {
            match qnwcfg_reply_lines(&resp.body, phy_key(idx)) {
                Some(own) => bodies[idx] = Some(own),
                None if resp.ok => bodies[idx] = Some(String::new()),
                None => retry.push(idx),
            }
        }
    }
    if !retry.is_empty() {
        let cmds: Vec<(String, Duration)> =
            retry.iter().map(|&i| (PHY_POLL_CMDS[i].to_string(), READ_TIMEOUT)).collect();
        if let Ok(results) = app.smd.exec_batch(cmds, Priority::Telemetry).await {
            for (idx, res) in retry.into_iter().zip(results) {
                if let Ok(resp) = res
                    && resp.ok
                {
                    bodies[idx] = Some(resp.body);
                }
            }
        }
    }

    let body = |idx: usize| bodies.get(idx).and_then(|o| o.as_deref()).unwrap_or("");
    let sfe = match cached_sfe {
        Some(v) => Some(v),
        None => {
            let parsed = parse_sfe_enabled(body(6));
            if parsed.is_some() {
                set_cached_sfe_state(parsed);
            }
            parsed
        }
    };
    let dsp_snap = app.dsp_telemetry.read().await.clone();
    let overheat = resolve_overheat_ind(&dsp_snap);
    let mut phy = parse_phy_from_bodies(
        body(0),
        body(1),
        body(2),
        body(3),
        body(4),
        body(5),
        overheat,
        sfe,
        body(7),
        body(8),
        body(9),
        body(10),
        body(11),
        body(12),
        body(13),
        body(14),
        body(15),
    );
    scrub_phy_without_cell(&mut phy, is_registered);
    if should_retain_idle_qos_ambr(poll_connected_only, is_registered, prev_ctx.as_ref(), &cur_ctx) {
        if phy.qos_bearers.is_empty() {
            phy.qos_bearers = prev_qos;
        }
        if phy.ambr_caps.is_empty() {
            phy.ambr_caps = prev_ambr_caps;
            phy.nr5g_ambr = prev_ambr_str;
        }
    }
    let loaded = app.has_live_wan_traffic().await;
    warn_on_lasting_rank_drop(app, &mut phy, &dsp_snap, loaded);
    crate::obs::events::on_phy_diagnostics(&phy);
    crate::dataplane::phy_capacity::note_phy_reading(loaded);
    *app.phy_diag.write().await = phy.clone();
    app.phy_diag_updated_ms
        .store(crate::state::mono_ms(), Ordering::Release);
    Ok(phy)
}

pub async fn read_tuning_snapshot(app: &crate::state::AppState) -> Result<(RadioTuningState, PhyDiagnostics), String> {
    let native_mode = crate::dataplane::is_native_mode();
    let mut active_indices = Vec::with_capacity(READ_CMDS.len());
    let mut cmds = Vec::with_capacity(READ_CMDS.len());
    for (idx, &c) in READ_CMDS.iter().enumerate() {
        if idx == 20 && native_mode {
            continue;
        }
        active_indices.push(idx);
        cmds.push((c.to_string(), READ_TIMEOUT));
    }
    let results = app
        .smd
        .exec_batch(cmds, Priority::Interactive)
        .await
        .map_err(|e| format!("AT queue error: {e}"))?;
    let mut bodies: Vec<Option<String>> = vec![None; READ_CMDS.len()];
    for (slot_idx, res) in active_indices.into_iter().zip(results) {
        if let Ok(resp) = res
            && resp.ok
        {
            bodies[slot_idx] = Some(resp.body);
        }
    }
    let (tuning, mut phy) = parse_snapshot(&bodies);
    set_cached_nr_arfcn_lock(tuning.nr5g_earfcn_lock.clone());
    let registered = {
        let m = app.modem.read().await;
        m.identity.cfun == 1 && crate::telemetry::is_modem_registered(m.serving.as_ref())
    };
    scrub_phy_without_cell(&mut phy, registered);
    if native_mode {
        phy.sfe_enabled = Some(crate::dataplane::is_sfe_loaded());
    } else if phy.sfe_enabled.is_some() {
        set_cached_sfe_state(phy.sfe_enabled);
    }
    let dsp_snap = app.dsp_telemetry.read().await.clone();
    phy.overheat_ind = resolve_overheat_ind(&dsp_snap);
    let loaded = app.has_live_wan_traffic().await;
    warn_on_lasting_rank_drop(app, &mut phy, &dsp_snap, loaded);
    crate::obs::events::on_phy_diagnostics(&phy);
    crate::dataplane::phy_capacity::note_phy_reading(loaded);
    *app.phy_diag.write().await = phy.clone();
    app.phy_diag_updated_ms
        .store(crate::state::mono_ms(), Ordering::Release);
    Ok((tuning, phy))
}

#[derive(Debug, Default, Deserialize)]
pub struct TuningQuery {
    pub refresh: Option<u8>,
}


/// Which fields a keep-or-revert trial covers (`covered`) and which it
/// refuses (`notCovered`), for the console to say so next to the fields.
fn trial_coverage() -> serde_json::Value {
    let covered: Vec<&str> = TRIAL_FIELDS.iter().map(|(l, _)| *l).collect();
    serde_json::json!({ "covered": covered, "notCovered": TRIAL_NOT_COVERED })
}

/// How old the polled `phy_diag` may be to be served as live next to the
/// cached tuning. The telemetry loop refreshes it every 30 s while a viewer
/// is connected; without one a request reads the modem itself.
const PHY_LIVE_MAX_AGE_MS: u64 = 60_000;

/// The cached tuning with the live PHY readings, or `None` when the modem has
/// to be read: after any radio write, past the backstop age, or when nothing
/// has polled the PHY lately. Never sends an AT command.
async fn cached_tuning(app: &crate::state::AppState) -> Option<(RadioTuningState, PhyDiagnostics)> {
    let current = crate::handlers::radio_cache(app, |c| c.tuning_epoch == c.read_epoch);
    if !current {
        return None;
    }
    let tuning = app
        .tuning_cache
        .read()
        .await
        .as_ref()
        .filter(|(_, _, at)| at.elapsed() < crate::handlers::READ_CACHE_TTL)
        .map(|(t, _, _)| t.clone())?;
    let phy_at = app.phy_diag_updated_ms.load(Ordering::Acquire);
    if phy_at == 0 || crate::state::mono_ms().saturating_sub(phy_at) > PHY_LIVE_MAX_AGE_MS {
        return None;
    }
    let phy = app.phy_diag.read().await.clone();
    Some((tuning, phy))
}

/// The radio tuning and PHY readings for `GET /cellular/tuning` and
/// `cellctl tuning get`; the flag says whether the tuning came from the cache.
pub(crate) async fn tuning_for_read(
    app: &crate::state::AppState,
    force_refresh: bool,
) -> Result<(RadioTuningState, PhyDiagnostics, bool), String> {
    if !force_refresh && let Some((tuning, phy)) = cached_tuning(app).await {
        crate::obs::perf::record_read_cache_hit();
        return Ok((tuning, phy, true));
    }
    crate::obs::perf::record_read_cache_miss();
    let epoch_before = crate::handlers::modem_read_cache_epoch(app);
    let (tuning, phy) = read_tuning_snapshot(app).await?;
    let mut slot = app.tuning_cache.write().await;
    // A write that landed during the read invalidated what was just read.
    let still_current = crate::handlers::radio_cache(app, |c| {
        let same = c.read_epoch == epoch_before;
        if same {
            c.tuning_epoch = epoch_before;
        }
        same
    });
    if still_current {
        *slot = Some((tuning.clone(), phy.clone(), Instant::now()));
    }
    drop(slot);
    Ok((tuning, phy, false))
}

pub async fn get_tuning(State(ctx): State<HttpCtx>, Query(q): Query<TuningQuery>) -> Response {
    let Ok((tuning, phy, cached)) = tuning_for_read(&ctx.app, q.refresh.unwrap_or(0) != 0).await else {
        return bad_gateway("AT queue error", Vec::new());
    };
    Json(serde_json::json!({
        "status": "ok",
        "tuning": tuning,
        "phy": phy,
        "cached": cached,
        "trial": trial_coverage(),
    }))
    .into_response()
}

pub async fn apply_tuning_patch(
    app: &crate::state::AppState,
    req: RadioTuningPatch,
) -> Result<Vec<String>, (StatusCode, String, Vec<String>)> {
    apply_tuning_patch_ext(app, req, None).await
}

/// The validated, modem-ready forms of a patch's list and order fields.
struct ValidatedPatch {
    rat_order: Option<String>,
    lte_prio: Option<String>,
    nr_prio: Option<String>,
    pref_freq: Option<String>,
    earfcn_lock: Option<String>,
}

/// Check every field of a patch before anything is written.
fn validate_patch(req: &RadioTuningPatch) -> Result<ValidatedPatch, String> {
    let rat_order = req.rat_acq_order.as_deref().map(validate_rat_acq_order).transpose()?;
    let lte_prio = req.lte_band_priority.as_deref().map(|l| validate_band_priority(l, "lteBandPriority")).transpose()?;
    let nr_prio = req.nr5g_band_priority.as_deref().map(|l| validate_band_priority(l, "nr5gBandPriority")).transpose()?;
    let pref_freq = req.nr5g_pref_freq_list.as_deref().map(|l| validate_arfcn_list(l, "nr5gPrefFreqList")).transpose()?;
    let earfcn_lock = req.nr5g_earfcn_lock.as_deref().map(|l| validate_arfcn_list(l, "nr5gEarfcnLock")).transpose()?;
    if let Some(off) = req.event_a3_offset {
        validate_event_a3_offset(i32::from(off))?;
    }
    if let Some(slot) = req.sim_slot
        && !(1..=2).contains(&slot)
    {
        return Err("simSlot must be 1 or 2".into());
    }
    Ok(ValidatedPatch { rat_order, lte_prio, nr_prio, pref_freq, earfcn_lock })
}

/// The AT writes for a validated patch, as (label, command). A field written
/// as a pair with another (`nr5g_ul_256qam`, `event_a3_offset`) keeps the
/// modem's current value of the side the patch does not set.
async fn tuning_writes(app: &crate::state::AppState, req: &RadioTuningPatch, v: ValidatedPatch) -> Vec<(String, String)> {
    // `nr5g_ul_256qam` takes both FR1 and FR2 flags; read first when only one side is set.
    let ul256_pair = match (req.nr_ul256qam_fr1, req.nr_ul256qam_fr2) {
        (Some(fr1), Some(fr2)) => Some((fr1, fr2)),
        (Some(fr1), None) => {
            let cur_fr2 = app
                .smd
                .exec(r#"AT+QNWCFG="nr5g_ul_256qam""#, Priority::Interactive, READ_TIMEOUT)
                .await
                .ok()
                .filter(|r| r.ok)
                .and_then(|r| parse_two_bools(&r.body, "nr5g_ul_256qam").1)
                .unwrap_or(true);
            Some((fr1, cur_fr2))
        }
        (None, Some(fr2)) => {
            let cur_fr1 = app
                .smd
                .exec(r#"AT+QNWCFG="nr5g_ul_256qam""#, Priority::Interactive, READ_TIMEOUT)
                .await
                .ok()
                .filter(|r| r.ok)
                .and_then(|r| parse_two_bools(&r.body, "nr5g_ul_256qam").0)
                .unwrap_or(true);
            Some((cur_fr1, fr2))
        }
        (None, None) => None,
    };

    // `event_a3_offset` is one setting with two parts. The firmware takes
    // `1,<offset>` to enable (and store the offset) and only `0` to disable
    // (keeping the stored offset); `0,<offset>` is refused with ERROR. So a
    // disabled state with a specific offset is written as `1,<offset>` then
    // `0`, and a plain disable as `0`.
    let a3_explicit_off = req.event_a3_offset.is_some();
    let a3_pair = match (req.event_a3_enabled, req.event_a3_offset) {
        (Some(en), Some(off)) => Some((en, off)),
        (Some(false), None) => Some((false, 0)),
        (Some(en), None) => {
            let cur_off = app
                .smd
                .exec(r#"AT+QNWCFG="event_a3_offset""#, Priority::Interactive, READ_TIMEOUT)
                .await
                .ok()
                .filter(|r| r.ok)
                .and_then(|r| parse_event_a3(&r.body).1)
                .unwrap_or(5);
            Some((en, cur_off))
        }
        (None, Some(off)) => Some((true, off)),
        (None, None) => None,
    };

    let mut writes: Vec<(String, String)> = Vec::new();
    let mut push_write = |label: &str, cmd: String| writes.push((label.to_string(), cmd));

    if let Some(on) = req.lte_ca_enabled {
        push_write("lteCaEnabled", format!(r#"AT+QNWCFG="disable_lte_ca",{}"#, u8::from(!on)));
    }
    if let Some(on) = req.nr_ca_enabled {
        push_write("nrCaEnabled", format!(r#"AT+QNWCFG="disable_nr_ca",{}"#, u8::from(!on)));
    }
    if let Some(on) = req.lte4mimo_enabled {
        push_write("lte4mimoEnabled", format!(r#"AT+QNWCFG="dis_4mimo_enable",{}"#, u8::from(!on)));
    }
    if let Some(on) = req.nr4mimo_enabled {
        push_write("nr4mimoEnabled", format!(r#"AT+QNWCFG="nr5g_4mimo_enable",{}"#, u8::from(on)));
    }
    if let Some((fr1, fr2)) = ul256_pair {
        push_write(
            "nrUl256qam",
            format!(r#"AT+QNWCFG="nr5g_ul_256qam",{},{}"#, u8::from(fr1), u8::from(fr2)),
        );
    }
    if let Some(on) = req.dss_enabled {
        push_write("dssEnabled", format!(r#"AT+QNWCFG="dss_enable",{}"#, u8::from(on)));
    }
    if let Some(on) = req.nrdc_enabled {
        push_write("nrdcEnabled", format!(r#"AT+QNWPREFCFG="nrdc_mode",{}"#, u8::from(on)));
    }
    if let Some(order) = v.rat_order {
        push_write("ratAcqOrder", format!(r#"AT+QNWPREFCFG="rat_acq_order",{order}"#));
    }
    if let Some(on) = req.lte_cdrx_enabled {
        let v = u8::from(on);
        push_write("lteCdrxEnabled", format!(r#"AT+QNWCFG="lte_cdrx",{v},{v}"#));
    }
    if let Some(on) = req.nr_cdrx_enabled {
        push_write("nrCdrxEnabled", format!(r#"AT+QNWCFG="nr5g_cdrx",{}"#, u8::from(on)));
    }
    if let Some(on) = req.rrc_inactive_enabled {
        push_write("rrcInactiveEnabled", format!(r#"AT+QNWCFG="rrc_inactive",{}"#, u8::from(on)));
    }
    if let Some(on) = req.data_centric {
        push_write("dataCentric", format!(r#"AT+QNWPREFCFG="ue_usage_setting",{}"#, u8::from(on)));
    }
    if let Some(on) = req.overheat_ind_enabled {
        push_write("overheatIndEnabled", format!(r#"AT+QNWCFG="overheat_ind",{}"#, u8::from(on)));
    }
    if let Some(val) = v.lte_prio {
        push_write("lteBandPriority", format!(r#"AT+QNWCFG="lte_band_priority",{val}"#));
    }
    if let Some(val) = v.nr_prio {
        push_write("nr5gBandPriority", format!(r#"AT+QNWCFG="nr5g_band_priority",{val}"#));
    }
    if let Some(val) = v.pref_freq {
        push_write("nr5gPrefFreqList", format!(r#"AT+QNWCFG="nr5g_pref_freq_list",{val}"#));
    }
    if let Some(val) = v.earfcn_lock {
        push_write("nr5gEarfcnLock", format!(r#"AT+QNWCFG="nr5g_earfcn_lock",{val}"#));
    }
    if let Some((en, off)) = a3_pair {
        if en || a3_explicit_off {
            push_write("eventA3Offset", format!(r#"AT+QNWCFG="event_a3_offset",1,{off}"#));
        }
        if !en {
            push_write("eventA3Offset", r#"AT+QNWCFG="event_a3_offset",0"#.to_string());
        }
    }
    if let Some(slot) = req.sim_slot {
        push_write("simSlot", format!("AT+QUIMSLOT={slot}"));
    }
    writes
}

/// Send the writes in order; stops at the first one the modem refuses.
/// `Err` carries the labels written before it.
async fn exec_tuning_writes(
    app: &crate::state::AppState,
    writes: Vec<(String, String)>,
) -> Result<Vec<String>, (StatusCode, String, Vec<String>)> {
    let mut applied = Vec::new();
    for (label, cmd) in writes {
        match app.smd.exec(&cmd, Priority::Interactive, WRITE_TIMEOUT).await {
            Ok(r) if r.ok => applied.push(label),
            Ok(r) => {
                // RM551E-GL returns ERROR if clearing `nr5g_earfcn_lock` / `nr5g_pref_freq_list`
                // with `,0` when it is already unset (0). Verify current readback before failing.
                let already_cleared = if cmd == r#"AT+QNWCFG="nr5g_earfcn_lock",0"# {
                    app.smd
                        .exec(r#"AT+QNWCFG="nr5g_earfcn_lock""#, Priority::Interactive, READ_TIMEOUT)
                        .await
                        .ok()
                        .filter(|q| q.ok)
                        .is_some_and(|q| parse_arfcn_list(&q.body, "nr5g_earfcn_lock").is_empty())
                } else if cmd == r#"AT+QNWCFG="nr5g_pref_freq_list",0"# {
                    app.smd
                        .exec(r#"AT+QNWCFG="nr5g_pref_freq_list""#, Priority::Interactive, READ_TIMEOUT)
                        .await
                        .ok()
                        .filter(|q| q.ok)
                        .is_some_and(|q| parse_arfcn_list(&q.body, "nr5g_pref_freq_list").is_empty())
                } else {
                    false
                };
                if already_cleared {
                    applied.push(label);
                    continue;
                }
                let err_msg = r.body.trim();
                let detail = if err_msg.is_empty() { "ERROR" } else { err_msg };
                return Err((
                    StatusCode::BAD_GATEWAY,
                    format!("{label} rejected by modem: {detail}"),
                    applied,
                ));
            }
            Err(e) => {
                return Err((
                    StatusCode::BAD_GATEWAY,
                    format!("{label} AT command failed: {e}"),
                    applied,
                ));
            }
        }
    }
    Ok(applied)
}

async fn apply_tuning_patch_ext(
    app: &crate::state::AppState,
    req: RadioTuningPatch,
    sar_backoff_lock_zero: Option<bool>,
) -> Result<Vec<String>, (StatusCode, String, Vec<String>)> {
    if req.is_empty() && sar_backoff_lock_zero != Some(true) {
        return Err((StatusCode::BAD_REQUEST, "No radio tuning fields specified".into(), Vec::new()));
    }
    let validated = validate_patch(&req).map_err(|e| (StatusCode::BAD_REQUEST, e, Vec::new()))?;
    let next_earfcn_lock = validated.earfcn_lock.as_deref().map(arfcn_pairs);

    let _radio = crate::radio::lock(app).await;
    let writes = tuning_writes(app, &req, validated).await;
    let mut applied = exec_tuning_writes(app, writes).await?;
    if let Some(list) = next_earfcn_lock {
        remember_nr_arfcn_lock(app, &list).await;
        set_cached_nr_arfcn_lock(list);
    }

    if sar_backoff_lock_zero == Some(true) {
        match crate::qmi::dsp::set_sar_rf_state(0).await {
            Ok(()) => {
                applied.push("sarBackoffLockZero".into());
                // The QMI state is the live one only: a step saved in the modem comes back with
                // its next start.
                let saved = app
                    .smd
                    .exec("AT+QSAR=0,1", Priority::Interactive, Duration::from_secs(4))
                    .await;
                if !saved.is_ok_and(|r| r.ok) {
                    app.push_daemon_log("SAR backoff reset, but the modem did not save it: a step stored in the modem returns with its next start");
                }
                let mut dsp = app.dsp_telemetry.write().await;
                dsp.sar_rf_state = Some(0);
                dsp.sar_label = crate::qmi::dsp::sar_state_label(Some(0));
            }
            Err(e) => {
                return Err((
                    StatusCode::BAD_GATEWAY,
                    format!("sarBackoffLockZero QMI SAR failed: {e}"),
                    applied,
                ));
            }
        }
    }

    *app.tuning_cache.write().await = None;
    let sim_slot_changed = req.sim_slot.filter(|_| applied.iter().any(|s| s == "simSlot"));
    // Release the radio lock before profile sync (which acquires radio::lock itself).
    drop(_radio);
    if let Some(new_slot) = sim_slot_changed {
        app.last_sim_slot.store(i32::from(new_slot), Ordering::Release);
        app.sim_switched_at_ms
            .store(crate::state::mono_ms(), Ordering::Release);
        {
            let mut sec = app.secrets.write().await;
            sec.iccid.clear();
            sec.imsi.clear();
        }
        *app.spn_cache.write().await = (String::new(), String::new(), String::new());
        {
            let mut phy = app.phy_diag.write().await;
            phy.qos_bearers.clear();
            phy.ambr_caps.clear();
            phy.nr5g_ambr = None;
        }
        *LAST_PHY_CONTEXT.lock().unwrap_or_else(|e| e.into_inner()) = None;
        crate::profiles::tick_iccid_profile_sync(app).await;
        let _ = crate::dataplane::trigger_native_reconnect_if_active().await;
    }
    let summary = applied.join(", ");
    app.push_daemon_log(format!("cellular: radio tuning updated ({summary})"));
    app.audit.event("cellular", "tuning", summary);
    Ok(applied)
}

// ─────────────── Keep-or-revert for tuning ───────────────

/// The tuning fields a trial covers, each with the [`READ_CMDS`] entry that
/// reads it back. Every one has an exact inverse (write the previous value)
/// and a read-back path.
const TRIAL_FIELDS: &[(&str, usize)] = &[
    ("lteCaEnabled", 0),
    ("nrCaEnabled", 1),
    ("lte4mimoEnabled", 2),
    ("nr4mimoEnabled", 3),
    ("nrUl256qamFr1", 4),
    ("nrUl256qamFr2", 4),
    ("dssEnabled", 5),
    ("nrdcEnabled", 6),
    ("ratAcqOrder", 7),
    ("lteCdrxEnabled", 8),
    ("nrCdrxEnabled", 9),
    ("rrcInactiveEnabled", 10),
    ("dataCentric", 11),
    ("lteBandPriority", 12),
    ("nr5gBandPriority", 13),
    ("overheatIndEnabled", 19),
    ("nr5gPrefFreqList", 29),
    ("nr5gEarfcnLock", 30),
    ("eventA3Enabled", 31),
    ("eventA3Offset", 31),
];

/// Request fields a trial does not cover. `simSlot` has an inverse on paper,
/// but a switch re-reads the SIM and re-applies that SIM's profile (APN,
/// bands, MBN), which the inverse would not undo; `sarBackoffLockZero` sets a
/// QMI SAR state the daemon cannot read back as configured.
pub const TRIAL_NOT_COVERED: &[&str] = &["simSlot", "sarBackoffLockZero"];

/// Fields written as one AT command: a trial records and restores both halves.
const PAIRS: &[(&str, &str)] = &[("nrUl256qamFr1", "nrUl256qamFr2"), ("eventA3Enabled", "eventA3Offset")];

type FieldMap = serde_json::Map<String, serde_json::Value>;

fn read_index(label: &str) -> Option<usize> {
    TRIAL_FIELDS.iter().find(|(l, _)| *l == label).map(|(_, i)| *i)
}

/// The fields a patch sets, by request name.
fn patch_map(p: &RadioTuningPatch) -> FieldMap {
    match serde_json::to_value(p) {
        Ok(serde_json::Value::Object(m)) => m.into_iter().filter(|(_, v)| !v.is_null()).collect(),
        _ => FieldMap::new(),
    }
}

fn map_patch(m: &FieldMap) -> RadioTuningPatch {
    serde_json::from_value(serde_json::Value::Object(m.clone())).unwrap_or_default()
}

/// `"2,501390:30:521310:30"` / `"0"` (as validated for the modem) to
/// `["501390:30", "521310:30"]` / `[]` (as the read-back parser reports it).
fn arfcn_pairs(validated: &str) -> Vec<String> {
    let Some((_, rest)) = validated.split_once(',') else {
        return Vec::new();
    };
    let parts: Vec<&str> = rest.split(':').collect();
    parts.chunks(2).filter(|c| c.len() == 2).map(|c| format!("{}:{}", c[0], c[1])).collect()
}

/// The fields of a request in the form the read-back reports them, so a
/// trial can compare what it asked for with what the modem holds.
pub(crate) fn canonical_map(p: &RadioTuningPatch) -> Result<FieldMap, String> {
    let mut out = patch_map(p);
    if let Some(v) = p.rat_acq_order.as_deref() {
        out.insert("ratAcqOrder".into(), validate_rat_acq_order(v)?.into());
    }
    for (key, list) in [("lteBandPriority", &p.lte_band_priority), ("nr5gBandPriority", &p.nr5g_band_priority)] {
        if let Some(list) = list {
            let v = validate_band_priority(list, key)?;
            let bands: Vec<String> = v.split(':').filter(|b| *b != "0").map(str::to_string).collect();
            out.insert(key.into(), bands.into());
        }
    }
    for (key, list) in [("nr5gPrefFreqList", &p.nr5g_pref_freq_list), ("nr5gEarfcnLock", &p.nr5g_earfcn_lock)] {
        if let Some(list) = list {
            out.insert(key.into(), arfcn_pairs(&validate_arfcn_list(list, key)?).into());
        }
    }
    Ok(out)
}

/// The modem's values of `labels` (request names), canonical. A field whose
/// read failed or did not parse is absent.
pub(crate) async fn read_tuning_fields(app: &crate::state::AppState, labels: &[String]) -> FieldMap {
    let mut idx: Vec<usize> = labels.iter().filter_map(|l| read_index(l)).collect();
    idx.sort_unstable();
    idx.dedup();
    let cmds = idx.iter().map(|&i| (READ_CMDS[i].to_string(), READ_TIMEOUT)).collect();
    let Ok(results) = app.smd.exec_batch(cmds, Priority::Interactive).await else {
        return FieldMap::new();
    };
    let mut bodies: Vec<Option<String>> = vec![None; READ_CMDS.len()];
    for (&i, r) in idx.iter().zip(results) {
        if let Ok(r) = r
            && r.ok
        {
            bodies[i] = Some(r.body);
        }
    }
    let (state, _) = parse_snapshot(&bodies);
    let Ok(serde_json::Value::Object(json)) = serde_json::to_value(&state) else {
        return FieldMap::new();
    };
    let mut out = FieldMap::new();
    for l in labels {
        let Some(i) = read_index(l) else { continue };
        if bodies[i].is_none() {
            continue;
        }
        match json.get(l.as_str()) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(v)) if l == "ratAcqOrder" => {
                out.insert(l.clone(), validate_rat_acq_order(v).unwrap_or_else(|_| v.to_ascii_uppercase()).into());
            }
            Some(v) => {
                out.insert(l.clone(), v.clone());
            }
        }
    }
    out
}

/// The fields a trial of `requested` sets: the request, plus the other half
/// of a paired field as the modem holds it now (as the write would keep it),
/// and `eventA3Enabled: true` with an offset alone (the write enables it).
fn trial_fields(requested: &FieldMap, current: &FieldMap) -> Result<FieldMap, String> {
    let mut m = requested.clone();
    if m.contains_key("eventA3Offset") && !m.contains_key("eventA3Enabled") {
        m.insert("eventA3Enabled".into(), true.into());
    }
    for (a, b) in PAIRS {
        for (have, want) in [(a, b), (b, a)] {
            if m.contains_key(*have) && !m.contains_key(*want) {
                let v = current.get(*want).ok_or_else(|| format!("the current value of {want} could not be read"))?;
                m.insert((*want).to_string(), v.clone());
            }
        }
    }
    Ok(m)
}

/// Cycle the radio (`AT+CFUN=0`, then `AT+CFUN=1`, retried) so settings that
/// apply only after a radio cycle take effect. `Err`: the cycle did not
/// happen as asked (the radio is left on whenever the modem lets it).
pub(crate) async fn radio_cycle(app: &crate::state::AppState) -> Result<(), String> {
    let off = app.smd.exec("AT+CFUN=0", Priority::Interactive, Duration::from_secs(10)).await;
    #[cfg(not(test))]
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut last = String::new();
    for _ in 0..3 {
        match app.smd.exec("AT+CFUN=1", Priority::Interactive, Duration::from_secs(12)).await {
            Ok(r) if r.ok => {
                return match off {
                    Ok(r) if r.ok => Ok(()),
                    Ok(r) => Err(format!("AT+CFUN=0 refused: {}", r.body.trim())),
                    Err(e) => Err(format!("AT+CFUN=0: {e}")),
                };
            }
            Ok(r) => last = format!("AT+CFUN=1 refused: {}", r.body.trim()),
            Err(e) => last = format!("AT+CFUN=1: {e}"),
        }
        #[cfg(not(test))]
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err(last)
}

/// Put the previous tuning back: every field of the trial that still holds
/// what the trial applied (or that the trial could not verify, or all of
/// them for a `partial` trial), then a radio cycle when the change had one.
/// A field someone changed since is left alone.
pub(crate) async fn revert_tuning(
    app: &crate::state::AppState,
    trial: &crate::revert::Trial<RadioTuningPatch>,
    unverified: &[String],
    cycle: bool,
) -> crate::revert::Reverted {
    use crate::revert::Reverted;
    let prev = patch_map(&trial.previous);
    let applied = patch_map(&trial.applied);
    let keys: Vec<String> = prev.keys().cloned().collect();
    let cur = read_tuning_fields(app, &keys).await;
    let mut restore = FieldMap::new();
    let mut superseded: Vec<String> = Vec::new();
    for (k, pv) in &prev {
        let forced = trial.partial || unverified.iter().any(|u| u == k);
        match cur.get(k) {
            Some(c) if c == pv && !forced => {}
            Some(c) if !forced && Some(c) != applied.get(k) => superseded.push(k.clone()),
            _ => {
                restore.insert(k.clone(), pv.clone());
            }
        }
    }
    // A pair is written as one command: send both halves, keeping a half that
    // someone else changed at its new value.
    for (a, b) in PAIRS {
        for (have, other) in [(a, b), (b, a)] {
            if restore.contains_key(*have) && !restore.contains_key(*other) {
                let v = if superseded.iter().any(|s| s == other) { cur.get(*other) } else { prev.get(*other) };
                if let Some(v) = v {
                    restore.insert((*other).to_string(), v.clone());
                }
            }
        }
    }
    if restore.is_empty() {
        return if !superseded.is_empty() && superseded.len() == prev.len() {
            Reverted::Superseded(format!("{} changed again since the trial began", superseded.join(", ")))
        } else {
            Reverted::Done(Vec::new())
        };
    }
    let patch = map_patch(&restore);
    let next_earfcn_lock = patch
        .nr5g_earfcn_lock
        .as_deref()
        .and_then(|l| validate_arfcn_list(l, "nr5gEarfcnLock").ok())
        .map(|v| arfcn_pairs(&v));
    let writes = match validate_patch(&patch) {
        Ok(v) => tuning_writes(app, &patch, v).await,
        Err(e) => return Reverted::Failed(format!("the previous tuning is not valid to write: {e}")),
    };
    let done = match exec_tuning_writes(app, writes).await {
        Ok(d) => d,
        Err((_, e, _)) => return Reverted::Failed(format!("restoring the tuning failed: {e}")),
    };
    if let Some(list) = next_earfcn_lock {
        remember_nr_arfcn_lock(app, &list).await;
        set_cached_nr_arfcn_lock(list);
    }
    *app.tuning_cache.write().await = None;
    if cycle && let Err(e) = radio_cycle(app).await {
        return Reverted::Failed(format!("the previous tuning is written, but the radio cycle failed: {e}"));
    }
    if !superseded.is_empty() {
        app.push_daemon_log(format!("Tuning revert left {} alone (changed again since the trial began)", superseded.join(", ")));
    }
    Reverted::Done(done)
}

fn conflict(msg: impl Into<String>) -> Response {
    crate::admin::fail(StatusCode::CONFLICT, msg)
}

/// A tuning change on trial: snapshot of every field it sets, write-ahead
/// record, the writes (rolled back if one is refused), an optional radio
/// cycle, a read-back of every field, then the trial. With the radio cycle
/// the keep window starts once the link is back (stage `settling`).
async fn apply_tuning_trial(app: &crate::state::AppState, req: RadioTuningPatch, secs: u32, cycle: bool) -> Response {
    use crate::revert::{Parts, Reverted, Stage, Trial, TrialKind};
    if req.is_empty() {
        return bad("No radio tuning fields specified");
    }
    if req.sim_slot.is_some() {
        return bad("simSlot cannot be applied on trial (a SIM switch re-applies that SIM's profile, which a revert would not undo). Send it on its own, without confirmSeconds / commitConfirm");
    }
    if let Err(e) = validate_patch(&req) {
        return bad(e);
    }
    let requested = match canonical_map(&req) {
        Ok(m) => m,
        Err(e) => return bad(e),
    };
    let radio = crate::radio::lock(app).await;
    if let Err(e) = crate::revert::refuse_while_pending(app, Some(secs), TrialKind::Tuning) {
        return conflict(e);
    }
    let mut labels: Vec<String> = requested.keys().cloned().collect();
    for (a, b) in PAIRS {
        for k in [a, b] {
            if !labels.iter().any(|l| l == k) {
                labels.push((*k).to_string());
            }
        }
    }
    let current = read_tuning_fields(app, &labels).await;
    let not_saved = |what: String| {
        bad_gateway(
            format!("{what}, so it could not be restored afterwards. Nothing was changed; try again, or apply without a confirm window"),
            Vec::new(),
        )
    };
    let applied = match trial_fields(&requested, &current) {
        Ok(m) => m,
        Err(e) => return not_saved(e),
    };
    let mut previous = FieldMap::new();
    for k in applied.keys() {
        match current.get(k) {
            Some(v) => {
                previous.insert(k.clone(), v.clone());
            }
            None => return not_saved(format!("The current value of {k} could not be read")),
        }
    }
    let keys: Vec<String> = applied.keys().cloned().collect();
    let applied_patch = map_patch(&applied);
    let validated = match validate_patch(&applied_patch) {
        Ok(v) => v,
        Err(e) => return bad(e),
    };
    if keys.iter().all(|k| previous.get(k) == applied.get(k)) {
        // Nothing would change: no trial, no radio cycle.
        return Json(serde_json::json!({
            "status": "ok",
            "applied": [],
            "unchanged": true,
            "pendingRevert": crate::revert::pending_value(app),
        }))
        .into_response();
    }
    let trial = Trial::new(map_patch(&previous), applied_patch.clone());
    let parts = |trial: Trial<RadioTuningPatch>, unverified: Vec<String>, verify_note: String| Parts {
        tuning: Some(trial),
        radio_cycle: cycle,
        unverified,
        verify_note,
        ..Default::default()
    };
    let prepared = match crate::revert::prepare(app, &["tuning"], secs, parts(trial.clone(), Vec::new(), String::new())).await {
        Ok(()) => true,
        Err(e) => {
            app.push_daemon_log(format!("Pending revert could not be stored before the tuning change ({e}); it is not protected against a daemon restart"));
            false
        }
    };
    let next_earfcn_lock = validated.earfcn_lock.as_deref().map(arfcn_pairs);
    let writes = tuning_writes(app, &applied_patch, validated).await;
    let written = match exec_tuning_writes(app, writes).await {
        Ok(w) => {
            if let Some(list) = next_earfcn_lock {
                remember_nr_arfcn_lock(app, &list).await;
                set_cached_nr_arfcn_lock(list);
            }
            w
        }
        Err((_, msg, done)) => {
            // Put back whatever was written before the refusal.
            let back = Trial { partial: true, ..trial.clone() };
            let rollback = revert_tuning(app, &back, &[], false).await;
            *app.tuning_cache.write().await = None;
            let (error, pending) = match rollback {
                Reverted::Failed(e) => {
                    // Not restored yet: leave it to the countdown, which keeps trying.
                    let pending = crate::revert::arm(app, &["tuning"], secs, parts(back, Vec::new(), String::new()), Stage::Window)
                        .await
                        .unwrap_or_else(|_| crate::revert::pending_value(app));
                    (format!("{msg}; restoring the fields written before it failed ({e}), the gateway keeps trying"), pending)
                }
                _ => {
                    if prepared {
                        crate::revert::abandon(app).await;
                    }
                    (format!("{msg}; the fields written before it were put back"), crate::revert::pending_value(app))
                }
            };
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "status": "error", "error": error, "applied": done, "pendingRevert": pending })),
            )
                .into_response();
        }
    };
    let cycle_error = if cycle { radio_cycle(app).await.err() } else { None };
    let readback = read_tuning_fields(app, &keys).await;
    let unverified: Vec<String> = keys.iter().filter(|k| readback.get(*k) != applied.get(*k)).cloned().collect();
    let mut notes = Vec::new();
    if !unverified.is_empty() {
        notes.push(format!("read back differently or not at all: {}", unverified.join(", ")));
    }
    if let Some(e) = cycle_error.as_ref() {
        notes.push(format!("the radio cycle failed ({e})"));
    }
    let note = notes.join("; ");
    *app.tuning_cache.write().await = None;
    let stage = if cycle { Stage::Settling } else { Stage::Window };
    let pending = match crate::revert::arm(app, &["tuning"], secs, parts(trial, unverified.clone(), note.clone()), stage).await {
        Ok(v) => v,
        Err(e) => {
            app.push_daemon_log(format!("Pending revert could not be stored ({e}); it will not survive a daemon restart"));
            crate::revert::pending_value(app)
        }
    };
    drop(radio);
    let summary = written.join(", ");
    app.push_daemon_log(format!("cellular: radio tuning updated on trial ({summary}){}", if note.is_empty() { String::new() } else { format!("; {note}") }));
    app.audit.event("cellular", "tuning", format!("{summary} on trial ({secs}s window{})", if cycle { ", radio cycle" } else { "" }));
    Json(serde_json::json!({
        "status": "ok",
        "applied": written,
        "unverified": unverified,
        "radioCycled": cycle && cycle_error.is_none(),
        "pendingRevert": pending,
        "note": if note.is_empty() { serde_json::Value::Null } else { note.into() },
    }))
    .into_response()
}

pub async fn post_tuning(
    State(ctx): State<HttpCtx>,
    Json(req): Json<RadioTuningHttpPatch>,
) -> Response {
    let _inv = crate::handlers::ReadCacheInvalidateGuard(&ctx.app);
    let (patch, sar_lock_zero, ask) = match req.split() {
        Ok(v) => v,
        Err(msg) => return bad(msg),
    };
    if let Some(secs) = ask.window {
        if sar_lock_zero == Some(true) {
            return bad("sarBackoffLockZero cannot be applied on trial. Send it on its own, without confirmSeconds / commitConfirm");
        }
        return apply_tuning_trial(&ctx.app, patch, secs, ask.radio_cycle).await;
    }
    if let Err(e) = crate::revert::refuse_while_pending(&ctx.app, None, crate::revert::TrialKind::Tuning) {
        return conflict(e);
    }
    match apply_tuning_patch_ext(&ctx.app, patch, sar_lock_zero).await {
        Ok(applied) => Json(serde_json::json!({
            "status": "ok",
            "applied": applied,
            "note": "Some RF/CA/MIMO/SIM changes take effect after a radio cycle (AT+CFUN=0/1) or reboot.",
        }))
        .into_response(),
        Err((StatusCode::BAD_REQUEST, msg, _)) => bad(msg),
        Err((_, msg, applied)) => bad_gateway(msg, applied),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        net::SocketAddr,
        os::fd::RawFd,
        sync::{Arc, Mutex},
        thread,
    };
    use axum::{
        Router,
        body::Body,
        extract::ConnectInfo,
        http::{Method, Request, header},
    };
    use tower::ServiceExt;

    use crate::{
        auth::AuthStore,
        paths::TestSandbox,
        smd::SmdClient,
        state::AppState,
        tokens::TokenKind,
    };

    #[test]
    fn parses_real_rm551e_responses_and_polarities() {
        let resps = vec![
            Some(r#"+QNWCFG: "disable_lte_ca",0"#.into()),
            Some(r#"+QNWCFG: "disable_nr_ca",1"#.into()),
            Some(r#"+QNWCFG: "dis_4mimo_enable",1"#.into()),
            Some(r#"+QNWCFG: "nr5g_4mimo_enable",1"#.into()),
            Some(r#"+QNWCFG: "nr5g_ul_256qam",1,0"#.into()),
            Some(r#"+QNWCFG: "dss_enable",1"#.into()),
            Some(r#"+QNWPREFCFG: "nrdc_mode",0"#.into()),
            Some(r#"+QNWPREFCFG: "rat_acq_order",LTE:NR5G:WCDMA"#.into()),
            Some(r#"+QNWCFG: "lte_cdrx",1,1"#.into()),
            Some(r#"+QNWCFG: "nr5g_cdrx",0"#.into()),
            Some(r#"+QNWCFG: "rrc_inactive",0"#.into()),
            Some(r#"+QNWPREFCFG: "ue_usage_setting",1"#.into()),
            Some(r#"+QNWCFG: "lte_band_priority",66:2:41"#.into()),
            Some(r#"+QNWCFG: "nr5g_band_priority",0"#.into()),
            Some(r#"+QNWCFG: "nr5g_csi",21,4,15,7"#.into()),
            None,
            Some(r#"+QNWCFG: "nr5g_mimo_layers",1,2"#.into()),
            Some(r#"+QNWCFG: "nr5g_tx_pwr",1,24,18,26,0"#.into()),
            Some("+QNWCFG: \"nr5g_ambr\",\"fast.t-mobile.com\",6,4294,6,4294\r\n+QNWCFG: \"nr5g_ambr\",\"ims\",6,50,6,50".into()),
            Some(r#"+QNWCFG: "overheat_ind",1"#.into()),
            Some(r#"+QMAP: "SFE","disable""#.into()),
            Some(r#"+QNWCFG: "nr5g_pathloss",1,114"#.into()),
            Some(r#"+QNWCFG: "nr5g_dlMCS",1,31,3"#.into()),
            Some(r#"+QNWCFG: "nr5g_ulMCS",1,7,2"#.into()),
            Some("+QNWCFG: \"ssb_beam_id\",1,3,3,-95,-11,589\r\n+QNWCFG: \"ssb_beam_id\",1,3,5,-101,-13,589\r\n+QNWCFG: \"ssb_beam_id\",1,3,1,-108,-15,412".into()),
            Some("+QNWCFG: \"nr5g_qos\",1,\"fast.t-mobile.com\",1,6\r\n+QNWCFG: \"nr5g_qos\",2,\"ims\",2,5".into()),
            Some(r#"+QNWCFG: "rrc_state",1,"NR5G",1"#.into()),
            Some(r#"+QNWCFG: "used_algo",1,12,0,0"#.into()),
            Some(r#"+QNWCFG: "c_rnti",1,12,47956"#.into()),
            Some(r#"+QNWCFG: "nr5g_pref_freq_list",2,501390:30:632628:30"#.into()),
            Some(r#"+QNWCFG: "nr5g_earfcn_lock",1,501390:30"#.into()),
            Some(r#"+QNWCFG: "event_a3_offset",0,5"#.into()),
            Some("+QUIMSLOT: 1".into()),
            Some("+QSIMDET: 0,1".into()),
        ];

        let (tuning, phy) = parse_snapshot(&resps);
        assert_eq!(tuning.lte_ca_enabled, Some(true));
        assert_eq!(tuning.nr_ca_enabled, Some(false));
        assert_eq!(tuning.lte4mimo_enabled, Some(false));
        assert_eq!(tuning.nr4mimo_enabled, Some(true));
        assert_eq!(tuning.nr_ul256qam_fr1, Some(true));
        assert_eq!(tuning.nr_ul256qam_fr2, Some(false));
        assert_eq!(tuning.dss_enabled, Some(true));
        assert_eq!(tuning.nrdc_enabled, Some(false));
        assert_eq!(tuning.rat_acq_order.as_deref(), Some("LTE:NR5G:WCDMA"));
        assert_eq!(tuning.lte_cdrx_enabled, Some(true));
        assert_eq!(tuning.nr_cdrx_enabled, Some(false));
        assert_eq!(tuning.rrc_inactive_enabled, Some(false));
        assert_eq!(tuning.data_centric, Some(true));
        assert_eq!(tuning.overheat_ind_enabled, Some(true));
        assert_eq!(tuning.lte_band_priority, vec!["66", "2", "41"]);
        assert!(tuning.nr5g_band_priority.is_empty());
        assert_eq!(tuning.nr5g_pref_freq_list, vec!["501390:30", "632628:30"]);
        assert_eq!(tuning.nr5g_earfcn_lock, vec!["501390:30"]);
        assert_eq!(tuning.event_a3_enabled, Some(false));
        assert_eq!(tuning.event_a3_offset, Some(5));
        assert_eq!(tuning.sim_slot, Some(1));
        assert_eq!(tuning.sim_det_enabled, Some(false));

        assert_eq!(phy.nr5g_csi, Some(CsiMetrics { mcs: 21, ri: 4, cqi: 15, pmi: 7 }));
        assert_eq!(parse_csi(r#"+QNWCFG: "nr5g_csi",255,255,255,255"#, "nr5g_csi"), None);
        assert_eq!(parse_csi(r#"+QNWCFG: "nr5g_csi",0,0,0,0"#, "nr5g_csi"), None);
        assert_eq!(phy.lte_csi, None);
        assert_eq!(phy.nr5g_mimo_layers, Some(2));
        assert_eq!(parse_mimo_layers(r#"+QNWCFG: "nr5g_mimo_layers",4"#), Some(4));
        assert_eq!(
            phy.nr5g_tx_pwr_detail,
            Some(TxPowerDetail { pusch_dbm: 24, pucch_dbm: 18, max_dbm: 26, srs_dbm: 0, headroom_db: 2 })
        );
        assert_eq!(phy.nr5g_pathloss_db, Some(114));
        assert_eq!(
            phy.nr5g_dl_mcs,
            Some(McsDetail { mcs: 31, mod_order: 3, modulation: "256QAM".into() })
        );
        assert_eq!(
            phy.nr5g_ul_mcs,
            Some(McsDetail { mcs: 7, mod_order: 2, modulation: "16QAM".into() })
        );
        assert_eq!(
            parse_mcs_detail(r#"+QNWCFG: "nr5g_ulMCS",1,23,4"#, "nr5g_ulMCS"),
            Some(McsDetail { mcs: 23, mod_order: 4, modulation: "256QAM".into() })
        );
        assert_eq!(phy.ssb_beams.len(), 3);
        assert!(phy.ssb_beams[0].is_serving);
        assert_eq!(phy.ssb_beams[0].beam_id, 3);
        assert_eq!(phy.ssb_beams[0].rsrp_dbm, -95);
        assert_eq!(phy.qos_bearers.len(), 2);
        assert_eq!(phy.qos_bearers[0].five_qi, 6);
        assert_eq!(phy.ambr_caps.len(), 2);
        assert!(phy.ambr_caps[0].dl_unlimited);
        assert!(phy.ambr_caps[0].ul_unlimited);
        assert_eq!(phy.ambr_caps[0].dl_mbps, 0);
        assert_eq!(phy.nr5g_ambr.as_deref(), Some("DL Unlimited / UL Unlimited (fast.t-mobile.com)"));
        // Even when IMS appears first, summary must pick the primary data bearer, not IMS.
        let ims_first = parse_phy_from_bodies(
            "", "", "", "", "",
            "+QNWCFG: \"nr5g_ambr\",\"ims\",6,100,6,100\r\n+QNWCFG: \"nr5g_ambr\",\"fast.t-mobile.com\",6,4294,6,4294",
            None, None, "", "", "", "", "", "", "", "", "",
        );
        assert_eq!(ims_first.nr5g_ambr.as_deref(), Some("DL Unlimited / UL Unlimited (fast.t-mobile.com)"));
        assert_eq!(phy.rrc_state.as_ref().map(|r| r.state_name.as_str()), Some("Idle"));
        // IDLE with used_algo=0,0 must NOT raise a null-cipher alert!
        let sec = phy.air_security.as_ref().unwrap();
        assert_eq!(sec.cipher_id, 0);
        assert!(!sec.null_cipher_alert);
        // CONNECTED with used_algo=0,0 MUST raise a null-cipher alert!
        let connected = RrcStateInfo { rat: "NR5G".into(), state_code: 2, state_name: "Connected".into() };
        assert!(parse_used_algo(r#"+QNWCFG: "used_algo",1,12,0,0"#, Some(&connected)).unwrap().null_cipher_alert);
        assert!(!parse_used_algo(r#"+QNWCFG: "used_algo",1,12,2,2"#, Some(&connected)).unwrap().null_cipher_alert);

        // Not registered but RRC CONNECTED with a null cipher (an attach attempt on a SIM
        // without service, or a rogue cell holding the modem in limited service): the alert
        // stays, marked unregistered. Leftover link readings go.
        let mut unreg = phy.clone();
        unreg.air_security = parse_used_algo(r#"+QNWCFG: "used_algo",1,12,0,0"#, Some(&connected));
        unreg.nr5g_pathloss_db = Some(114);
        scrub_phy_without_cell(&mut unreg, false);
        let sec = unreg.air_security.as_ref().unwrap();
        assert!(sec.null_cipher_alert && sec.unregistered, "{sec:?}");
        assert_eq!(sec.cipher_id, 0, "what the modem reports stays visible");
        // No RRC connection (idle, no cell): a stale null cipher reading raises nothing.
        let idle = RrcStateInfo { rat: "NR5G".into(), state_code: 0, state_name: "Idle".into() };
        let mut nocell = phy.clone();
        nocell.air_security = parse_used_algo(r#"+QNWCFG: "used_algo",1,12,0,0"#, Some(&idle));
        scrub_phy_without_cell(&mut nocell, false);
        assert!(!nocell.air_security.as_ref().unwrap().null_cipher_alert);
        assert!(!parse_used_algo(r#"+QNWCFG: "used_algo",1,12,0,0"#, None).unwrap().null_cipher_alert);
        // Registered and connected with a null cipher: the alert, not marked unregistered.
        let mut regnull = phy.clone();
        regnull.air_security = parse_used_algo(r#"+QNWCFG: "used_algo",1,12,0,0"#, Some(&connected));
        scrub_phy_without_cell(&mut regnull, true);
        let sec = regnull.air_security.as_ref().unwrap();
        assert!(sec.null_cipher_alert && !sec.unregistered);
        assert_eq!((unreg.nr5g_csi, unreg.nr5g_dl_mcs.is_some(), unreg.nr5g_pathloss_db, unreg.nr5g_active_rank), (None, false, None, None));
        assert_eq!(unreg.ssb_beams.len(), phy.ssb_beams.len(), "measured beams stay");
        assert!(phy.ssb_beams.iter().any(|b| b.is_serving), "the fixture has a serving beam");
        assert!(unreg.ssb_beams.iter().all(|b| !b.is_serving), "no serving cell: no beam is serving");
        let mut reg = phy.clone();
        scrub_phy_without_cell(&mut reg, true);
        assert_eq!(reg, phy, "registered: untouched");
        // An unvalidated numeric list is not shown as a transmit power.
        assert_eq!(parse_nr5g_tx_pwr(r#"+QNWCFG: "nr5g_tx_pwr",1,22,7,0,3"#), None);
        assert!(parse_nr5g_tx_pwr(r#"+QNWCFG: "nr5g_tx_pwr",1,24,18,26,0"#).is_some());
        assert_eq!(phy.c_rnti, Some(47956));
        assert_eq!(phy.overheat_ind, None);
        assert_eq!(phy.sfe_enabled, Some(false));

        // nr5g_mimo + rrc_time_info + QMI TMD overheat resolution
        assert_eq!(parse_nr5g_mimo_rank(r#"+QNWCFG: "nr5g_mimo",1,4"#), Some(4));
        assert_eq!(parse_nr5g_mimo_rank(r#"+QNWCFG: "nr5g_mimo",0,0"#), None);
        assert_eq!(
            parse_rrc_time_info(r#"+QNWCFG: "rrc_time_info",1,"NR5G",1420,85,12"#).as_deref(),
            Some("NR5G Connected 1420s · Idle 85s · Inactive 12s")
        );
        assert_eq!(
            parse_rrc_time_info(r#"+QNWCFG: "rrc_time_info",1,300,45"#).as_deref(),
            Some("Connected 300s · Idle 45s")
        );
        assert_eq!(
            parse_rrc_residency_secs(r#"+QNWCFG: "rrc_time_info",1,"NR5G",1420,85,12"#),
            Some(RrcResidencySecs { connected: 1420, idle: 85, inactive: 12 })
        );
        assert_eq!(
            parse_rrc_residency_secs(
                "+QNWCFG: \"rrc_time_info\",1,\"LTE\",100,20,5\r\n+QNWCFG: \"rrc_time_info\",1,\"NR5G\",1420,85,12"
            ),
            Some(RrcResidencySecs { connected: 1520, idle: 105, inactive: 17 })
        );
        assert_eq!(
            parse_rrc_residency_secs(r#"+QNWCFG: "rrc_time_info",1,300,45"#),
            Some(RrcResidencySecs { connected: 300, idle: 45, inactive: 0 })
        );
        assert_eq!(parse_rrc_residency_secs(r#"+QNWCFG: "rrc_time_info",0"#), None);
        assert_eq!(parse_bler_pct(r#"+QNWCFG: "nr5g_dl_bler",1,2.35"#, "nr5g_dl_bler"), Some(2.35));
        assert_eq!(parse_bler_pct(r#"+QNWCFG: "nr5g_dl_bler",0,5.0"#, "nr5g_dl_bler"), None);
        let mut dsp = crate::qmi::dsp::DspTelemetrySnapshot::default();
        assert_eq!(resolve_overheat_ind(&dsp), None);
        dsp.qrtr_available = true;
        assert_eq!(resolve_overheat_ind(&dsp), Some(false));
        dsp.any_throttling = true;
        assert_eq!(resolve_overheat_ind(&dsp), Some(true));
    }

    #[test]
    fn validates_rat_acq_order_band_priority_and_arfcns() {
        assert_eq!(validate_rat_acq_order("nr5g:lte").unwrap(), "NR5G:LTE");
        assert_eq!(validate_rat_acq_order("LTE:NR5G:WCDMA").unwrap(), "LTE:NR5G:WCDMA");
        assert!(validate_rat_acq_order("").is_err());
        assert!(validate_rat_acq_order("GSM").is_err());
        assert!(validate_rat_acq_order("NR5G:NR5G").is_err());

        assert_eq!(validate_band_priority(&[], "nr5g").unwrap(), "0");
        assert_eq!(
            validate_band_priority(&["41".into(), "77".into(), "25".into()], "nr5g").unwrap(),
            "41:77:25"
        );
        assert!(validate_band_priority(&["0".into()], "nr5g").is_err());
        assert!(validate_band_priority(&["262".into()], "nr5g").is_err());
        assert!(validate_band_priority(&["41;+CFUN=0".into()], "nr5g").is_err());
        assert!(validate_band_priority(&["41".into(), "41".into()], "nr5g").is_err());

        assert_eq!(validate_arfcn_list(&[], "pref").unwrap(), "0");
        assert_eq!(
            validate_arfcn_list(&["501390:30".into(), "632628".into()], "pref").unwrap(),
            "2,501390:30:632628:30"
        );
        assert_eq!(
            validate_arfcn_list(&["397470".into()], "pref").unwrap(),
            "1,397470:15"
        );
        // FDD n7 (524000..=538000) defaults to 15 kHz SCS instead of 30 kHz.
        assert_eq!(default_nr_scs_khz(524_000), 15);
        assert_eq!(default_nr_scs_khz(531_000), 15);
        assert_eq!(default_nr_scs_khz(538_000), 15);
        assert_eq!(default_nr_scs_khz(521_310), 30);
        assert_eq!(
            validate_arfcn_list(&["531000".into()], "pref").unwrap(),
            "1,531000:15"
        );
        assert!(validate_arfcn_list(&["0".into()], "pref").is_err());
        assert!(validate_arfcn_list(&["501390:45".into()], "pref").is_err());
        assert!(validate_arfcn_list(&["4000000".into()], "pref").is_err());
        assert!(validate_arfcn_list(&["521310:30".into(), "521310:30".into()], "pref").is_err());

        // Event A3 offset range validation (-30..=30 half-dB steps per 3GPP TS 38.331).
        assert_eq!(validate_event_a3_offset(-30), Ok(-30));
        assert_eq!(validate_event_a3_offset(0), Ok(0));
        assert_eq!(validate_event_a3_offset(30), Ok(30));
        assert!(validate_event_a3_offset(-31).is_err());
        assert!(validate_event_a3_offset(31).is_err());
        assert!(validate_event_a3_offset(255).is_err());
        assert_eq!(parse_event_a3(r#"+QNWCFG: "event_a3_offset",1,-6"#), (Some(true), Some(-6)));
        assert_eq!(parse_event_a3(r#"+QNWCFG: "event_a3_offset",1,255"#), (Some(true), None));

        // Idle QoS/AMBR retention clears immediately on ICCID/SIM/APN change even in RRC Idle.
        let ctx_a = ("89012600000000000001".to_string(), 1, 0u64, "fast.t-mobile.com".to_string());
        let ctx_b = ("89014100000000000002".to_string(), 2, 100u64, "broadband".to_string());
        assert!(should_retain_idle_qos_ambr(false, true, Some(&ctx_a), &ctx_a));
        assert!(!should_retain_idle_qos_ambr(false, true, Some(&ctx_a), &ctx_b));
        assert!(!should_retain_idle_qos_ambr(true, true, Some(&ctx_a), &ctx_a));
        assert!(!should_retain_idle_qos_ambr(false, false, Some(&ctx_a), &ctx_a));
    }

    fn socketpair() -> Result<(RawFd, RawFd), String> {
        let mut fds = [0 as RawFd; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
            return Err(format!("socketpair: {}", std::io::Error::last_os_error()));
        }
        Ok((fds[0], fds[1]))
    }

    fn write_all(fd: RawFd, data: &[u8]) {
        let mut off = 0;
        while off < data.len() {
            let n = unsafe { libc::write(fd, data[off..].as_ptr() as *const libc::c_void, data.len() - off) };
            if n <= 0 {
                return;
            }
            off += n as usize;
        }
    }

    fn scripted_smd(sent: Arc<Mutex<Vec<String>>>) -> SmdClient {
        SmdClient::spawn_with_opener(Box::new(move || {
            let (ours, theirs) = socketpair()?;
            let log = Arc::clone(&sent);
            thread::spawn(move || {
                let mut acc = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let n = unsafe { libc::read(theirs, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                    if n <= 0 {
                        break;
                    }
                    acc.extend_from_slice(&buf[..n as usize]);
                    while let Some(pos) = acc.iter().position(|&b| b == b'\r' || b == b'\n') {
                        let line: Vec<u8> = acc.drain(..=pos).collect();
                        let cmd = String::from_utf8_lossy(&line).trim().to_string();
                        if cmd.is_empty() {
                            continue;
                        }
                        if cmd != "ATE0" && !cmd.starts_with("AT+QMRESYNC=") {
                            log.lock().unwrap().push(cmd.clone());
                        }
                        let resp = match cmd.as_str() {
                            r#"AT+QNWCFG="nr5g_ul_256qam""# => "\r\n+QNWCFG: \"nr5g_ul_256qam\",1,0\r\n\r\nOK\r\n",
                            r#"AT+QNWCFG="dis_4mimo_enable""# => "\r\n+QNWCFG: \"dis_4mimo_enable\",1\r\n\r\nOK\r\n",
                            r#"AT+QNWCFG="disable_nr_ca""# => "\r\n+QNWCFG: \"disable_nr_ca\",0\r\n\r\nOK\r\n",
                            r#"AT+QMAP="SFE""# => "\r\n+QMAP: \"SFE\",\"disable\"\r\n\r\nOK\r\n",
                            r#"AT+QNWCFG="nr5g_pathloss""# => "\r\n+QNWCFG: \"nr5g_pathloss\",1,114\r\n\r\nOK\r\n",
                            "AT+QUIMSLOT?" => "\r\n+QUIMSLOT: 1\r\n\r\nOK\r\n",
                            _ => "\r\nOK\r\n",
                        };
                        write_all(theirs, resp.as_bytes());
                    }
                }
                unsafe {
                    libc::shutdown(theirs, libc::SHUT_RDWR);
                    libc::close(theirs);
                }
            });
            Ok(ours)
        }))
    }

    async fn call_router(router: &Router, auth_hdr: &str, method: Method, path: &str, body: &str) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "192.168.228.1")
            .header("authorization", auth_hdr)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 168, 228, 50], 40000))));
        let resp = router.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (st, json)
    }

    #[tokio::test]
    async fn endpoint_emits_inverted_booleans_and_preserves_ul256_fr2() {
        let sbx = TestSandbox::new("radio_tuning");
        let www = sbx.root.join("www");
        fs::create_dir_all(&www).unwrap();
        let auth = AuthStore::new(sbx.root.join("sessions"));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let app = AppState::for_tests_with_smd(www, auth, scripted_smd(Arc::clone(&sent)));
        let (_, rw_tok) = app.tokens.create("ops", TokenKind::Rw, None).unwrap();
        let rw = format!("Bearer {rw_tok}");

        let router = crate::http::build_router(crate::http::HttpCtx {
            app,
            enforce_uhttpd_loopback: true,
        });

        let (st, v) = call_router(&router, &rw, Method::POST, "/api/v1/cellular/tuning", "{}").await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        let (st, v) = call_router(&router, &rw, Method::POST, "/api/v1/cellular/tuning", r#"{"ratAcqOrder":"BAD"}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        let (st, v) = call_router(&router, &rw, Method::POST, "/api/v1/cellular/tuning", r#"{"simSlot":3}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        let (st, v) = call_router(&router, &rw, Method::POST, "/api/v1/cellular/tuning", r#"{"eventA3Offset":255}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        let (st, v) = call_router(
            &router,
            &rw,
            Method::POST,
            "/api/v1/cellular/tuning",
            r#"{"lte4mimoEnabled":true,"nrCaEnabled":false,"nrUl256qamFr1":false,"lteCdrxEnabled":false,"overheatIndEnabled":false,"nr5gBandPriority":["41","77"],"nr5gPrefFreqList":[521310,632628],"eventA3Enabled":true,"eventA3Offset":6,"simSlot":2}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");

        let cmds = sent.lock().unwrap().clone();
        assert!(cmds.contains(&r#"AT+QNWCFG="dis_4mimo_enable",0"#.to_string()), "{cmds:?}");
        assert!(cmds.contains(&r#"AT+QNWCFG="disable_nr_ca",1"#.to_string()), "{cmds:?}");
        assert!(cmds.contains(&r#"AT+QNWCFG="nr5g_ul_256qam",0,0"#.to_string()), "{cmds:?}");
        assert!(cmds.contains(&r#"AT+QNWCFG="lte_cdrx",0,0"#.to_string()), "{cmds:?}");
        assert!(cmds.contains(&r#"AT+QNWCFG="overheat_ind",0"#.to_string()), "{cmds:?}");
        assert!(cmds.contains(&r#"AT+QNWCFG="nr5g_band_priority",41:77"#.to_string()), "{cmds:?}");
        assert!(cmds.contains(&r#"AT+QNWCFG="nr5g_pref_freq_list",2,521310:30:632628:30"#.to_string()), "{cmds:?}");
        assert!(cmds.contains(&r#"AT+QNWCFG="event_a3_offset",1,6"#.to_string()), "{cmds:?}");
        assert!(cmds.contains(&"AT+QUIMSLOT=2".to_string()), "{cmds:?}");

        let (st, v) = call_router(&router, &rw, Method::GET, "/api/v1/cellular/tuning", "").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["tuning"]["lte4mimoEnabled"], false);
        assert_eq!(v["tuning"]["nrCaEnabled"], true);
        assert_eq!(v["tuning"]["simSlot"], 1);
        assert_eq!(v["phy"]["sfeEnabled"], false);
        // The test modem serves no cell, so the per-link readings are scrubbed (scrub_phy_without_cell).
        assert_eq!(v["phy"]["nr5gPathlossDb"], serde_json::Value::Null);
    }
}

#[cfg(test)]
mod phy_join_tests {
    use super::*;

    #[test]
    fn phy_reads_are_joined_with_connected_only_keys_last() {
        let all: Vec<usize> = (0..PHY_POLL_CMDS.len()).collect();
        let lines = plan_phy_lines(&all, true);
        // QMAP="SFE" alone, 12 plain reads in two lines, 4 connected-only in one.
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], vec![6]);
        assert!(lines[1..].iter().all(|l| l.len() <= PHY_JOIN_MAX));
        assert_eq!(lines.last().unwrap(), &vec![5, 11, 14, 15]);
        let mut seen: Vec<usize> = lines.concat();
        seen.sort_unstable();
        assert_eq!(seen, all);
        assert_eq!(
            phy_line_command(&[12, 13]),
            r#"AT+QNWCFG="rrc_state";+QNWCFG="rrc_time_info""#
        );
        assert_eq!(phy_line_command(&[6]), r#"AT+QMAP="SFE""#);
        // Not joined: one line per read, in poll order.
        assert_eq!(plan_phy_lines(&[0, 3, 6], false), vec![vec![0], vec![3], vec![6]]);
    }

    #[test]
    fn joined_reply_is_split_by_exact_key() {
        let body = "+QNWCFG: \"nr5g_mimo_layers\",1,1\n+QNWCFG: \"nr5g_mimo\",1,1\n\
                    +QNWCFG: \"nr5g_ambr\",\"ims\",6,100,6,100\n+QNWCFG: \"nr5g_ambr\",\"fast.t-mobile.com\",6,4294,6,4294";
        assert_eq!(qnwcfg_reply_lines(body, Some("nr5g_mimo")).as_deref(), Some("+QNWCFG: \"nr5g_mimo\",1,1"));
        assert_eq!(
            qnwcfg_reply_lines(body, Some("nr5g_mimo_layers")).as_deref(),
            Some("+QNWCFG: \"nr5g_mimo_layers\",1,1")
        );
        assert_eq!(qnwcfg_reply_lines(body, Some("nr5g_ambr")).unwrap().lines().count(), 2);
        assert_eq!(qnwcfg_reply_lines(body, Some("rrc_state")), None);
        assert_eq!(qnwcfg_reply_lines(body, None), None);
        // The split reply parses exactly like the separate command's.
        let joined = "+QNWCFG: \"ssb_beam_id\",1,4,4,-90,-11,340\n+QNWCFG: \"rrc_state\",1,\"NR5G\",2";
        assert_eq!(
            parse_ssb_beams(&qnwcfg_reply_lines(joined, Some("ssb_beam_id")).unwrap()),
            parse_ssb_beams("+QNWCFG: \"ssb_beam_id\",1,4,4,-90,-11,340")
        );
    }

    #[test]
    fn only_a_layer_drop_that_lasts_under_load_is_reported() {
        let mut w = RankWatch::default();
        for _ in 0..3 {
            assert_eq!(w.observe(2, true), None);
        }
        // Quiet link: one layer, for as long as it likes.
        for _ in 0..50 {
            assert_eq!(w.observe(1, false), None);
        }
        // Readings that jump around under load: a third layer now and then, one for a moment.
        for r in [3, 2, 3, 3, 2, 1, 2, 1, 1, 2, 2, 2] {
            assert_eq!(w.observe(r, true), None, "{r}");
        }
        // One layer that stays is reported once.
        assert_eq!(w.observe(1, true), None);
        assert_eq!(w.observe(1, true), None);
        assert_eq!(w.observe(1, true), Some((2, 1)));
        assert_eq!(w.observe(1, true), None);
        // Going up again is not a warning.
        for _ in 0..4 {
            assert_eq!(w.observe(4, true), None);
        }
    }

    #[test]
    fn mimo_rank_drop_warning_annotates_thermal_and_sar_backoff() {
        use crate::qmi::dsp::{DspTelemetrySnapshot, TmdDeviceInfo};

        let mut dsp = DspTelemetrySnapshot::default();
        // No drop -> None
        assert_eq!(annotate_mimo_rank_drop_warning(4, 4, &dsp), None);
        assert_eq!(annotate_mimo_rank_drop_warning(2, 4, &dsp), None);
        assert_eq!(annotate_mimo_rank_drop_warning(1, 1, &dsp), None);
        assert_eq!(annotate_mimo_rank_drop_warning(4, 0, &dsp), None);

        // Drop without thermal/SAR backoff -> plain warning
        let plain = annotate_mimo_rank_drop_warning(4, 2, &dsp).unwrap();
        assert!(plain.contains("4x4 to 2x2"), "{plain}");
        assert!(!plain.contains("thermal"), "{plain}");
        assert!(!plain.contains("SAR"), "{plain}");

        // Drop with active TMD thermal mitigation (> 0)
        dsp.any_throttling = true;
        dsp.tmd_devices.push(TmdDeviceInfo {
            name: "pa".into(),
            max_level: 3,
            current_level: 2,
            requested_level: 2,
            throttling: true,
        });
        assert_eq!(dsp_thermal_mitigation_level(&dsp), 2);
        let thermal = annotate_mimo_rank_drop_warning(4, 2, &dsp).unwrap();
        assert!(thermal.contains("thermal mitigation level 2"), "{thermal}");
        assert!(thermal.contains("[pa]"), "{thermal}");

        // Drop with both thermal mitigation AND SAR backoff
        dsp.sar_rf_state = Some(3);
        let both = annotate_mimo_rank_drop_warning(4, 1, &dsp).unwrap();
        assert!(both.contains("thermal mitigation level 2"), "{both}");
        assert!(both.contains("SAR backoff state 3"), "{both}");

        // Drop with SAR backoff only
        dsp.any_throttling = false;
        dsp.tmd_devices.clear();
        assert_eq!(dsp_thermal_mitigation_level(&dsp), 0);
        let sar_only = annotate_mimo_rank_drop_warning(4, 2, &dsp).unwrap();
        assert!(sar_only.contains("SAR backoff state 3"), "{sar_only}");
        assert!(!sar_only.contains("thermal"), "{sar_only}");
    }

    #[test]
    fn has_cell_locks_detects_nr_arfcn_only_locks() {
        let cfg = crate::state::DaemonSettings::default();
        assert!(!has_cell_locks(&cfg, &[]));
        assert!(has_cell_locks(&cfg, &["521310:30".into()]));
    }
}
