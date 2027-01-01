//! Pure-Rust `AF_NETLINK` PHY-coupled adaptive Uplink Smart Queue (`cake` -> `tbf` + `fq_codel`).
//!
//! Zero `/sbin/tc` executions: all qdisc attach, rate update, stats inspection, and
//! detach operations speak binary `NETLINK_ROUTE` (`RTM_NEWQDISC` / `RTM_DELQDISC` /
//! `RTM_GETQDISC`) directly to the Linux kernel.
//!
//! Opt-in non-disruptive default: `mode = "off"` so upgrading production routers
//! never double-shapes upstream gateways or disrupts active bearers.

use std::{
    fs,
    path::Path,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    response::Response,
    routing::get,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::{
    admin::{audit, bad, mutate_lock, ok, server},
    dataplane::phy_capacity,
    http::HttpCtx,
    netlink::{self, QdiscInfo, TC_H_ROOT},
    state::{AppState, atomic_write, mono_ms},
};
use cellcore_model::policy::{
    PolicyDecision, PolicyMode, PolicyProposal, ShapingOwner, evaluate_shaping_policy,
};

pub(crate) use super::evidence::{
    ROUTER_MAX_TTL_MS, ROUTER_REFRESH_INTERVAL_MS, RouterFamilyView, RouterObservationInput,
    RouterShapingOwner, RouterSnapshot, invalidate_router_reporter, record_router_observation,
    router_snapshot, sync_router_reporter_token,
};
#[cfg(test)]
pub(crate) use super::evidence::{reset_cache_for_tests, set_test_native_state};

const SHADOW_POLICY_REVISION: u32 = 1;
const SHADOW_PROPOSAL_TTL_MS: u64 = 60_000;
const SHADOW_QUEUE_EVIDENCE_TTL_MS: u64 = 30_000;

pub const UL_SHAPER_CONFIG_PATH: &str = "/etc/cellcore/ul_shaper.json";

const CONTROL_LOOP_INTERVAL: Duration = Duration::from_millis(250);
const TBF_ROOT_HANDLE: u32 = 0x0001_0000;
const TBF_CHILD_PARENT: u32 = 0x0001_0001;
const FQ_CODEL_HANDLE: u32 = 0x0010_0000;
const FQ_CODEL_TARGET_US: u32 = 5_000;
const FQ_CODEL_INTERVAL_US: u32 = 50_000;
const FQ_CODEL_QUANTUM: u32 = 300;
const CAKE_OVERHEAD_BYTES: i32 = 18;
const CAKE_RTT_US: u32 = 45_000;
const BACKOFF_MULTIPLIER: f64 = 0.82;
const MIN_UPDATE_DELTA_RATIO: f64 = 0.02;

/// Cached kernel `sch_cake` probe result: `0 = unknown`, `1 = cake`, `2 = tbf_fq_codel`.
static CAKE_PROBE_STATE: AtomicU8 = AtomicU8::new(0);
static SHAPER_WAKE: OnceLock<Notify> = OnceLock::new();
static SHAPER_RUNTIME: OnceLock<Mutex<UlShaperRuntime>> = OnceLock::new();

fn wake_handle() -> &'static Notify {
    SHAPER_WAKE.get_or_init(Notify::new)
}

/// Wake the background UL shaper control loop immediately (e.g. after backup restore).
pub fn notify_wake() {
    wake_handle().notify_one();
}

fn runtime_slot() -> &'static Mutex<UlShaperRuntime> {
    SHAPER_RUNTIME.get_or_init(|| Mutex::new(UlShaperRuntime::default()))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UlShaperConfig {
    /// `"off"` | `"static"` | `"phy_coupled"` (defaults to `"off"`).
    pub mode: String,
    /// Optional target interface; `None` selects the active L3 cellular WAN bearer.
    pub iface: Option<String>,
    pub static_ul_mbps: f64,
    pub min_ul_mbps: f64,
    pub max_ul_mbps: f64,
    pub headroom_factor: f64,
    pub rtt_inflation_ms: f64,
    pub ecn: bool,
}

impl Default for UlShaperConfig {
    fn default() -> Self {
        Self {
            mode: "off".into(),
            iface: None,
            static_ul_mbps: 50.0,
            min_ul_mbps: 5.0,
            max_ul_mbps: 150.0,
            headroom_factor: 0.85,
            rtt_inflation_ms: 18.0,
            ecn: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowPolicyStatus {
    pub action_id: u64,
    /// Always `"observe"` or `"recommend"` in 7.0; `Assist` & `Autonomous` never write.
    pub effective_mode: String,
    pub allowed_to_write: bool,
    pub would_recommend: bool,
    pub policy_revision: u32,
    pub expires_in_ms: u64,
    pub owner: String,
    pub router_ownership_proven: bool,
    pub denial: Option<String>,
    pub reduction_permille: u16,
    pub baseline_ul_mbps: f64,
    pub proposed_ul_mbps: f64,
}

impl Default for ShadowPolicyStatus {
    fn default() -> Self {
        Self {
            action_id: 0,
            effective_mode: PolicyMode::Observe.as_str().into(),
            allowed_to_write: false,
            would_recommend: false,
            policy_revision: SHADOW_POLICY_REVISION,
            expires_in_ms: 0,
            owner: ShapingOwner::Unknown.as_str().into(),
            router_ownership_proven: false,
            denial: Some("no_preexisting_shaper".into()),
            reduction_permille: 0,
            baseline_ul_mbps: 0.0,
            proposed_ul_mbps: 0.0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UlShaperRuntime {
    pub active: bool,
    pub iface: Option<String>,
    /// `"cake"` | `"tbf_fq_codel"` | `"none"`
    pub backend: String,
    pub target_ul_mbps: f64,
    pub applied_ul_mbps: f64,
    pub last_phy_ceiling_mbps: f64,
    pub last_pre_congestion_signal: String,
    pub last_rtt_inflation_ms: Option<f64>,
    pub backed_off: bool,
    pub updated_at_ms: u64,
    pub last_error: Option<String>,
    pub qdiscs: Vec<QdiscInfo>,
    pub shadow_policy: ShadowPolicyStatus,
    /// The ECN choice the installed queue was built with. `cake` marks by itself and has none.
    #[serde(skip)]
    pub applied_ecn: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShaperProbeReceipt {
    pub iface: String,
    pub ifindex: i32,
    pub backend: String,
    pub applied_mbps: f64,
    pub rate_bytes_per_sec: u64,
    pub burst_bytes: u32,
    pub limit_bytes: u32,
    pub qdiscs: Vec<QdiscInfo>,
}

pub fn load_ul_shaper_config() -> UlShaperConfig {
    let path = crate::paths::p(UL_SHAPER_CONFIG_PATH);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<UlShaperConfig>(&raw).ok())
        .unwrap_or_default()
}

pub fn save_ul_shaper_config(cfg: &UlShaperConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("serialize ul_shaper.json: {e}"))?;
    let path = crate::paths::p(UL_SHAPER_CONFIG_PATH);
    atomic_write(Path::new(&path), &bytes, 0o600)
}

pub fn validate_ul_shaper_config(cfg: &UlShaperConfig) -> Result<(), String> {
    if !matches!(cfg.mode.as_str(), "off" | "static" | "phy_coupled") {
        return Err(format!(
            "invalid ul_shaper mode {:?} (expected off, static, or phy_coupled)",
            cfg.mode
        ));
    }
    if let Some(ref iface) = cfg.iface
        && !iface.trim().is_empty()
    {
        validate_shaper_iface(iface.trim())?;
    }
    if !cfg.static_ul_mbps.is_finite() || !(1.0..=2000.0).contains(&cfg.static_ul_mbps) {
        return Err("staticUlMbps must be between 1.0 and 2000.0".into());
    }
    if !cfg.min_ul_mbps.is_finite() || !(0.5..=1000.0).contains(&cfg.min_ul_mbps) {
        return Err("minUlMbps must be between 0.5 and 1000.0".into());
    }
    if !cfg.max_ul_mbps.is_finite() || !(1.0..=2000.0).contains(&cfg.max_ul_mbps) {
        return Err("maxUlMbps must be between 1.0 and 2000.0".into());
    }
    if cfg.min_ul_mbps > cfg.max_ul_mbps {
        return Err("minUlMbps must be <= maxUlMbps".into());
    }
    if !cfg.headroom_factor.is_finite() || !(0.50..=1.00).contains(&cfg.headroom_factor) {
        return Err("headroomFactor must be between 0.50 and 1.00".into());
    }
    if !cfg.rtt_inflation_ms.is_finite() || !(2.0..=500.0).contains(&cfg.rtt_inflation_ms) {
        return Err("rttInflationMs must be between 2.0 and 500.0".into());
    }
    Ok(())
}

fn validate_shaper_iface(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 15 {
        return Err(format!("invalid shaper interface {name:?}"));
    }
    if matches!(name, "lo" | "br-lan" | "rmnet_ipa0") {
        return Err(format!("refusing to attach UL shaper to protected interface {name}"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!("invalid characters in shaper interface {name:?}"));
    }
    Ok(())
}

/// Convert `Mbps` (10^6 bits/s) to bytes/sec, clamped safely.
pub fn mbps_to_bytes_per_sec(mbps: f64) -> u64 {
    if !mbps.is_finite() || mbps <= 0.0 {
        return 125_000; // 1 Mbps floor
    }
    ((mbps * 1_000_000.0) / 8.0).round().max(125_000.0) as u64
}

/// Compute TBF `(burst_bytes, limit_bytes)` for a given byte rate:
/// `burst = max(16384, rate_Bps * 4ms)`, `limit = max(burst * 2, 65536)`.
pub fn compute_tbf_burst_limit(rate_bytes_per_sec: u64) -> (u32, u32) {
    let four_ms = rate_bytes_per_sec.saturating_mul(4) / 1000;
    let burst = u32::try_from(four_ms.max(16_384)).unwrap_or(1_048_576);
    let limit = burst.saturating_mul(2).max(65_536);
    (burst, limit)
}

/// Pure PHY-coupled target UL rate controller (`Mbps`) + backoff flag.
pub fn compute_target_ul_mbps(
    cfg: &UlShaperConfig,
    ul_phy_ceiling_mbps: f64,
    pre_congestion_signal: &str,
    rtt_inflation_ms: Option<f64>,
) -> (f64, bool) {
    if cfg.mode == "static" {
        // The lower and upper limits belong to following the radio; a fixed limit is what was asked for.
        return ((cfg.static_ul_mbps.max(1.0) * 10.0).round() / 10.0, false);
    }
    let raw_ceiling = if ul_phy_ceiling_mbps.is_finite() && ul_phy_ceiling_mbps > 0.0 {
        ul_phy_ceiling_mbps
    } else {
        cfg.static_ul_mbps
    };
    let mut target = (raw_ceiling * cfg.headroom_factor).clamp(cfg.min_ul_mbps, cfg.max_ul_mbps);
    let signal_backoff = !pre_congestion_signal.is_empty() && pre_congestion_signal != "none";
    let rtt_backoff = rtt_inflation_ms.is_some_and(|inf| inf > cfg.rtt_inflation_ms);
    let backed_off = signal_backoff || rtt_backoff;
    if backed_off {
        target = (target * BACKOFF_MULTIPLIER).clamp(cfg.min_ul_mbps, cfg.max_ul_mbps);
    }
    ((target * 10.0).round() / 10.0, backed_off)
}

fn should_push_rate_update(prev_mbps: f64, next_mbps: f64) -> bool {
    if prev_mbps <= 0.0 {
        return true;
    }
    ((next_mbps - prev_mbps).abs() / prev_mbps) >= MIN_UPDATE_DELTA_RATIO
}

/// Compute active RTT inflation (`latest_rtt - idle_baseline_p20`) from cached `ping_realtime`.
async fn estimate_rtt_inflation_ms(app: &AppState) -> Option<f64> {
    let points = app.ping_realtime.read().await;
    let mut samples: Vec<f64> = points
        .iter()
        .filter(|p| p.ok && p.latency.is_finite() && p.latency > 0.0)
        .map(|p| p.latency)
        .collect();
    if samples.len() < 3 {
        return None;
    }
    let latest = *samples.last()?;
    samples.sort_by(|a, b| a.total_cmp(b));
    let p20_idx = (samples.len() / 5).min(samples.len() - 1);
    let baseline = samples[p20_idx];
    Some((latest - baseline).max(0.0))
}

fn resolve_ifindex(iface: &str) -> Result<i32, String> {
    netlink::list_links()?
        .into_iter()
        .find(|l| l.name == iface)
        .map(|l| l.ifindex)
        .ok_or_else(|| format!("interface {iface} not found in kernel netlink"))
}

fn apply_qdisc_blocking(
    iface: &str,
    rate_mbps: f64,
    ecn: bool,
) -> Result<ShaperProbeReceipt, String> {
    validate_shaper_iface(iface)?;
    let ifindex = resolve_ifindex(iface)?;
    let rate_bps = mbps_to_bytes_per_sec(rate_mbps);
    let (burst_bytes, limit_bytes) = compute_tbf_burst_limit(rate_bps);

    let probe = CAKE_PROBE_STATE.load(Ordering::Acquire);
    let backend = if probe != 2 {
        match netlink::replace_qdisc_cake_errno(
            ifindex,
            TBF_ROOT_HANDLE,
            TC_H_ROOT,
            rate_bps,
            CAKE_OVERHEAD_BYTES,
            CAKE_RTT_US,
        ) {
            Ok(()) => {
                CAKE_PROBE_STATE.store(1, Ordering::Release);
                "cake"
            }
            Err((Some(libc::EOPNOTSUPP | libc::ENOENT), _)) => {
                CAKE_PROBE_STATE.store(2, Ordering::Release);
                apply_tbf_fq_codel_stack(ifindex, rate_bps, burst_bytes, limit_bytes, ecn)?;
                "tbf_fq_codel"
            }
            Err((_, msg)) if probe == 0 => {
                // Unknown kernel error on first CAKE probe: try TBF + fq_codel fallback cleanly.
                CAKE_PROBE_STATE.store(2, Ordering::Release);
                apply_tbf_fq_codel_stack(ifindex, rate_bps, burst_bytes, limit_bytes, ecn)
                    .map_err(|tbf_err| format!("cake failed ({msg}); tbf fallback failed: {tbf_err}"))?;
                "tbf_fq_codel"
            }
            Err((_, msg)) => return Err(format!("cake qdisc update failed on {iface}: {msg}")),
        }
    } else {
        apply_tbf_fq_codel_stack(ifindex, rate_bps, burst_bytes, limit_bytes, ecn)?;
        "tbf_fq_codel"
    };

    let qdiscs = netlink::get_qdiscs(ifindex).unwrap_or_default();
    Ok(ShaperProbeReceipt {
        iface: iface.to_string(),
        ifindex,
        backend: backend.to_string(),
        applied_mbps: (rate_mbps * 10.0).round() / 10.0,
        rate_bytes_per_sec: rate_bps,
        burst_bytes,
        limit_bytes,
        qdiscs,
    })
}

fn apply_tbf_fq_codel_stack(
    ifindex: i32,
    rate_bps: u64,
    burst_bytes: u32,
    limit_bytes: u32,
    ecn: bool,
) -> Result<(), String> {
    netlink::replace_qdisc_tbf(
        ifindex,
        TBF_ROOT_HANDLE,
        TC_H_ROOT,
        rate_bps,
        burst_bytes,
        limit_bytes,
    )?;
    netlink::replace_qdisc_fq_codel(
        ifindex,
        FQ_CODEL_HANDLE,
        TBF_CHILD_PARENT,
        FQ_CODEL_TARGET_US,
        FQ_CODEL_INTERVAL_US,
        ecn,
        FQ_CODEL_QUANTUM,
    )?;
    Ok(())
}

/// Apply UL shaper once on `iface` at `rate_mbps` (probing `cake` -> `tbf` + `fq_codel`)
/// and return the live kernel qdisc receipt. Suitable for CLI / live verification drills.
pub async fn apply_shaper_once(iface: &str, rate_mbps: f64) -> Result<ShaperProbeReceipt, String> {
    let iface_owned = iface.trim().to_string();
    let cfg = load_ul_shaper_config();
    let ecn = cfg.ecn;
    tokio::task::spawn_blocking(move || apply_qdisc_blocking(&iface_owned, rate_mbps, ecn))
        .await
        .map_err(|e| format!("apply_shaper_once task panicked: {e}"))?
}

/// Detach root qdisc on `iface` via `RTM_DELQDISC`, restoring the kernel default `fq_codel`.
pub async fn detach_shaper(iface: &str) -> Result<(), String> {
    let iface_owned = iface.trim().to_string();
    validate_shaper_iface(&iface_owned)?;
    tokio::task::spawn_blocking(move || {
        let links = netlink::list_links()?;
        let Some(link) = links.into_iter().find(|l| l.name == iface_owned) else {
            return Ok(());
        };
        netlink::del_root_qdisc(link.ifindex)
    })
    .await
    .map_err(|e| format!("detach_shaper task panicked: {e}"))?
}

pub fn current_runtime() -> UlShaperRuntime {
    runtime_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn resolve_target_iface(cfg: &UlShaperConfig) -> Option<String> {
    cfg.iface
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(netlink::detect_active_rmnet_wan_live)
}

/// Pure shadow-mode shaping policy review (zero live writes, never acquires a writer).
#[allow(clippy::too_many_arguments)]
fn compute_shadow_policy_status(
    cfg: &UlShaperConfig,
    shaper_active: bool,
    applied_ul_mbps: f64,
    cap: &phy_capacity::PhyCapacitySnapshot,
    rtt_inflation_ms: Option<f64>,
    router_snap: &RouterSnapshot,
    standby_role: Option<bool>,
    pending_trial: bool,
    emergency_active: bool,
    now_ms: u64,
    action_id: u64,
) -> ShadowPolicyStatus {
    let (_, paths) = super::assurance_paths();
    let generation = paths[0].1;
    let has_preexisting_shaper = cfg.mode != "off" && shaper_active;
    let baseline_mbps = if applied_ul_mbps > 0.0 && applied_ul_mbps.is_finite() {
        applied_ul_mbps
    } else if has_preexisting_shaper && cfg.static_ul_mbps > 0.0 && cfg.static_ul_mbps.is_finite() {
        cfg.static_ul_mbps
    } else {
        0.0
    };
    let baseline_tenths = (baseline_mbps * 10.0).round().clamp(0.0, u32::MAX as f64) as u32;
    let congestion_seen = (!cap.pre_congestion_signal.is_empty() && cap.pre_congestion_signal != "none")
        || rtt_inflation_ms.is_some_and(|inf| inf > cfg.rtt_inflation_ms);
    let proposed_tenths = if has_preexisting_shaper && congestion_seen && baseline_tenths > 10 {
        ((u64::from(baseline_tenths) * 9) / 10).max(1) as u32
    } else {
        baseline_tenths
    };

    let owner = match router_snap.shaping_owner {
        RouterShapingOwner::Router => ShapingOwner::Router,
        RouterShapingOwner::None if has_preexisting_shaper => ShapingOwner::Modem,
        RouterShapingOwner::None => ShapingOwner::None,
        RouterShapingOwner::Unknown => ShapingOwner::Unknown,
    };

    let queue_evidence_age_ms = if cap.updated_at_ms > 0 && now_ms >= cap.updated_at_ms {
        Some(now_ms - cap.updated_at_ms)
    } else {
        None
    };

    let eval_baseline = if has_preexisting_shaper { baseline_tenths } else { 100 };
    let eval_proposed = if has_preexisting_shaper { proposed_tenths } else { 100 };

    let proposal = PolicyProposal {
        action_id,
        policy_revision: SHADOW_POLICY_REVISION,
        current_policy_revision: SHADOW_POLICY_REVISION,
        proposed_mode: if has_preexisting_shaper && congestion_seen {
            PolicyMode::Recommend
        } else {
            PolicyMode::Observe
        },
        generation,
        current_generation: generation,
        issued_ms: now_ms,
        expires_ms: now_ms.saturating_add(SHADOW_PROPOSAL_TTL_MS),
        now_ms,
        baseline_ul_mbps_tenths: eval_baseline,
        proposed_ul_mbps_tenths: eval_proposed,
        has_preexisting_shaper,
        has_restoration_rate: baseline_tenths > 0,
        owner,
        owner_consent: cfg.mode != "off",
        standby_role,
        pending_trial,
        emergency_active,
        router_ownership_proven: router_snap.router_ownership_proven,
        queue_evidence_age_ms,
        queue_evidence_ttl_ms: SHADOW_QUEUE_EVIDENCE_TTL_MS,
        trials_today: 0,
        last_trial_ended_ms: None,
    };
    let decision: PolicyDecision = evaluate_shaping_policy(&proposal);
    let report_reduction = if has_preexisting_shaper { decision.reduction_permille } else { 0 };
    ShadowPolicyStatus {
        action_id: decision.action_id,
        effective_mode: decision.effective_mode.as_str().to_string(),
        allowed_to_write: false, // 7.0 shadow mode never dispatches live shaper writes
        would_recommend: decision.would_recommend,
        policy_revision: decision.policy_revision,
        expires_in_ms: decision.expires_in_ms,
        owner: decision.owner.as_str().to_string(),
        router_ownership_proven: router_snap.router_ownership_proven,
        denial: decision.denial.map(|d| d.as_str().to_string()),
        reduction_permille: report_reduction,
        baseline_ul_mbps: if has_preexisting_shaper { f64::from(baseline_tenths) / 10.0 } else { 0.0 },
        proposed_ul_mbps: if has_preexisting_shaper { f64::from(proposed_tenths) / 10.0 } else { 0.0 },
    }
}

/// Evaluate shadow policy against current `AppState` (zero writes, zero AT commands).
pub async fn evaluate_shadow_policy_for_state(app: &AppState) -> ShadowPolicyStatus {
    let cfg = load_ul_shaper_config();
    let rt = current_runtime();
    let cap = phy_capacity::current_phy_capacity(app).await;
    let rtt_inf = estimate_rtt_inflation_ms(app).await;
    super::evidence::sync_router_reporter_token(|id| app.tokens.is_active(id));
    let router_snap = super::evidence::router_snapshot();
    let standby_role = crate::obs::failover::known_standby_role();
    let pending_trial = crate::revert::is_pending(app) || app.coordinator.restore_pending();
    let emergency_active = crate::obs::failover::is_active();
    let now_ms = mono_ms();
    let action_id = rt.shadow_policy.action_id.wrapping_add(1).max(1);
    compute_shadow_policy_status(
        &cfg,
        rt.active,
        rt.applied_ul_mbps,
        &cap,
        rtt_inf,
        &router_snap,
        standby_role,
        pending_trial,
        emergency_active,
        now_ms,
        action_id,
    )
}

/// Reconcile a single pass of the UL shaper against `cfg` and current `AppState`.
pub async fn reconcile_once(app: &AppState, cfg: &UlShaperConfig) {
    let prev = current_runtime();
    super::evidence::sync_router_reporter_token(|id| app.tokens.is_active(id));
    let router_snap = super::evidence::router_snapshot();
    let standby_role = crate::obs::failover::known_standby_role();
    let pending_trial = crate::revert::is_pending(app) || app.coordinator.restore_pending();
    let emergency_active = crate::obs::failover::is_active();

    if cfg.mode == "off" {
        if let Some(prev_if) = prev.iface.as_deref()
            && prev.active
        {
            let _ = detach_shaper(prev_if).await;
        }
        let cap = phy_capacity::current_phy_capacity(app).await;
        let rtt_inf = estimate_rtt_inflation_ms(app).await;
        let now_ms = mono_ms();
        let shadow_policy = compute_shadow_policy_status(
            cfg,
            false,
            0.0,
            &cap,
            rtt_inf,
            &router_snap,
            standby_role,
            pending_trial,
            emergency_active,
            now_ms,
            prev.shadow_policy.action_id.wrapping_add(1).max(1),
        );
        let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
        *rt = UlShaperRuntime {
            active: false,
            iface: None,
            backend: "none".into(),
            updated_at_ms: now_ms,
            shadow_policy,
            ..Default::default()
        };
        return;
    }

    let Some(iface) = resolve_target_iface(cfg) else {
        let cap = phy_capacity::current_phy_capacity(app).await;
        let rtt_inf = estimate_rtt_inflation_ms(app).await;
        let now_ms = mono_ms();
        let shadow_policy = compute_shadow_policy_status(
            cfg,
            false,
            0.0,
            &cap,
            rtt_inf,
            &router_snap,
            standby_role,
            pending_trial,
            emergency_active,
            now_ms,
            prev.shadow_policy.action_id.wrapping_add(1).max(1),
        );
        let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
        rt.active = false;
        rt.backend = "none".into();
        rt.updated_at_ms = now_ms;
        rt.last_error = Some("no active cellular WAN interface detected".into());
        rt.shadow_policy = shadow_policy;
        return;
    };

    // If interface changed, detach old interface cleanly first.
    if let Some(prev_if) = prev.iface.as_deref()
        && prev.active
        && prev_if != iface
    {
        let _ = detach_shaper(prev_if).await;
    }

    let cap = phy_capacity::current_phy_capacity(app).await;
    let rtt_inf = estimate_rtt_inflation_ms(app).await;
    let (target_mbps, backed_off) = compute_target_ul_mbps(
        cfg,
        cap.ul_phy_ceiling_mbps,
        &cap.pre_congestion_signal,
        rtt_inf,
    );

    let iface_changed = prev.iface.as_deref() != Some(iface.as_str());
    let need_apply = !prev.active
        || iface_changed
        || (prev.applied_ecn != cfg.ecn && prev.backend != "cake")
        || should_push_rate_update(prev.applied_ul_mbps, target_mbps);

    if need_apply {
        let ecn = cfg.ecn;
        let iface_c = iface.clone();
        match tokio::task::spawn_blocking(move || apply_qdisc_blocking(&iface_c, target_mbps, ecn))
            .await
        {
            Ok(Ok(receipt)) => {
                let now_ms = mono_ms();
                let shadow_policy = compute_shadow_policy_status(
                    cfg,
                    true,
                    receipt.applied_mbps,
                    &cap,
                    rtt_inf,
                    &router_snap,
                    standby_role,
                    pending_trial,
                    emergency_active,
                    now_ms,
                    prev.shadow_policy.action_id.wrapping_add(1).max(1),
                );
                let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                *rt = UlShaperRuntime {
                    active: true,
                    iface: Some(receipt.iface),
                    backend: receipt.backend,
                    target_ul_mbps: target_mbps,
                    applied_ul_mbps: receipt.applied_mbps,
                    last_phy_ceiling_mbps: cap.ul_phy_ceiling_mbps,
                    last_pre_congestion_signal: cap.pre_congestion_signal,
                    last_rtt_inflation_ms: rtt_inf,
                    backed_off,
                    updated_at_ms: now_ms,
                    last_error: None,
                    applied_ecn: ecn,
                    qdiscs: receipt.qdiscs,
                    shadow_policy,
                };
            }
            Ok(Err(e)) => {
                let now_ms = mono_ms();
                let shadow_policy = compute_shadow_policy_status(
                    cfg,
                    false,
                    0.0,
                    &cap,
                    rtt_inf,
                    &router_snap,
                    standby_role,
                    pending_trial,
                    emergency_active,
                    now_ms,
                    prev.shadow_policy.action_id.wrapping_add(1).max(1),
                );
                let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                rt.active = false;
                rt.iface = Some(iface);
                rt.target_ul_mbps = target_mbps;
                rt.last_phy_ceiling_mbps = cap.ul_phy_ceiling_mbps;
                rt.last_pre_congestion_signal = cap.pre_congestion_signal;
                rt.last_rtt_inflation_ms = rtt_inf;
                rt.backed_off = backed_off;
                rt.updated_at_ms = now_ms;
                rt.last_error = Some(e);
                rt.shadow_policy = shadow_policy;
            }
            Err(e) => {
                let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                rt.last_error = Some(format!("shaper task panic: {e}"));
                rt.updated_at_ms = mono_ms();
            }
        }
    } else {
        let now_ms = mono_ms();
        let shadow_policy = compute_shadow_policy_status(
            cfg,
            true,
            prev.applied_ul_mbps,
            &cap,
            rtt_inf,
            &router_snap,
            standby_role,
            pending_trial,
            emergency_active,
            now_ms,
            prev.shadow_policy.action_id.wrapping_add(1).max(1),
        );
        let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
        rt.target_ul_mbps = target_mbps;
        rt.last_phy_ceiling_mbps = cap.ul_phy_ceiling_mbps;
        rt.last_pre_congestion_signal = cap.pre_congestion_signal;
        rt.last_rtt_inflation_ms = rtt_inf;
        rt.backed_off = backed_off;
        rt.updated_at_ms = now_ms;
        rt.shadow_policy = shadow_policy;
    }
}

/// Spawn the `250 ms` background adaptive UL shaper control loop.
/// Idles cleanly when `mode == "off"`, and wakes immediately on config updates.
pub fn spawn_ul_shaper_loop(app: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let wake = wake_handle();
        loop {
            let cfg = load_ul_shaper_config();
            reconcile_once(&app, &cfg).await;
            let sleep_dur = match cfg.mode.as_str() {
                "phy_coupled" => CONTROL_LOOP_INTERVAL,
                "static" => Duration::from_secs(5),
                _ => Duration::from_secs(30),
            };
            tokio::select! {
                () = tokio::time::sleep(sleep_dur) => {}
                () = wake.notified() => {}
            }
        }
    })
}

// ── HTTP routes (`/api/v1/dataplane/shaper`) ─────────────────────────────────

pub fn routes() -> Router<HttpCtx> {
    Router::new().route("/api/v1/dataplane/shaper", get(get_shaper).put(put_shaper))
}

pub async fn get_shaper(State(ctx): State<HttpCtx>) -> Response {
    let cfg = load_ul_shaper_config();
    let mut rt = current_runtime();
    if let Some(ref iface) = rt.iface {
        let iface_c = iface.clone();
        if let Ok(Ok(qdiscs)) = tokio::task::spawn_blocking(move || {
            resolve_ifindex(&iface_c).and_then(netlink::get_qdiscs)
        })
        .await
        {
            rt.qdiscs = qdiscs;
        }
    }
    rt.shadow_policy = evaluate_shadow_policy_for_state(&ctx.app).await;
    ok(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "runtime": rt,
    }))
}

pub async fn put_shaper(
    State(ctx): State<HttpCtx>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let cfg: UlShaperConfig = match crate::admin::whole_config::<UlShaperConfig, _>(&body, &[]) {
        Ok(c) => c,
        Err(e) => return bad(e),
    };
    if let Err(e) = validate_ul_shaper_config(&cfg) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    if let Err(e) = save_ul_shaper_config(&cfg) {
        return server(e);
    }
    reconcile_once(&ctx.app, &cfg).await;
    wake_handle().notify_one();
    audit(
        &ctx,
        format!(
            "ul_shaper: updated (mode={}, static={} Mbps, range={}..={} Mbps, ecn={})",
            cfg.mode, cfg.static_ul_mbps, cfg.min_ul_mbps, cfg.max_ul_mbps, cfg.ecn
        ),
    );
    ok(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "runtime": current_runtime(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_opt_in_off_and_validates_bounds() {
        let cfg = UlShaperConfig::default();
        assert_eq!(cfg.mode, "off");
        assert!(cfg.iface.is_none());
        assert_eq!(cfg.static_ul_mbps, 50.0);
        assert_eq!(cfg.min_ul_mbps, 5.0);
        assert_eq!(cfg.max_ul_mbps, 150.0);
        assert_eq!(cfg.headroom_factor, 0.85);
        assert_eq!(cfg.rtt_inflation_ms, 18.0);
        assert!(cfg.ecn);
        assert!(validate_ul_shaper_config(&cfg).is_ok());

        let mut bad = cfg.clone();
        bad.mode = "bogus".into();
        assert!(validate_ul_shaper_config(&bad).is_err());

        let mut bad_iface = cfg.clone();
        bad_iface.iface = Some("br-lan".into());
        assert!(validate_ul_shaper_config(&bad_iface).is_err());

        let mut bad_range = cfg.clone();
        bad_range.min_ul_mbps = 100.0;
        bad_range.max_ul_mbps = 50.0;
        assert!(validate_ul_shaper_config(&bad_range).is_err());
    }

    #[test]
    fn phy_coupled_controller_clamps_and_backs_off_on_precongestion_or_rtt() {
        let cfg = UlShaperConfig {
            mode: "phy_coupled".into(),
            min_ul_mbps: 5.0,
            max_ul_mbps: 150.0,
            headroom_factor: 0.85,
            rtt_inflation_ms: 18.0,
            ..Default::default()
        };

        // Nominal: 100 Mbps PHY * 0.85 = 85.0 Mbps
        assert_eq!(compute_target_ul_mbps(&cfg, 100.0, "none", Some(5.0)), (85.0, false));
        // Pre-congestion backoff: 85.0 * 0.82 = 69.7 Mbps
        assert_eq!(
            compute_target_ul_mbps(&cfg, 100.0, "ul_power_limited", Some(5.0)),
            (69.7, true)
        );
        // Active RTT inflation > 18 ms triggers 0.82x backoff even when PHY signal is "none"
        assert_eq!(compute_target_ul_mbps(&cfg, 100.0, "none", Some(25.0)), (69.7, true));
        // Upper clamp to max_ul_mbps
        assert_eq!(compute_target_ul_mbps(&cfg, 300.0, "none", None), (150.0, false));
        // A fixed limit is not cut to the limits of the other mode.
        let fixed = UlShaperConfig { mode: "static".into(), static_ul_mbps: 400.0, ..cfg.clone() };
        assert_eq!(compute_target_ul_mbps(&fixed, 100.0, "none", None), (400.0, false));
        // Lower clamp to min_ul_mbps even after backoff
        assert_eq!(
            compute_target_ul_mbps(&cfg, 4.0, "sinr_collapse", Some(50.0)),
            (5.0, true)
        );

        // Burst/limit math
        let bps = mbps_to_bytes_per_sec(100.0);
        assert_eq!(bps, 12_500_000);
        let (burst, limit) = compute_tbf_burst_limit(bps);
        assert_eq!(burst, 50_000);
        assert_eq!(limit, 100_000);
        let (burst_low, limit_low) = compute_tbf_burst_limit(mbps_to_bytes_per_sec(5.0));
        assert_eq!(burst_low, 16_384);
        assert_eq!(limit_low, 65_536);
    }

    #[test]
    fn v7_07_shadow_policy_evaluates_without_writes_and_blocks_router_or_active_role() {
        let cfg = UlShaperConfig {
            mode: "phy_coupled".into(),
            static_ul_mbps: 50.0,
            ..Default::default()
        };
        let cap = phy_capacity::PhyCapacitySnapshot {
            updated_at_ms: 10_000,
            pre_congestion_signal: "ul_power_limited".into(),
            ..Default::default()
        };
        let gen_id = cellcore_model::Generation {
            boot_epoch: 1,
            sim: 1,
            bearer: 1,
            mode: 1,
        };
        let fv = super::super::evidence::RouterFamilyView {
            generation: gen_id,
            last_sequence: 1,
            verdict: cellcore_model::Verdict::Verified,
            age_ms: Some(100),
            ttl_ms: Some(60_000),
            expires_in_ms: Some(59_900),
            owner: RouterShapingOwner::None,
            unverified_reason: "router_pass",
        };
        let router_none = RouterSnapshot {
            native: true,
            shaping_owner: RouterShapingOwner::None,
            router_ownership_proven: true,
            reporter_bound: true,
            v4: fv,
            v6: fv,
        };

        // Standby + modem sole ownership + fresh queue evidence -> shadow Recommend (never writes!)
        let rec = compute_shadow_policy_status(
            &cfg,
            true,
            50.0,
            &cap,
            Some(5.0),
            &router_none,
            Some(true),
            false,
            false,
            12_000,
            42,
        );
        assert_eq!(rec.effective_mode, "recommend");
        assert!(!rec.allowed_to_write);
        assert!(rec.would_recommend);
        assert_eq!(rec.denial, None);
        assert_eq!(rec.reduction_permille, 100);
        assert_eq!(rec.owner, "modem");

        // Router owns shaping -> denied NoSoleOwnership
        let mut router_owns = router_none;
        router_owns.shaping_owner = RouterShapingOwner::Router;
        let denied_owner = compute_shadow_policy_status(
            &cfg,
            true,
            50.0,
            &cap,
            Some(5.0),
            &router_owns,
            Some(true),
            false,
            false,
            12_000,
            43,
        );
        assert_eq!(denied_owner.effective_mode, "observe");
        assert!(!denied_owner.allowed_to_write);
        assert!(!denied_owner.would_recommend);
        assert_eq!(denied_owner.denial.as_deref(), Some("no_sole_ownership"));

        // Active failover -> denied ActiveProductionRole
        let denied_role = compute_shadow_policy_status(
            &cfg,
            true,
            50.0,
            &cap,
            Some(5.0),
            &router_none,
            Some(false),
            false,
            false,
            12_000,
            44,
        );
        assert_eq!(denied_role.denial.as_deref(), Some("active_production_role"));
        assert!(!denied_role.allowed_to_write);

        // Pending radio trial -> denied PendingTrial
        let denied_trial = compute_shadow_policy_status(
            &cfg,
            true,
            50.0,
            &cap,
            Some(5.0),
            &router_none,
            Some(true),
            true,
            false,
            12_000,
            45,
        );
        assert_eq!(denied_trial.denial.as_deref(), Some("pending_trial"));

        // Off-mode shaper never synthesizes a phantom reduction from unused staticUlMbps defaults.
        let off_cfg = UlShaperConfig::default();
        let off = compute_shadow_policy_status(
            &off_cfg,
            false,
            0.0,
            &cap,
            Some(30.0),
            &router_owns,
            Some(true),
            false,
            false,
            12_000,
            46,
        );
        assert_eq!(off.effective_mode, "observe");
        assert!(!off.allowed_to_write);
        assert!(!off.would_recommend);
        assert_eq!(off.denial.as_deref(), Some("no_preexisting_shaper"));
        assert_eq!(off.reduction_permille, 0);
        assert_eq!(off.baseline_ul_mbps, 0.0);
        assert_eq!(off.proposed_ul_mbps, 0.0);
        assert_eq!(off.owner, "router");
        assert!(off.router_ownership_proven);
    }
}
