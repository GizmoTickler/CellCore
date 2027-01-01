//! Pure `#![no_std]` shadow shaping policy & inert trial harness (`V7-07`).
//!
//! Safety invariants:
//! - Default mode is `PolicyMode::Observe`; `PolicyMode::Recommend` is shadow-only
//!   (zero writes); `PolicyMode::Autonomous` is permanently disabled in 7.0.
//! - `PolicyMode::Assist` requires explicit owner consent, sole local ownership,
//!   known standby role, durable working baseline, preexisting shaper, fresh
//!   scoped queue evidence, valid policy revision, Route10 ownership proof, and
//!   strict trial limits (`<= 10%` reduction, 30 min cooldown, 3 trials/day).
//! - Never infers write authority from incident diagnosis or replay alone.

use crate::Generation;

/// Maximum local uplink shaping reduction allowed per trial: 10.0% (1000 bps = 100.0%).
pub const MAX_REDUCTION_PERMILLE: u16 = 100;
/// Minimum cooldown between trial end and next trial start: 30 minutes.
pub const TRIAL_COOLDOWN_MS: u64 = 30 * 60 * 1_000;
/// Maximum assisted trials per accounting day.
pub const MAX_TRIALS_PER_DAY: u8 = 3;
/// Minimum p95 loaded latency improvement required to retain a trial: 20%.
pub const MIN_LATENCY_GAIN_PCT: u32 = 20;
/// Maximum goodput loss tolerated in a paired window comparison: 10%.
pub const MAX_GOODPUT_LOSS_PCT: u32 = 10;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PolicyMode {
    #[default]
    Observe,
    Recommend,
    Assist,
    Autonomous,
}

impl PolicyMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Recommend => "recommend",
            Self::Assist => "assist",
            Self::Autonomous => "autonomous",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShapingOwner {
    None,
    Modem,
    Router,
    Shared,
    #[default]
    Unknown,
}

impl ShapingOwner {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Modem => "modem",
            Self::Router => "router",
            Self::Shared => "shared",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyDenial {
    AutonomousDisabled,
    StalePolicyRevision,
    PendingTrial,
    EmergencyWorkActive,
    ActiveProductionRole,
    UnknownRole,
    StaleGeneration,
    Expired,
    NoPreexistingShaper,
    NoWorkingBaseline,
    UnknownOwnership,
    NoSoleOwnership,
    MissingConsent,
    MissingQueueEvidence,
    StaleQueueEvidence,
    ExcessReduction,
    CooldownActive,
    DailyLimitReached,
    MissingRouterOwnershipProof,
    DuplicateProposal,
    NoComparableDemand,
    ReachabilityLost,
    InsufficientLatencyGain,
    ExcessGoodputLoss,
}

impl PolicyDenial {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutonomousDisabled => "autonomous_disabled",
            Self::StalePolicyRevision => "stale_policy_revision",
            Self::PendingTrial => "pending_trial",
            Self::EmergencyWorkActive => "emergency_work_active",
            Self::ActiveProductionRole => "active_production_role",
            Self::UnknownRole => "unknown_role",
            Self::StaleGeneration => "stale_generation",
            Self::Expired => "expired",
            Self::NoPreexistingShaper => "no_preexisting_shaper",
            Self::NoWorkingBaseline => "no_working_baseline",
            Self::UnknownOwnership => "unknown_ownership",
            Self::NoSoleOwnership => "no_sole_ownership",
            Self::MissingConsent => "missing_consent",
            Self::MissingQueueEvidence => "missing_queue_evidence",
            Self::StaleQueueEvidence => "stale_queue_evidence",
            Self::ExcessReduction => "excess_reduction",
            Self::CooldownActive => "cooldown_active",
            Self::DailyLimitReached => "daily_limit_reached",
            Self::MissingRouterOwnershipProof => "missing_router_ownership_proof",
            Self::DuplicateProposal => "duplicate_proposal",
            Self::NoComparableDemand => "no_comparable_demand",
            Self::ReachabilityLost => "reachability_lost",
            Self::InsufficientLatencyGain => "insufficient_latency_gain",
            Self::ExcessGoodputLoss => "excess_goodput_loss",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyProposal {
    pub action_id: u64,
    pub policy_revision: u32,
    pub current_policy_revision: u32,
    pub proposed_mode: PolicyMode,
    pub generation: Generation,
    pub current_generation: Generation,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub now_ms: u64,
    /// Current uplink rate baseline in tenths of Mbps (e.g. `500` = `50.0` Mbps).
    pub baseline_ul_mbps_tenths: u32,
    /// Proposed uplink rate in tenths of Mbps (e.g. `450` = `45.0` Mbps).
    pub proposed_ul_mbps_tenths: u32,
    pub has_preexisting_shaper: bool,
    pub has_restoration_rate: bool,
    pub owner: ShapingOwner,
    pub owner_consent: bool,
    /// `Some(true)` = known standby, `Some(false)` = active production, `None` = unknown.
    pub standby_role: Option<bool>,
    pub pending_trial: bool,
    pub emergency_active: bool,
    pub router_ownership_proven: bool,
    pub queue_evidence_age_ms: Option<u64>,
    pub queue_evidence_ttl_ms: u64,
    pub trials_today: u8,
    pub last_trial_ended_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyDecision {
    pub action_id: u64,
    pub effective_mode: PolicyMode,
    pub allowed_to_write: bool,
    pub would_recommend: bool,
    pub policy_revision: u32,
    pub expires_in_ms: u64,
    pub owner: ShapingOwner,
    pub denial: Option<PolicyDenial>,
    pub reduction_permille: u16,
}

fn reduction_permille(baseline: u32, proposed: u32) -> Option<u16> {
    if baseline == 0 || proposed == 0 || proposed > baseline {
        return None;
    }
    let delta = u64::from(baseline - proposed);
    let permille = delta.saturating_mul(1_000).div_ceil(u64::from(baseline));
    u16::try_from(permille).ok()
}

/// Evaluate a shaping policy proposal purely without side effects or live writers.
pub fn evaluate_shaping_policy(p: &PolicyProposal) -> PolicyDecision {
    let expires_in_ms = if p.now_ms >= p.issued_ms && p.now_ms < p.expires_ms {
        p.expires_ms - p.now_ms
    } else {
        0
    };
    let red = reduction_permille(p.baseline_ul_mbps_tenths, p.proposed_ul_mbps_tenths)
        .unwrap_or(u16::MAX);

    let deny = |denial: PolicyDenial| PolicyDecision {
        action_id: p.action_id,
        effective_mode: PolicyMode::Observe,
        allowed_to_write: false,
        would_recommend: false,
        policy_revision: p.policy_revision,
        expires_in_ms,
        owner: p.owner,
        denial: Some(denial),
        reduction_permille: red,
    };

    if p.proposed_mode == PolicyMode::Autonomous {
        return deny(PolicyDenial::AutonomousDisabled);
    }
    if p.policy_revision == 0 || p.policy_revision != p.current_policy_revision {
        return deny(PolicyDenial::StalePolicyRevision);
    }
    if p.now_ms < p.issued_ms || p.now_ms >= p.expires_ms {
        return deny(PolicyDenial::Expired);
    }
    if p.pending_trial {
        return deny(PolicyDenial::PendingTrial);
    }
    if p.emergency_active {
        return deny(PolicyDenial::EmergencyWorkActive);
    }
    match p.standby_role {
        Some(true) => {}
        Some(false) => return deny(PolicyDenial::ActiveProductionRole),
        None => return deny(PolicyDenial::UnknownRole),
    }
    if p.generation != p.current_generation {
        return deny(PolicyDenial::StaleGeneration);
    }
    if !p.has_preexisting_shaper {
        return deny(PolicyDenial::NoPreexistingShaper);
    }
    if !p.has_restoration_rate || p.baseline_ul_mbps_tenths == 0 {
        return deny(PolicyDenial::NoWorkingBaseline);
    }
    match p.owner {
        ShapingOwner::Modem => {}
        ShapingOwner::Unknown => return deny(PolicyDenial::UnknownOwnership),
        ShapingOwner::None | ShapingOwner::Router | ShapingOwner::Shared => {
            return deny(PolicyDenial::NoSoleOwnership);
        }
    }
    if !p.owner_consent {
        return deny(PolicyDenial::MissingConsent);
    }
    let Some(ev_age) = p.queue_evidence_age_ms else {
        return deny(PolicyDenial::MissingQueueEvidence);
    };
    if p.queue_evidence_ttl_ms == 0 || ev_age >= p.queue_evidence_ttl_ms {
        return deny(PolicyDenial::StaleQueueEvidence);
    }
    if red == u16::MAX || red > MAX_REDUCTION_PERMILLE {
        return deny(PolicyDenial::ExcessReduction);
    }
    if let Some(ended) = p.last_trial_ended_ms
        && p.now_ms.saturating_sub(ended) < TRIAL_COOLDOWN_MS
    {
        return deny(PolicyDenial::CooldownActive);
    }
    if p.trials_today >= MAX_TRIALS_PER_DAY {
        return deny(PolicyDenial::DailyLimitReached);
    }

    match p.proposed_mode {
        PolicyMode::Observe => PolicyDecision {
            action_id: p.action_id,
            effective_mode: PolicyMode::Observe,
            allowed_to_write: false,
            would_recommend: false,
            policy_revision: p.policy_revision,
            expires_in_ms,
            owner: p.owner,
            denial: None,
            reduction_permille: red,
        },
        PolicyMode::Recommend => PolicyDecision {
            action_id: p.action_id,
            effective_mode: PolicyMode::Recommend,
            allowed_to_write: false,
            would_recommend: true,
            policy_revision: p.policy_revision,
            expires_in_ms,
            owner: p.owner,
            denial: None,
            reduction_permille: red,
        },
        PolicyMode::Assist => {
            if !p.router_ownership_proven {
                return deny(PolicyDenial::MissingRouterOwnershipProof);
            }
            PolicyDecision {
                action_id: p.action_id,
                effective_mode: PolicyMode::Assist,
                allowed_to_write: true,
                would_recommend: true,
                policy_revision: p.policy_revision,
                expires_in_ms,
                owner: p.owner,
                denial: None,
                reduction_permille: red,
            }
        }
        PolicyMode::Autonomous => deny(PolicyDenial::AutonomousDisabled),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairedComparison {
    pub baseline_p95_ms: u32,
    pub trial_p95_ms: u32,
    pub baseline_goodput_kbps: u32,
    pub trial_goodput_kbps: u32,
    pub reachability_lost: bool,
    pub comparable_demand: bool,
}

/// Evaluate paired demand-comparable windows for trial retention.
/// Requires `>= 20%` p95 loaded latency gain, `<= 10%` goodput loss, and zero reachability loss.
pub fn evaluate_paired_window(cmp: &PairedComparison) -> Result<(), PolicyDenial> {
    if !cmp.comparable_demand {
        return Err(PolicyDenial::NoComparableDemand);
    }
    if cmp.reachability_lost {
        return Err(PolicyDenial::ReachabilityLost);
    }
    if cmp.baseline_p95_ms == 0
        || u64::from(cmp.trial_p95_ms).saturating_mul(100)
            > u64::from(cmp.baseline_p95_ms).saturating_mul(u64::from(100 - MIN_LATENCY_GAIN_PCT))
    {
        return Err(PolicyDenial::InsufficientLatencyGain);
    }
    if cmp.baseline_goodput_kbps == 0
        || u64::from(cmp.trial_goodput_kbps).saturating_mul(100)
            < u64::from(cmp.baseline_goodput_kbps)
                .saturating_mul(u64::from(100 - MAX_GOODPUT_LOSS_PCT))
    {
        return Err(PolicyDenial::ExcessGoodputLoss);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurableBaseline {
    pub action_id: u64,
    pub generation: Generation,
    pub baseline_ul_mbps_tenths: u32,
    pub trial_ul_mbps_tenths: u32,
    pub expires_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestorationReason {
    RoleLost,
    OwnershipLost,
    GenerationChanged,
    EmergencyPreempted,
    Expired,
    Cancelled,
    CrashRecovered,
    Regression(PolicyDenial),
    EvaluatedBenefit,
}

/// Inert in-memory trial harness using synthetic time and an inert rate sink.
/// Never writes to kernel netlink or acquires a live production writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowTrialHarness {
    pub current_ul_mbps_tenths: u32,
    pub active_baseline: Option<DurableBaseline>,
    pub last_action_id: Option<u64>,
    pub day_index: u32,
    pub trials_today: u8,
    pub last_trial_ended_ms: Option<u64>,
    pub last_restoration: Option<RestorationReason>,
}

impl ShadowTrialHarness {
    pub const fn new(baseline_ul_mbps_tenths: u32) -> Self {
        Self {
            current_ul_mbps_tenths: baseline_ul_mbps_tenths,
            active_baseline: None,
            last_action_id: None,
            day_index: 0,
            trials_today: 0,
            last_trial_ended_ms: None,
            last_restoration: None,
        }
    }

    pub fn roll_day(&mut self, day_index: u32) {
        if day_index != self.day_index {
            self.day_index = day_index;
            self.trials_today = 0;
        }
    }

    pub fn start_trial(
        &mut self,
        mut proposal: PolicyProposal,
        day_index: u32,
    ) -> Result<PolicyDecision, PolicyDenial> {
        self.roll_day(day_index);
        if self.active_baseline.is_some() {
            return Err(PolicyDenial::PendingTrial);
        }
        if self.last_action_id == Some(proposal.action_id) && proposal.action_id != 0 {
            return Err(PolicyDenial::DuplicateProposal);
        }
        proposal.trials_today = self.trials_today;
        proposal.last_trial_ended_ms = self.last_trial_ended_ms;
        let decision = evaluate_shaping_policy(&proposal);
        if let Some(denial) = decision.denial {
            return Err(denial);
        }
        if decision.effective_mode != PolicyMode::Assist || !decision.allowed_to_write {
            return Err(PolicyDenial::MissingConsent);
        }
        // Save baseline durably before updating the inert rate sink.
        self.active_baseline = Some(DurableBaseline {
            action_id: proposal.action_id,
            generation: proposal.current_generation,
            baseline_ul_mbps_tenths: proposal.baseline_ul_mbps_tenths,
            trial_ul_mbps_tenths: proposal.proposed_ul_mbps_tenths,
            expires_ms: proposal.expires_ms,
        });
        self.last_action_id = Some(proposal.action_id);
        self.trials_today = self.trials_today.saturating_add(1);
        self.current_ul_mbps_tenths = proposal.proposed_ul_mbps_tenths;
        Ok(decision)
    }

    fn restore(&mut self, now_ms: u64, reason: RestorationReason) -> Option<u32> {
        let base = self.active_baseline.take()?;
        self.current_ul_mbps_tenths = base.baseline_ul_mbps_tenths;
        self.last_trial_ended_ms = Some(now_ms);
        self.last_restoration = Some(reason);
        Some(base.baseline_ul_mbps_tenths)
    }

    pub fn tick(
        &mut self,
        now_ms: u64,
        generation: Generation,
        standby_role: Option<bool>,
        owner: ShapingOwner,
        emergency_active: bool,
    ) -> Option<RestorationReason> {
        let base = self.active_baseline?;
        let reason = if emergency_active {
            Some(RestorationReason::EmergencyPreempted)
        } else if standby_role != Some(true) {
            Some(RestorationReason::RoleLost)
        } else if owner != ShapingOwner::Modem {
            Some(RestorationReason::OwnershipLost)
        } else if generation != base.generation {
            Some(RestorationReason::GenerationChanged)
        } else if now_ms >= base.expires_ms {
            Some(RestorationReason::Expired)
        } else {
            None
        };
        if let Some(r) = reason {
            self.restore(now_ms, r);
        }
        reason
    }

    pub fn cancel(&mut self, now_ms: u64) -> Option<u32> {
        self.restore(now_ms, RestorationReason::Cancelled)
    }

    /// Simulate crash/restart with persisted baseline: restores baseline before allowing new work.
    pub fn recover_after_restart(&mut self, now_ms: u64) -> Option<u32> {
        self.restore(now_ms, RestorationReason::CrashRecovered)
    }

    pub fn finish_with_comparison(
        &mut self,
        now_ms: u64,
        cmp: &PairedComparison,
    ) -> Result<(), PolicyDenial> {
        if self.active_baseline.is_none() {
            return Err(PolicyDenial::NoWorkingBaseline);
        }
        match evaluate_paired_window(cmp) {
            Ok(()) => {
                // In 7.0 inert harness, even validated benefit restores baseline unless explicitly kept.
                self.restore(now_ms, RestorationReason::EvaluatedBenefit);
                Ok(())
            }
            Err(denial) => {
                self.restore(now_ms, RestorationReason::Regression(denial));
                Err(denial)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GEN: Generation = Generation {
        boot_epoch: 1,
        sim: 1,
        bearer: 1,
        mode: 1,
    };

    fn base_proposal() -> PolicyProposal {
        PolicyProposal {
            action_id: 1,
            policy_revision: 7,
            current_policy_revision: 7,
            proposed_mode: PolicyMode::Recommend,
            generation: GEN,
            current_generation: GEN,
            issued_ms: 1_000,
            expires_ms: 61_000,
            now_ms: 10_000,
            baseline_ul_mbps_tenths: 500,
            proposed_ul_mbps_tenths: 450, // exactly 10.0% reduction
            has_preexisting_shaper: true,
            has_restoration_rate: true,
            owner: ShapingOwner::Modem,
            owner_consent: true,
            standby_role: Some(true),
            pending_trial: false,
            emergency_active: false,
            router_ownership_proven: true,
            queue_evidence_age_ms: Some(500),
            queue_evidence_ttl_ms: 30_000,
            trials_today: 0,
            last_trial_ended_ms: None,
        }
    }

    #[test]
    fn v7_07_default_observe_shadow_recommend_and_autonomous_disabled() {
        assert_eq!(PolicyMode::default(), PolicyMode::Observe);

        let mut obs = base_proposal();
        obs.proposed_mode = PolicyMode::Observe;
        let dec_obs = evaluate_shaping_policy(&obs);
        assert_eq!(dec_obs.effective_mode, PolicyMode::Observe);
        assert!(!dec_obs.allowed_to_write);
        assert!(!dec_obs.would_recommend);
        assert_eq!(dec_obs.denial, None);

        let rec = base_proposal();
        let dec_rec = evaluate_shaping_policy(&rec);
        assert_eq!(dec_rec.effective_mode, PolicyMode::Recommend);
        assert!(!dec_rec.allowed_to_write);
        assert!(dec_rec.would_recommend);
        assert_eq!(dec_rec.denial, None);
        assert_eq!(dec_rec.reduction_permille, 100);
        assert_eq!(dec_rec.expires_in_ms, 51_000);

        let mut auto = base_proposal();
        auto.proposed_mode = PolicyMode::Autonomous;
        let dec_auto = evaluate_shaping_policy(&auto);
        assert_eq!(dec_auto.effective_mode, PolicyMode::Observe);
        assert!(!dec_auto.allowed_to_write);
        assert!(!dec_auto.would_recommend);
        assert_eq!(dec_auto.denial, Some(PolicyDenial::AutonomousDisabled));
    }

    #[test]
    fn v7_07_rejects_every_unsafe_precondition_and_requires_router_proof_for_assist() {
        let mut p = base_proposal();
        p.proposed_mode = PolicyMode::Assist;
        assert!(evaluate_shaping_policy(&p).allowed_to_write);

        // Assist without Route10 ownership proof is denied.
        let mut no_proof = p;
        no_proof.router_ownership_proven = false;
        assert_eq!(
            evaluate_shaping_policy(&no_proof).denial,
            Some(PolicyDenial::MissingRouterOwnershipProof)
        );
        // Recommend (shadow-only) still describes a proposal even before router proof if everything else is met,
        // or requires all local preconditions:
        no_proof.proposed_mode = PolicyMode::Recommend;
        assert!(!evaluate_shaping_policy(&no_proof).allowed_to_write);
        assert!(evaluate_shaping_policy(&no_proof).would_recommend);

        type ProposalMutator = fn(&mut PolicyProposal);
        let cases: &[(&str, ProposalMutator, PolicyDenial)] = &[
            ("pending_trial", |x| x.pending_trial = true, PolicyDenial::PendingTrial),
            ("emergency", |x| x.emergency_active = true, PolicyDenial::EmergencyWorkActive),
            ("active_role", |x| x.standby_role = Some(false), PolicyDenial::ActiveProductionRole),
            ("unknown_role", |x| x.standby_role = None, PolicyDenial::UnknownRole),
            ("stale_gen", |x| x.generation.bearer += 1, PolicyDenial::StaleGeneration),
            ("stale_rev", |x| x.policy_revision = 6, PolicyDenial::StalePolicyRevision),
            ("expired", |x| x.now_ms = x.expires_ms, PolicyDenial::Expired),
            ("no_shaper", |x| x.has_preexisting_shaper = false, PolicyDenial::NoPreexistingShaper),
            ("no_restore", |x| x.has_restoration_rate = false, PolicyDenial::NoWorkingBaseline),
            ("unknown_owner", |x| x.owner = ShapingOwner::Unknown, PolicyDenial::UnknownOwnership),
            ("router_owner", |x| x.owner = ShapingOwner::Router, PolicyDenial::NoSoleOwnership),
            ("shared_owner", |x| x.owner = ShapingOwner::Shared, PolicyDenial::NoSoleOwnership),
            ("no_consent", |x| x.owner_consent = false, PolicyDenial::MissingConsent),
            ("missing_q", |x| x.queue_evidence_age_ms = None, PolicyDenial::MissingQueueEvidence),
            ("stale_q", |x| x.queue_evidence_age_ms = Some(30_000), PolicyDenial::StaleQueueEvidence),
            ("excess_red", |x| x.proposed_ul_mbps_tenths = 449, PolicyDenial::ExcessReduction),
            ("daily_cap", |x| x.trials_today = 3, PolicyDenial::DailyLimitReached),
            ("cooldown", |x| {
                x.now_ms = 2_000_000;
                x.issued_ms = 1_990_000;
                x.expires_ms = 2_100_000;
                x.last_trial_ended_ms = Some(2_000_000 - (TRIAL_COOLDOWN_MS - 1));
            }, PolicyDenial::CooldownActive),
        ];

        for (label, mutate, expected) in cases {
            let mut bad = p;
            mutate(&mut bad);
            let dec = evaluate_shaping_policy(&bad);
            assert!(!dec.allowed_to_write, "{label} must not write");
            assert_eq!(dec.denial, Some(*expected), "failed case {label}");
        }
    }

    #[test]
    fn v7_07_inert_harness_restores_on_boundaries_crash_duplicate_flap_and_regression() {
        let mut h = ShadowTrialHarness::new(500);
        let mut p = base_proposal();
        p.proposed_mode = PolicyMode::Assist;

        // Start trial #1: reduces 50.0 -> 45.0 Mbps
        let dec = h.start_trial(p, 1).unwrap();
        assert_eq!(dec.effective_mode, PolicyMode::Assist);
        assert_eq!(h.current_ul_mbps_tenths, 450);

        // Role loss restores immediately.
        assert_eq!(
            h.tick(20_000, GEN, Some(false), ShapingOwner::Modem, false),
            Some(RestorationReason::RoleLost)
        );
        assert_eq!(h.current_ul_mbps_tenths, 500);

        // Duplicate proposal ID or flap during 30m cooldown is rejected.
        assert_eq!(h.start_trial(p, 1), Err(PolicyDenial::DuplicateProposal));
        p.action_id = 2;
        p.now_ms = 20_000 + TRIAL_COOLDOWN_MS - 1;
        p.issued_ms = p.now_ms;
        p.expires_ms = p.now_ms + 60_000;
        assert_eq!(h.start_trial(p, 1), Err(PolicyDenial::CooldownActive));

        // After cooldown, trial #2 fails paired window on goodput loss (>10%) and restores.
        p.now_ms = 20_000 + TRIAL_COOLDOWN_MS;
        p.issued_ms = p.now_ms;
        p.expires_ms = p.now_ms + 60_000;
        h.start_trial(p, 1).unwrap();
        assert_eq!(h.current_ul_mbps_tenths, 450);
        let bad_cmp = PairedComparison {
            baseline_p95_ms: 100,
            trial_p95_ms: 70, // 30% latency gain
            baseline_goodput_kbps: 10_000,
            trial_goodput_kbps: 8_900, // 11% goodput loss > 10%
            reachability_lost: false,
            comparable_demand: true,
        };
        assert_eq!(
            h.finish_with_comparison(p.now_ms + 10_000, &bad_cmp),
            Err(PolicyDenial::ExcessGoodputLoss)
        );
        assert_eq!(h.current_ul_mbps_tenths, 500);

        // Trial #3 crashes and recovers baseline on restart.
        p.action_id = 3;
        p.now_ms += 10_000 + TRIAL_COOLDOWN_MS;
        p.issued_ms = p.now_ms;
        p.expires_ms = p.now_ms + 60_000;
        h.start_trial(p, 1).unwrap();
        assert_eq!(h.recover_after_restart(p.now_ms + 5_000), Some(500));
        assert_eq!(h.current_ul_mbps_tenths, 500);

        // 4th trial on same day blocked by 3/day cap even after cooldown.
        p.action_id = 4;
        p.now_ms += 5_000 + TRIAL_COOLDOWN_MS;
        p.issued_ms = p.now_ms;
        p.expires_ms = p.now_ms + 60_000;
        assert_eq!(h.start_trial(p, 1), Err(PolicyDenial::DailyLimitReached));

        // Next day resets daily cap; paired comparison requires >= 20% p95 gain & zero reachability loss.
        h.start_trial(p, 2).unwrap();
        assert_eq!(
            h.finish_with_comparison(
                p.now_ms + 5_000,
                &PairedComparison {
                    baseline_p95_ms: 100,
                    trial_p95_ms: 81, // only 19% gain
                    baseline_goodput_kbps: 10_000,
                    trial_goodput_kbps: 9_500,
                    reachability_lost: false,
                    comparable_demand: true,
                }
            ),
            Err(PolicyDenial::InsufficientLatencyGain)
        );
        assert_eq!(h.current_ul_mbps_tenths, 500);
    }
}
