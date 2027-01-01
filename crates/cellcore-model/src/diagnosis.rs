//! Pure `#![no_std]` versioned cause-ranking & uncertainty explanation model.
//!
//! Enforces strict evidence boundaries:
//! - Untyped contextual IDs (`SignalKind::ContextualEvent`), expired signals,
//!   single uncorroborated signals, or contradictory evidence abstain with
//!   `CauseCode::Unknown` and an empty ranked list.
//! - DNS-only failure with working IP sets `veto_cfun_at_open = true`.
//! - Missing downstream evidence never triggers `CauseCode::DownstreamPath`.
//! - At most 3 ranked candidates, at most 2 supporting signal IDs per candidate,
//!   optional contrary ID, one discriminating next check, and expiry.

pub const RULE_VERSION: u32 = 1;
pub const MAX_SIGNAL_AGE_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum CauseCode {
    NoSim = 0,
    RfDegradation = 1,
    SchedulingPressure = 2,
    Queueing = 3,
    OffloadFallback = 4,
    DownstreamPath = 5,
    Dns = 6,
    Tunnel = 7,
    Thermal = 8,
    Unknown = 9,
}

impl CauseCode {
    pub const ALL_KNOWN: [CauseCode; 9] = [
        Self::NoSim,
        Self::RfDegradation,
        Self::SchedulingPressure,
        Self::Queueing,
        Self::OffloadFallback,
        Self::DownstreamPath,
        Self::Dns,
        Self::Tunnel,
        Self::Thermal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSim => "no_sim",
            Self::RfDegradation => "rf_degradation",
            Self::SchedulingPressure => "scheduling_pressure",
            Self::Queueing => "queueing",
            Self::OffloadFallback => "offload_fallback",
            Self::DownstreamPath => "downstream_path",
            Self::Dns => "dns",
            Self::Tunnel => "tunnel",
            Self::Thermal => "thermal",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "no_sim" => Some(Self::NoSim),
            "rf_degradation" => Some(Self::RfDegradation),
            "scheduling_pressure" => Some(Self::SchedulingPressure),
            "queueing" => Some(Self::Queueing),
            "offload_fallback" => Some(Self::OffloadFallback),
            "downstream_path" => Some(Self::DownstreamPath),
            "dns" => Some(Self::Dns),
            "tunnel" => Some(Self::Tunnel),
            "thermal" => Some(Self::Thermal),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ConfidenceBand {
    Low = 0,
    Medium = 1,
    High = 2,
}

impl ConfidenceBand {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosisScope {
    Transport,
    Downstream,
    Dns,
    Tcp,
    Tls,
    Http,
}

impl DiagnosisScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transport => "transport",
            Self::Downstream => "downstream",
            Self::Dns => "dns",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Http => "http",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "transport" => Some(Self::Transport),
            "downstream" => Some(Self::Downstream),
            "dns" => Some(Self::Dns),
            "tcp" => Some(Self::Tcp),
            "tls" => Some(Self::Tls),
            "http" => Some(Self::Http),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalKind {
    SimAbsent,
    SimPresent,
    RegistrationLost,
    RegistrationOk,
    BearerDown,
    SinrCollapse,
    RsrpDegraded,
    AntennaDegraded,
    RfHealthy,
    SccDeactivated,
    MimoRankDrop,
    UlPowerLimited,
    SchedulingHealthy,
    QueueingDelay,
    WdsPktDrops,
    BufferbloatHigh,
    LatencyNormal,
    OffloadFallback,
    SoftwareFlowPath,
    OffloadActive,
    DownstreamOutage,
    RouterReportStale,
    DownstreamOk,
    GatewayTransportOk,
    GatewayTransportFail,
    DnsFail,
    DnsTimeout,
    DnsOk,
    TunnelDown,
    TunnelHandshakeStale,
    TunnelUp,
    ThermalThrottle,
    SarBackoff,
    ThermalNormal,
    /// Untyped contextual event-ring ID; never supports a specific fault cause alone.
    ContextualEvent,
}

impl SignalKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SimAbsent => "sim_absent",
            Self::SimPresent => "sim_present",
            Self::RegistrationLost => "registration_lost",
            Self::RegistrationOk => "registration_ok",
            Self::BearerDown => "bearer_down",
            Self::SinrCollapse => "sinr_collapse",
            Self::RsrpDegraded => "rsrp_degraded",
            Self::AntennaDegraded => "antenna_degraded",
            Self::RfHealthy => "rf_healthy",
            Self::SccDeactivated => "scc_deactivated",
            Self::MimoRankDrop => "mimo_rank_drop",
            Self::UlPowerLimited => "ul_power_limited",
            Self::SchedulingHealthy => "scheduling_healthy",
            Self::QueueingDelay => "queueing_delay",
            Self::WdsPktDrops => "wds_pkt_drops",
            Self::BufferbloatHigh => "bufferbloat_high",
            Self::LatencyNormal => "latency_normal",
            Self::OffloadFallback => "offload_fallback",
            Self::SoftwareFlowPath => "software_flow_path",
            Self::OffloadActive => "offload_active",
            Self::DownstreamOutage => "downstream_outage",
            Self::RouterReportStale => "router_report_stale",
            Self::DownstreamOk => "downstream_ok",
            Self::GatewayTransportOk => "gateway_transport_ok",
            Self::GatewayTransportFail => "gateway_transport_fail",
            Self::DnsFail => "dns_fail",
            Self::DnsTimeout => "dns_timeout",
            Self::DnsOk => "dns_ok",
            Self::TunnelDown => "tunnel_down",
            Self::TunnelHandshakeStale => "tunnel_handshake_stale",
            Self::TunnelUp => "tunnel_up",
            Self::ThermalThrottle => "thermal_throttle",
            Self::SarBackoff => "sar_backoff",
            Self::ThermalNormal => "thermal_normal",
            Self::ContextualEvent => "contextual_event",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sim_absent" => Some(Self::SimAbsent),
            "sim_present" => Some(Self::SimPresent),
            "registration_lost" => Some(Self::RegistrationLost),
            "registration_ok" => Some(Self::RegistrationOk),
            "bearer_down" => Some(Self::BearerDown),
            "sinr_collapse" => Some(Self::SinrCollapse),
            "rsrp_degraded" => Some(Self::RsrpDegraded),
            "antenna_degraded" => Some(Self::AntennaDegraded),
            "rf_healthy" => Some(Self::RfHealthy),
            "scc_deactivated" => Some(Self::SccDeactivated),
            "mimo_rank_drop" => Some(Self::MimoRankDrop),
            "ul_power_limited" => Some(Self::UlPowerLimited),
            "scheduling_healthy" => Some(Self::SchedulingHealthy),
            "queueing_delay" => Some(Self::QueueingDelay),
            "wds_pkt_drops" => Some(Self::WdsPktDrops),
            "bufferbloat_high" => Some(Self::BufferbloatHigh),
            "latency_normal" => Some(Self::LatencyNormal),
            "offload_fallback" => Some(Self::OffloadFallback),
            "software_flow_path" => Some(Self::SoftwareFlowPath),
            "offload_active" => Some(Self::OffloadActive),
            "downstream_outage" => Some(Self::DownstreamOutage),
            "router_report_stale" => Some(Self::RouterReportStale),
            "downstream_ok" => Some(Self::DownstreamOk),
            "gateway_transport_ok" => Some(Self::GatewayTransportOk),
            "gateway_transport_fail" => Some(Self::GatewayTransportFail),
            "dns_fail" => Some(Self::DnsFail),
            "dns_timeout" => Some(Self::DnsTimeout),
            "dns_ok" => Some(Self::DnsOk),
            "tunnel_down" => Some(Self::TunnelDown),
            "tunnel_handshake_stale" => Some(Self::TunnelHandshakeStale),
            "tunnel_up" => Some(Self::TunnelUp),
            "thermal_throttle" => Some(Self::ThermalThrottle),
            "sar_backoff" => Some(Self::SarBackoff),
            "thermal_normal" => Some(Self::ThermalNormal),
            "contextual_event" => Some(Self::ContextualEvent),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signal {
    pub id: u64,
    pub kind: SignalKind,
    pub age_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpeningSnapshot<'a> {
    pub incident_id: u64,
    pub scope: DiagnosisScope,
    pub signals: &'a [Signal],
    pub validity_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiagnosisCandidate {
    pub cause: CauseCode,
    pub confidence: ConfidenceBand,
    /// Up to two fresh supporting signal IDs (`0` means unused).
    pub supporting_ids: [u64; 2],
    pub contrary_id: Option<u64>,
    pub next_check: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiagnosisResult {
    pub rule_version: u32,
    pub primary_at_open: CauseCode,
    pub ranked_at_open: [Option<DiagnosisCandidate>; 3],
    pub veto_cfun_at_open: bool,
    pub expires_in_ms: u64,
}

impl DiagnosisResult {
    pub const fn unknown(expires_in_ms: u64) -> Self {
        Self {
            rule_version: RULE_VERSION,
            primary_at_open: CauseCode::Unknown,
            ranked_at_open: [None; 3],
            veto_cfun_at_open: false,
            expires_in_ms,
        }
    }

    pub const fn at_elapsed(&self, elapsed_ms: u64) -> Self {
        Self {
            expires_in_ms: self.expires_in_ms.saturating_sub(elapsed_ms),
            ..*self
        }
    }

    pub fn candidates(&self) -> impl Iterator<Item = &DiagnosisCandidate> {
        self.ranked_at_open.iter().flatten()
    }
}

pub const fn next_check_for(cause: CauseCode) -> &'static str {
    match cause {
        CauseCode::NoSim => "verify_sim_slot_and_qsimstat",
        CauseCode::RfDegradation => "check_serving_rsrp_sinr_and_chains",
        CauseCode::SchedulingPressure => "check_ca_rank_and_ul_headroom",
        CauseCode::Queueing => "check_wds_drops_and_loaded_latency",
        CauseCode::OffloadFallback => "check_ipa_offload_and_ioss_stats",
        CauseCode::DownstreamPath => "check_downstream_router_path_and_wan",
        CauseCode::Dns => "verify_dns_resolver_with_working_ip",
        CauseCode::Tunnel => "check_wireguard_or_warp_handshake",
        CauseCode::Thermal => "check_qmi_tmd_and_pa_temps",
        CauseCode::Unknown => "collect_typed_service_evidence",
    }
}

fn find_fresh(signals: &[Signal], kind: SignalKind) -> Option<u64> {
    signals
        .iter()
        .find(|s| s.id != 0 && s.age_ms <= MAX_SIGNAL_AGE_MS && s.kind == kind)
        .map(|s| s.id)
}

fn find_any_fresh(signals: &[Signal], kinds: &[SignalKind]) -> Option<u64> {
    signals
        .iter()
        .find(|s| s.id != 0 && s.age_ms <= MAX_SIGNAL_AGE_MS && kinds.contains(&s.kind))
        .map(|s| s.id)
}

fn find_two_distinct(
    signals: &[Signal],
    primary: &[SignalKind],
    secondary: &[SignalKind],
) -> Option<[u64; 2]> {
    let first = find_any_fresh(signals, primary)?;
    let second = signals
        .iter()
        .find(|s| {
            s.id != 0
                && s.id != first
                && s.age_ms <= MAX_SIGNAL_AGE_MS
                && secondary.contains(&s.kind)
        })
        .map(|s| s.id)?;
    Some([first, second])
}

#[derive(Clone, Copy)]
struct ScoredCandidate {
    score: u16,
    candidate: DiagnosisCandidate,
}

/// Rank up to 3 explainable fault causes from an isolated opening snapshot.
pub fn diagnose(snapshot: &OpeningSnapshot<'_>) -> DiagnosisResult {
    if snapshot.incident_id == 0 || snapshot.validity_ms == 0 {
        return DiagnosisResult::unknown(0);
    }

    let sigs = snapshot.signals;
    let gw_ok = find_fresh(sigs, SignalKind::GatewayTransportOk);
    let gw_fail = find_fresh(sigs, SignalKind::GatewayTransportFail);
    let reg_lost = find_fresh(sigs, SignalKind::RegistrationLost);
    let sim_absent = find_fresh(sigs, SignalKind::SimAbsent);

    let mut out: [Option<ScoredCandidate>; 9] = [None; 9];
    let mut n = 0usize;
    let mut push = |score: u16, cause: CauseCode, supporting_ids: [u64; 2], contrary_id: Option<u64>| {
        let confidence = if contrary_id.is_some() {
            ConfidenceBand::Medium
        } else if score >= 80 {
            ConfidenceBand::High
        } else {
            ConfidenceBand::Medium
        };
        out[n] = Some(ScoredCandidate {
            score,
            candidate: DiagnosisCandidate {
                cause,
                confidence,
                supporting_ids,
                contrary_id,
                next_check: next_check_for(cause),
            },
        });
        n += 1;
    };

    // 1. NoSim
    if find_any_fresh(
        sigs,
        &[SignalKind::SimPresent, SignalKind::RegistrationOk, SignalKind::GatewayTransportOk],
    )
    .is_none()
        && let Some(pair) = find_two_distinct(
            sigs,
            &[SignalKind::SimAbsent],
            &[
                SignalKind::RegistrationLost,
                SignalKind::BearerDown,
                SignalKind::GatewayTransportFail,
            ],
        )
    {
        push(100, CauseCode::NoSim, pair, None);
    }

    // 2. Thermal
    if find_fresh(sigs, SignalKind::ThermalNormal).is_none()
        && let Some(pair) = find_two_distinct(
            sigs,
            &[SignalKind::ThermalThrottle],
            &[
                SignalKind::SarBackoff,
                SignalKind::SccDeactivated,
                SignalKind::MimoRankDrop,
                SignalKind::UlPowerLimited,
                SignalKind::GatewayTransportFail,
            ],
        )
    {
        push(92, CauseCode::Thermal, pair, gw_ok);
    }

    // 3. RfDegradation
    if find_fresh(sigs, SignalKind::RfHealthy).is_none()
        && let Some(pair) = find_two_distinct(
            sigs,
            &[
                SignalKind::SinrCollapse,
                SignalKind::RsrpDegraded,
                SignalKind::AntennaDegraded,
            ],
            &[
                SignalKind::SinrCollapse,
                SignalKind::RsrpDegraded,
                SignalKind::AntennaDegraded,
                SignalKind::RegistrationLost,
                SignalKind::GatewayTransportFail,
            ],
        )
    {
        push(86, CauseCode::RfDegradation, pair, gw_ok);
    }

    // 4. SchedulingPressure
    if find_fresh(sigs, SignalKind::SchedulingHealthy).is_none()
        && let Some(pair) = find_two_distinct(
            sigs,
            &[
                SignalKind::SccDeactivated,
                SignalKind::MimoRankDrop,
                SignalKind::UlPowerLimited,
            ],
            &[
                SignalKind::SccDeactivated,
                SignalKind::MimoRankDrop,
                SignalKind::UlPowerLimited,
                SignalKind::GatewayTransportFail,
            ],
        )
    {
        let base = if find_fresh(sigs, SignalKind::ThermalThrottle).is_some() {
            72
        } else {
            82
        };
        push(base, CauseCode::SchedulingPressure, pair, gw_ok);
    }

    // 5. OffloadFallback
    if find_fresh(sigs, SignalKind::OffloadActive).is_none()
        && let Some(pair) = find_two_distinct(
            sigs,
            &[SignalKind::OffloadFallback],
            &[
                SignalKind::SoftwareFlowPath,
                SignalKind::QueueingDelay,
                SignalKind::BufferbloatHigh,
                SignalKind::WdsPktDrops,
            ],
        )
    {
        push(80, CauseCode::OffloadFallback, pair, gw_ok);
    }

    // 6. Queueing
    if find_fresh(sigs, SignalKind::LatencyNormal).is_none()
        && let Some(pair) = find_two_distinct(
            sigs,
            &[
                SignalKind::QueueingDelay,
                SignalKind::WdsPktDrops,
                SignalKind::BufferbloatHigh,
            ],
            &[
                SignalKind::QueueingDelay,
                SignalKind::WdsPktDrops,
                SignalKind::BufferbloatHigh,
            ],
        )
    {
        let contrary = find_fresh(sigs, SignalKind::OffloadActive).or(gw_ok);
        push(76, CauseCode::Queueing, pair, contrary);
    }

    // 7. DNS (DNS-only + working IP excludes CFUN)
    let dns_contradicted = find_fresh(sigs, SignalKind::DnsOk).is_some();
    if !dns_contradicted
        && let Some(pair) = find_two_distinct(
            sigs,
            &[SignalKind::DnsFail, SignalKind::DnsTimeout],
            &[
                SignalKind::GatewayTransportOk,
                SignalKind::DnsFail,
                SignalKind::DnsTimeout,
            ],
        )
    {
        let scope_bonus = match snapshot.scope {
            DiagnosisScope::Dns | DiagnosisScope::Http | DiagnosisScope::Tls => 94,
            _ => 78,
        };
        push(scope_bonus, CauseCode::Dns, pair, gw_fail);
    }

    // 8. DownstreamPath (missing downstream evidence or failed gateway cannot blame downstream alone)
    if find_fresh(sigs, SignalKind::DownstreamOk).is_none()
        && gw_fail.is_none()
        && let Some(pair) = find_two_distinct(
            sigs,
            &[SignalKind::DownstreamOutage],
            &[SignalKind::GatewayTransportOk, SignalKind::RouterReportStale],
        )
    {
        let scope_score = if snapshot.scope == DiagnosisScope::Downstream {
            90
        } else {
            74
        };
        push(scope_score, CauseCode::DownstreamPath, pair, None);
    }

    // 9. Tunnel
    if find_fresh(sigs, SignalKind::TunnelUp).is_none()
        && let Some(pair) = find_two_distinct(
            sigs,
            &[SignalKind::TunnelDown],
            &[SignalKind::TunnelHandshakeStale, SignalKind::GatewayTransportOk],
        )
    {
        push(84, CauseCode::Tunnel, pair, gw_fail);
    }

    if n == 0 {
        return DiagnosisResult::unknown(snapshot.validity_ms);
    }

    // Deterministic descending score, tie-breaking by `CauseCode` discriminant.
    for i in 1..n {
        let cur = out[i].unwrap();
        let mut j = i;
        while j > 0 {
            let prev = out[j - 1].unwrap();
            let better = cur.score > prev.score
                || (cur.score == prev.score && cur.candidate.cause < prev.candidate.cause);
            if !better {
                break;
            }
            out[j] = out[j - 1];
            j -= 1;
        }
        out[j] = Some(cur);
    }

    let mut ranked = [None; 3];
    for (dst, src) in ranked.iter_mut().zip(out.iter().take(n.min(3))) {
        *dst = src.map(|s| s.candidate);
    }
    let primary = ranked[0].map_or(CauseCode::Unknown, |c| c.cause);
    let dns_only_working_ip = primary == CauseCode::Dns
        && gw_ok.is_some()
        && gw_fail.is_none()
        && reg_lost.is_none()
        && sim_absent.is_none();

    DiagnosisResult {
        rule_version: RULE_VERSION,
        primary_at_open: primary,
        ranked_at_open: ranked,
        veto_cfun_at_open: dns_only_working_ip,
        expires_in_ms: snapshot.validity_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(scope: DiagnosisScope, signals: &[Signal]) -> OpeningSnapshot<'_> {
        OpeningSnapshot {
            incident_id: 1,
            scope,
            signals,
            validity_ms: 30_000,
        }
    }

    fn sig(id: u64, kind: SignalKind) -> Signal {
        Signal { id, kind, age_ms: 100 }
    }

    #[test]
    fn v7_06_untyped_contextual_expired_and_single_signals_abstain_as_unknown() {
        // Untyped contextual IDs only -> unknown + empty list
        let ctx_only = diagnose(&snap(
            DiagnosisScope::Transport,
            &[
                sig(10, SignalKind::ContextualEvent),
                sig(11, SignalKind::ContextualEvent),
            ],
        ));
        assert_eq!(ctx_only.primary_at_open, CauseCode::Unknown);
        assert_eq!(ctx_only.ranked_at_open, [None; 3]);
        assert!(!ctx_only.veto_cfun_at_open);

        // Single signal without corroboration -> unknown
        let single = diagnose(&snap(
            DiagnosisScope::Transport,
            &[sig(12, SignalKind::SinrCollapse)],
        ));
        assert_eq!(single.primary_at_open, CauseCode::Unknown);
        assert_eq!(single.ranked_at_open, [None; 3]);

        // Expired signals (> 30s) -> unknown
        let expired = diagnose(&snap(
            DiagnosisScope::Transport,
            &[
                Signal { id: 1, kind: SignalKind::SimAbsent, age_ms: 30_001 },
                Signal { id: 2, kind: SignalKind::RegistrationLost, age_ms: 30_001 },
            ],
        ));
        assert_eq!(expired.primary_at_open, CauseCode::Unknown);

        // Zero validity -> expired unknown
        let zero_ttl = diagnose(&OpeningSnapshot {
            incident_id: 1,
            scope: DiagnosisScope::Transport,
            signals: &[sig(1, SignalKind::SimAbsent), sig(2, SignalKind::RegistrationLost)],
            validity_ms: 0,
        });
        assert_eq!(zero_ttl.primary_at_open, CauseCode::Unknown);
        assert_eq!(zero_ttl.expires_in_ms, 0);
    }

    #[test]
    fn v7_06_dns_only_with_working_ip_vetoes_cfun() {
        let res = diagnose(&snap(
            DiagnosisScope::Dns,
            &[
                sig(101, SignalKind::DnsFail),
                sig(102, SignalKind::GatewayTransportOk),
            ],
        ));
        assert_eq!(res.primary_at_open, CauseCode::Dns);
        assert!(res.veto_cfun_at_open);
        let top = res.ranked_at_open[0].unwrap();
        assert_eq!(top.supporting_ids, [101, 102]);
        assert_eq!(top.next_check, "verify_dns_resolver_with_working_ip");
        assert_eq!(res.at_elapsed(30_000).expires_in_ms, 0);
    }

    #[test]
    fn v7_06_contradictory_signals_and_missing_downstream_never_misdiagnose() {
        // Contradiction: SimAbsent + RegistrationOk -> abstain
        let contra_sim = diagnose(&snap(
            DiagnosisScope::Transport,
            &[
                sig(1, SignalKind::SimAbsent),
                sig(2, SignalKind::RegistrationLost),
                sig(3, SignalKind::RegistrationOk),
            ],
        ));
        assert_eq!(contra_sim.primary_at_open, CauseCode::Unknown);

        // Missing downstream evidence (only RouterReportStale + GatewayTransportOk) cannot blame DownstreamPath
        let missing_ds = diagnose(&snap(
            DiagnosisScope::Downstream,
            &[
                sig(1, SignalKind::RouterReportStale),
                sig(2, SignalKind::GatewayTransportOk),
            ],
        ));
        assert_eq!(missing_ds.primary_at_open, CauseCode::Unknown);

        // DownstreamOutage + GatewayTransportFail -> gateway itself failed, do not blame downstream path alone
        let gw_down = diagnose(&snap(
            DiagnosisScope::Downstream,
            &[
                sig(1, SignalKind::DownstreamOutage),
                sig(2, SignalKind::GatewayTransportFail),
            ],
        ));
        assert_ne!(gw_down.primary_at_open, CauseCode::DownstreamPath);
    }

    #[test]
    fn v7_06_all_nine_causes_qualify_and_cap_at_three_candidates() {
        let cases: &[(CauseCode, DiagnosisScope, &[SignalKind])] = &[
            (CauseCode::NoSim, DiagnosisScope::Transport, &[SignalKind::SimAbsent, SignalKind::RegistrationLost]),
            (CauseCode::RfDegradation, DiagnosisScope::Transport, &[SignalKind::SinrCollapse, SignalKind::RsrpDegraded]),
            (CauseCode::SchedulingPressure, DiagnosisScope::Transport, &[SignalKind::SccDeactivated, SignalKind::MimoRankDrop]),
            (CauseCode::Queueing, DiagnosisScope::Transport, &[SignalKind::QueueingDelay, SignalKind::WdsPktDrops]),
            (CauseCode::OffloadFallback, DiagnosisScope::Transport, &[SignalKind::OffloadFallback, SignalKind::SoftwareFlowPath]),
            (CauseCode::DownstreamPath, DiagnosisScope::Downstream, &[SignalKind::DownstreamOutage, SignalKind::GatewayTransportOk]),
            (CauseCode::Dns, DiagnosisScope::Dns, &[SignalKind::DnsFail, SignalKind::GatewayTransportOk]),
            (CauseCode::Tunnel, DiagnosisScope::Tcp, &[SignalKind::TunnelDown, SignalKind::TunnelHandshakeStale]),
            (CauseCode::Thermal, DiagnosisScope::Transport, &[SignalKind::ThermalThrottle, SignalKind::SarBackoff]),
        ];
        for &(expected, scope, kinds) in cases {
            let sigs = [sig(11, kinds[0]), sig(22, kinds[1])];
            let res = diagnose(&snap(scope, &sigs));
            assert_eq!(res.primary_at_open, expected, "failed for {expected:?}");
            assert_eq!(res.ranked_at_open[0].unwrap().supporting_ids, [11, 22]);
        }

        // Combined faults cap ranked_at_open at 3.
        let multi = diagnose(&snap(
            DiagnosisScope::Transport,
            &[
                sig(1, SignalKind::ThermalThrottle),
                sig(2, SignalKind::SarBackoff),
                sig(3, SignalKind::SinrCollapse),
                sig(4, SignalKind::RsrpDegraded),
                sig(5, SignalKind::QueueingDelay),
                sig(6, SignalKind::WdsPktDrops),
                sig(7, SignalKind::OffloadFallback),
                sig(8, SignalKind::SoftwareFlowPath),
            ],
        ));
        assert_eq!(multi.candidates().count(), 3);
        assert_eq!(multi.primary_at_open, CauseCode::Thermal);
    }
}
