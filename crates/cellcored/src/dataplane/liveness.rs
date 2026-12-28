use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    sync::atomic::Ordering,
    time::Duration,
};

use tokio::sync::mpsc;

use crate::netlink::{self, NetlinkAddr, NetlinkLink, NetlinkRoute};

use super::*;

pub(super) const LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Healthy cadence while the modem is the idle backup.
pub(super) const LIVENESS_PROBE_STANDBY_MS: u64 = 60_000;
/// Healthy cadence while the modem is carrying the house.
pub(super) const LIVENESS_PROBE_FAILOVER_MS: u64 = 5_000;
/// Cadence once a probe has failed, until the family recovers or is declared a zombie.
pub(super) const LIVENESS_PROBE_RETRY_MS: u64 = 5_000;
pub(super) const LIVENESS_ZOMBIE_THRESHOLD: u8 = 3;
/// A failure streak must also last this long before the PDN is called a zombie: a
/// reconnect can hand out a new address and kill every LAN flow, while a short radio
/// stall (handover failure, RRC re-establishment, a tunnel) is survived by TCP
/// retransmission. Shorter while the modem carries the house, longer in standby.
pub(super) const LIVENESS_ZOMBIE_MIN_STREAK_FAILOVER_MS: u64 = 30_000;
pub(super) const LIVENESS_ZOMBIE_MIN_STREAK_STANDBY_MS: u64 = 60_000;
pub(super) const WDS_STATS_POLL_INTERVAL_MS: u64 = 30_000;
/// Passive stall detector window: if TX advances by >= 10 packets while RX is flat
/// over >= 5 s, fire an immediate active liveness probe (15 s cooldown between triggers).
pub(super) const PASSIVE_STALL_CHECK_MS: u64 = 5_000;
pub(super) const PASSIVE_STALL_MIN_TX_PKTS: u64 = 10;
pub(super) const PASSIVE_STALL_COOLDOWN_MS: u64 = 15_000;

/// Passive TX-advancing / RX-flat dead-session detector backed by sysfs packet counters.
#[derive(Debug, Default)]
pub(crate) struct PassiveStallDetector {
    last_tx: Option<u64>,
    last_rx: Option<u64>,
    last_sample_ms: u64,
    last_trigger_ms: u64,
}

/// When the next passive stall sample is due. The deadline is absolute: the
/// wait loop is re-entered on every indication and netlink event, and a sleep
/// restarted each time would never finish under signal fluctuation. `prev` is
/// the deadline in force (`None` after a sample was taken); no session to
/// watch means no deadline.
pub(crate) fn next_stall_check(
    prev: Option<tokio::time::Instant>,
    eligible: bool,
    now: tokio::time::Instant,
) -> Option<tokio::time::Instant> {
    eligible.then(|| prev.unwrap_or(now + Duration::from_millis(PASSIVE_STALL_CHECK_MS)))
}

impl PassiveStallDetector {
    /// Observe `(tx_packets, rx_packets)` at `now_ms`. Returns `true` when TX is
    /// advancing while RX is completely flat across `>= PASSIVE_STALL_CHECK_MS`.
    pub(crate) fn observe(&mut self, tx_pkts: u64, rx_pkts: u64, now_ms: u64) -> bool {
        let Some((prev_tx, prev_rx)) = self.last_tx.zip(self.last_rx) else {
            self.last_tx = Some(tx_pkts);
            self.last_rx = Some(rx_pkts);
            self.last_sample_ms = now_ms;
            return false;
        };
        if now_ms.saturating_sub(self.last_sample_ms) < PASSIVE_STALL_CHECK_MS {
            return false;
        }
        let dtx = tx_pkts.saturating_sub(prev_tx);
        let drx = rx_pkts.saturating_sub(prev_rx);
        self.last_tx = Some(tx_pkts);
        self.last_rx = Some(rx_pkts);
        self.last_sample_ms = now_ms;
        if dtx >= PASSIVE_STALL_MIN_TX_PKTS
            && drx == 0
            && (self.last_trigger_ms == 0
                || now_ms.saturating_sub(self.last_trigger_ms) >= PASSIVE_STALL_COOLDOWN_MS)
        {
            self.last_trigger_ms = now_ms;
            return true;
        }
        false
    }

    pub(crate) fn reset(&mut self) {
        self.last_tx = None;
        self.last_rx = None;
        self.last_sample_ms = 0;
    }
}

/// Read `(tx_packets, rx_packets)` for `iface` from `/sys/class/net/<iface>/statistics/*`.
pub(super) fn read_iface_pkt_counters(iface: &str) -> Option<(u64, u64)> {
    let tx = std::fs::read_to_string(crate::paths::p(&format!(
        "/sys/class/net/{iface}/statistics/tx_packets"
    )))
    .ok()?
    .trim()
    .parse::<u64>()
    .ok()?;
    let rx = std::fs::read_to_string(crate::paths::p(&format!(
        "/sys/class/net/{iface}/statistics/rx_packets"
    )))
    .ok()?
    .trim()
    .parse::<u64>()
    .ok()?;
    Some((tx, rx))
}

/// Pure state transition for per-family active liveness probes.
/// `streak_ms` is how long the current failure streak has lasted (0 for its first
/// failure) and `min_streak_ms` how long it must last before a reconnect is forced.
/// Returns `(usable, next_failures, trigger_zombie_reconnect)`.
pub(crate) fn evaluate_liveness_probe_outcome(
    prev_failures: u8,
    probe_ok: bool,
    streak_ms: u64,
    min_streak_ms: u64,
) -> (Option<bool>, u8, bool) {
    if probe_ok {
        (Some(true), 0, false)
    } else {
        let next = prev_failures.saturating_add(1);
        (Some(false), next, next >= LIVENESS_ZOMBIE_THRESHOLD && streak_ms >= min_streak_ms)
    }
}

/// Minimum duration of a failure streak before the zombie verdict.
pub(crate) fn liveness_zombie_min_streak_ms(failover_active: bool) -> u64 {
    if failover_active {
        LIVENESS_ZOMBIE_MIN_STREAK_FAILOVER_MS
    } else {
        LIVENESS_ZOMBIE_MIN_STREAK_STANDBY_MS
    }
}

/// Interval until the next liveness probe round. A family that has already failed a
/// probe is re-checked quickly, so recovery is seen within seconds and a dead bearer is
/// confirmed as soon as its failure streak is long enough (`liveness_zombie_min_streak_ms`).
pub(crate) fn liveness_probe_interval_ms(failover_active: bool, pending_failures: bool) -> u64 {
    if pending_failures {
        LIVENESS_PROBE_RETRY_MS
    } else if failover_active {
        LIVENESS_PROBE_FAILOVER_MS
    } else {
        LIVENESS_PROBE_STANDBY_MS
    }
}

pub(super) async fn tcp_connect_probe_bound(addr: SocketAddr, iface: &str, timeout: Duration) -> bool {
    let sock = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
    };
    let Ok(sock) = sock else {
        return false;
    };
    let mut ifname = iface.as_bytes().to_vec();
    ifname.push(0);
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            ifname.as_ptr().cast::<libc::c_void>(),
            ifname.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return false;
    }
    tokio::time::timeout(timeout, sock.connect(addr))
        .await
        .is_ok_and(|res| res.is_ok())
}

/// Resolve as soon as either probe succeeds; `false` only when both have failed.
/// A round therefore costs one probe timeout at worst, not the sum of both.
pub(crate) async fn race_first_success<A, B>(a: A, b: B) -> bool
where
    A: std::future::Future<Output = bool>,
    B: std::future::Future<Output = bool>,
{
    tokio::pin!(a);
    tokio::pin!(b);
    tokio::select! {
        ok = &mut a => ok || b.await,
        ok = &mut b => ok || a.await,
    }
}

pub(super) async fn probe_family_liveness(iface: &str, is_v6: bool) -> bool {
    let targets: [SocketAddr; 2] = if is_v6 {
        [
            SocketAddr::from((Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), 443)),
            SocketAddr::from((Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), 443)),
        ]
    } else {
        [
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
            SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 443)),
        ]
    };
    race_first_success(
        tcp_connect_probe_bound(targets[0], iface, LIVENESS_PROBE_TIMEOUT),
        tcp_connect_probe_bound(targets[1], iface, LIVENESS_PROBE_TIMEOUT),
    )
    .await
}

/// Result of one background liveness round. `*_session` names the WDS session each
/// verdict was measured against, so a verdict for a bearer that has since been
/// replaced is never counted against its successor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LivenessResult {
    pub v4: Option<bool>,
    pub v6: Option<bool>,
    pub v4_session: u64,
    pub v6_session: u64,
}


pub(crate) fn parse_link_addr_route_filter(
    links: Vec<NetlinkLink>,
    addrs: Vec<NetlinkAddr>,
    routes: Vec<NetlinkRoute>,
    managed_iface: &str,
) -> (Vec<NetlinkLink>, Vec<NetlinkAddr>, Vec<NetlinkRoute>) {
    let links: Vec<NetlinkLink> = links
        .into_iter()
        .filter(|l| {
            l.name.starts_with("rmnet")
                || l.name == "eth0"
                || l.name == "br-lan"
                || l.name == managed_iface
        })
        .collect();
    let keep_idx: Vec<i32> = links.iter().map(|l| l.ifindex).collect();
    let addrs = addrs
        .into_iter()
        .filter(|a| keep_idx.contains(&a.ifindex))
        .collect();
    let routes = routes
        .into_iter()
        .filter(|r| r.dst == "0.0.0.0/0" || r.dst == "::/0" || r.oif.is_some_and(|i| keep_idx.contains(&i)))
        .collect();
    (links, addrs, routes)
}


/// Evaluate overall native bearer health with independent per-family backoff.
/// On IPv6-only carriers in `Ipv4v6` mode, if either v4 or v6 is connected and netlink
/// succeeded, the bearer is considered healthy (`native-connected`, 15s poll) while the
/// unavailable family backs off independently.
pub(crate) fn evaluate_native_bearer_health(
    v4_up: bool,
    v6_up: bool,
    netlink_err: bool,
    v4_retry_delay: Option<Duration>,
    v6_retry_delay: Option<Duration>,
    netlink_delay: Option<Duration>,
) -> (bool, Duration, String) {
    let any_up = v4_up || v6_up;
    if netlink_err {
        let delay = netlink_delay.unwrap_or(Duration::from_secs(5));
        return (false, delay, format!("native-backoff-{}s", delay.as_secs()));
    }
    if any_up {
        return (true, Duration::from_secs(15), "native-connected".into());
    }
    let delay = [v4_retry_delay, v6_retry_delay]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(Duration::from_secs(5))
        .clamp(Duration::from_secs(1), Duration::from_secs(60));
    (false, delay, format!("native-backoff-{}s", delay.as_secs()))
}


/// What an external actor broke on the managed interface: which families have to be
/// re-applied, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetlinkDrift {
    pub reason: String,
    pub v4: bool,
    pub v6: bool,
}

/// Compare a kernel dump with what the daemon installed. The link being gone or down
/// affects every expected family; a missing address or default route only its own.
pub(crate) fn native_netlink_drift(
    links: &[NetlinkLink],
    addrs: &[NetlinkAddr],
    routes: &[NetlinkRoute],
    iface: &str,
    table: u32,
    expect_v4: Option<&str>,
    expect_v6: Option<&str>,
) -> Option<NetlinkDrift> {
    if expect_v4.is_none() && expect_v6.is_none() {
        return None;
    }
    let whole_link = |reason: String| NetlinkDrift {
        reason,
        v4: expect_v4.is_some(),
        v6: expect_v6.is_some(),
    };
    let Some(link) = links.iter().find(|l| l.name == iface) else {
        return Some(whole_link(format!("{iface} disappeared")));
    };
    if !link.up {
        return Some(whole_link(format!("{iface} was set down")));
    }
    let has_default = |family: i32| {
        routes.iter().any(|r| {
            i32::from(r.family) == family && r.dst_len == 0 && r.oif == Some(link.ifindex) && r.table == table
        })
    };
    let mut reasons: Vec<String> = Vec::new();
    let mut v4 = false;
    let mut v6 = false;
    if let Some(want) = expect_v4.and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        let present = addrs.iter().any(|a| {
            a.ifindex == link.ifindex
                && i32::from(a.family) == libc::AF_INET
                && a.address.parse::<Ipv4Addr>().is_ok_and(|ip| ip == want)
        });
        if !present {
            v4 = true;
            reasons.push(format!("IPv4 address {want} missing on {iface}"));
        } else if !has_default(libc::AF_INET) {
            v4 = true;
            reasons.push(format!("IPv4 default route via {iface} missing"));
        }
    }
    if let Some(want) = expect_v6.and_then(|s| s.parse::<Ipv6Addr>().ok()) {
        let present = addrs.iter().any(|a| {
            a.ifindex == link.ifindex
                && i32::from(a.family) == libc::AF_INET6
                && a.address.parse::<Ipv6Addr>().is_ok_and(|ip| ip == want)
        });
        if !present {
            v6 = true;
            reasons.push(format!("IPv6 address {want} missing on {iface}"));
        } else if !has_default(libc::AF_INET6) {
            v6 = true;
            reasons.push(format!("IPv6 default route via {iface} missing"));
        }
    }
    if reasons.is_empty() {
        return None;
    }
    Some(NetlinkDrift {
        reason: reasons.join("; "),
        v4,
        v6,
    })
}

pub(super) const DRIFT_REAPPLY_MIN_INTERVAL_MS: u64 = 15_000;

/// Outcome of a drift check against a fresh kernel dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DriftCheck {
    /// The kernel matches what was applied.
    Clean,
    /// Drift found and a re-apply of the affected families is now pending.
    Reapply(String),
    /// Drift found inside the rate limit: `drift_recheck_at_ms` says when to look again.
    Deferred,
}

/// Compare a fresh kernel dump with what the daemon applied and flag the families that
/// have to be re-applied (see `rate_limit_drift`).
pub(super) fn native_drift_needs_reapply(
    nh: &mut NativeHandles,
    links: &[NetlinkLink],
    addrs: &[NetlinkAddr],
    routes: &[NetlinkRoute],
    now_ms: u64,
) -> DriftCheck {
    let drift = match (nh.last_applied_sig.as_ref(), nh.last_resolved_iface.as_deref()) {
        (Some(sig), Some(iface)) => {
            let expect_v4 = nh
                .last_v4_ip
                .as_deref()
                .filter(|_| nh.v4_client.is_some() && NATIVE_WDS_V4_CONNECTED.load(Ordering::Acquire));
            let expect_v6 = nh
                .last_v6_ip
                .as_deref()
                .filter(|_| nh.v6_client.is_some() && NATIVE_WDS_V6_CONNECTED.load(Ordering::Acquire));
            native_netlink_drift(links, addrs, routes, iface, sig.route_table, expect_v4, expect_v6)
        }
        _ => None,
    };
    rate_limit_drift(nh, drift, now_ms)
}

/// Turn a detected drift into a pending re-apply of the affected families. Re-applies
/// are rate-limited so a fight with another actor cannot spin; a drift seen inside the
/// limit is not dropped but re-checked when the limit expires (`nh.drift_recheck_at_ms`,
/// served by the supervisor's wait loop).
pub(super) fn rate_limit_drift(nh: &mut NativeHandles, drift: Option<NetlinkDrift>, now_ms: u64) -> DriftCheck {
    nh.drift_recheck_at_ms = 0;
    let Some(drift) = drift else {
        return DriftCheck::Clean;
    };
    if nh.last_drift_reapply_ms != 0
        && now_ms.saturating_sub(nh.last_drift_reapply_ms) < DRIFT_REAPPLY_MIN_INTERVAL_MS
    {
        nh.drift_recheck_at_ms = nh.last_drift_reapply_ms + DRIFT_REAPPLY_MIN_INTERVAL_MS;
        return DriftCheck::Deferred;
    }
    // Never 0: that value means "no re-apply yet".
    nh.last_drift_reapply_ms = now_ms.max(1);
    nh.force_reapply_v4 |= drift.v4;
    nh.force_reapply_v6 |= drift.v6;
    nh.netlink_drift_reapplies += 1;
    DriftCheck::Reapply(drift.reason)
}

pub(super) async fn dump_netlink_filtered(
    managed_iface: &str,
) -> Result<(Vec<NetlinkLink>, Vec<NetlinkAddr>, Vec<NetlinkRoute>), String> {
    let iface = managed_iface.to_string();
    tokio::task::spawn_blocking(move || {
        let links = netlink::list_links()?;
        let addrs = netlink::list_addrs()?;
        let routes = netlink::list_routes(None)?;
        Ok::<_, String>(parse_link_addr_route_filter(links, addrs, routes, &iface))
    })
    .await
    .map_err(|e| format!("netlink task: {e}"))?
}

/// Time until a rate-limited drift has to be checked again, or `None` when none is pending.
pub(crate) fn drift_recheck_due_in(recheck_at_ms: u64, now_ms: u64) -> Option<Duration> {
    (recheck_at_ms != 0).then(|| Duration::from_millis(recheck_at_ms.saturating_sub(now_ms)))
}

/// Time until the next liveness round, or `None` while nothing is connected.
pub(super) fn liveness_probe_due_in(nh: &NativeHandles, now_ms: u64) -> Option<Duration> {
    let connected_since = NATIVE_CONNECTED_SINCE.load(Ordering::Acquire);
    if connected_since == 0 || !is_wds_connected() {
        return None;
    }
    // 3 s after connect so routes and IPv6 DAD settle before the first probe.
    let settled = connected_since.saturating_add(3_000);
    let pending = nh.v4_probe_failures > 0 || nh.v6_probe_failures > 0;
    let interval = liveness_probe_interval_ms(crate::obs::failover::is_active(), pending);
    let due = if nh.last_liveness_probe_ms == 0 {
        settled
    } else {
        settled.max(nh.last_liveness_probe_ms.saturating_add(interval))
    };
    Some(Duration::from_millis(due.saturating_sub(now_ms)))
}

/// Run one liveness round in its own task; the supervisor stays free to handle
/// indications and bus events while the connects are pending.
pub(super) fn spawn_liveness_probe(nh: &NativeHandles, iface: String, tx: mpsc::Sender<LivenessResult>) {
    use cellcore_model::Family;
    // In passthrough the gateway has no IPv4 address to test with: every test would fail and
    // have a healthy session reconnected. Both families share the radio, so IPv6 speaks for it.
    let check_v4 = nh.v4_client.is_some() && NATIVE_WDS_V4_CONNECTED.load(Ordering::Acquire) && !passthrough();
    let check_v6 = nh.v6_client.is_some() && NATIVE_WDS_V6_CONNECTED.load(Ordering::Acquire);
    let (v4_session, v6_session) = (nh.v4_session, nh.v6_session);
    // Tag before spawning. Record each completion without waiting for the
    // other family or the supervisor queue; leave the v6 recovery fold intact.
    let tag4 = check_v4.then(|| evidence::dispatch(Family::V4));
    let tag6 = check_v6.then(|| evidence::dispatch(Family::V6));
    tokio::spawn(async move {
        let (v4, v6) = tokio::join!(
            async {
                if let Some(tag) = tag4 {
                    let ok = probe_family_liveness(&iface, false).await;
                    evidence::receive(Family::V4, tag, ok);
                    Some(ok)
                } else {
                    None
                }
            },
            async {
                if let Some(tag) = tag6 {
                    let ok = probe_family_liveness(&iface, true).await;
                    evidence::receive(Family::V6, tag, ok);
                    Some(ok)
                } else {
                    None
                }
            },
        );
        let _ = tx
            .send(LivenessResult {
                v4,
                v6,
                v4_session,
                v6_session,
            })
            .await;
    });
}

/// A verdict counts only for the session it was measured on, while that session is still up.
pub(crate) fn liveness_verdict_applies(
    verdict: Option<bool>,
    measured_session: u64,
    current_session: u64,
    client_present: bool,
) -> Option<bool> {
    verdict.filter(|_| client_present && measured_session == current_session)
}

/// Fold a liveness round into supervisor state. Verdicts for a session that has been
/// replaced since the round started are ignored. Returns true when a family crossed
/// the zombie threshold and the supervisor must run a pass to reconnect it.
pub(super) fn fold_liveness_result(nh: &mut NativeHandles, res: &LivenessResult, now_ms: u64, failover_active: bool) -> bool {
    let v4 = liveness_verdict_applies(res.v4, res.v4_session, nh.v4_session, nh.v4_client.is_some());
    let v6 = liveness_verdict_applies(res.v6, res.v6_session, nh.v6_session, nh.v6_client.is_some());
    fold_liveness_verdicts(nh, v4, v6, now_ms, failover_active)
}

/// Drop what was measured over IPv4 before passthrough was switched on.
pub(super) fn forget_v4_verdicts(nh: &mut NativeHandles) {
    if nh.v4_usable.is_none() && nh.v4_probe_failures == 0 {
        return;
    }
    nh.v4_usable = None;
    nh.v4_probe_failures = 0;
    nh.v4_zombie_pending = false;
    set_wds_family_usable(false, None);
}

/// Apply per-family verdicts that are known to belong to the current sessions. A family
/// is flagged a zombie only when it has failed `LIVENESS_ZOMBIE_THRESHOLD` rounds in a
/// row AND that streak has lasted `liveness_zombie_min_streak_ms`.
pub(super) fn fold_liveness_verdicts(
    nh: &mut NativeHandles,
    v4: Option<bool>,
    v6: Option<bool>,
    now_ms: u64,
    failover_active: bool,
) -> bool {
    let mut zombie = false;
    let min_streak = liveness_zombie_min_streak_ms(failover_active);
    if let Some(ok) = v4 {
        if !ok && nh.v4_probe_failures == 0 {
            nh.v4_first_failure_ms = now_ms;
        }
        let streak = now_ms.saturating_sub(nh.v4_first_failure_ms);
        let (usable, fails, trigger) = evaluate_liveness_probe_outcome(nh.v4_probe_failures, ok, streak, min_streak);
        nh.v4_usable = usable;
        nh.v4_probe_failures = fails;
        set_wds_family_usable(false, usable);
        if trigger {
            nh.v4_zombie_pending = true;
            zombie = true;
        }
    }
    if let Some(ok) = v6 {
        if !ok && nh.v6_probe_failures == 0 {
            nh.v6_first_failure_ms = now_ms;
        }
        let streak = now_ms.saturating_sub(nh.v6_first_failure_ms);
        let (usable, fails, trigger) = evaluate_liveness_probe_outcome(nh.v6_probe_failures, ok, streak, min_streak);
        nh.v6_usable = usable;
        nh.v6_probe_failures = fails;
        set_wds_family_usable(true, usable);
        if trigger {
            nh.v6_zombie_pending = true;
            zombie = true;
        }
    }
    zombie
}

#[cfg(test)]
mod stall_tests {
    use super::*;

    #[test]
    fn passive_stall_detector_triggers_on_tx_advancing_rx_flat_with_cooldown() {
        let mut d = PassiveStallDetector::default();
        assert!(!d.observe(100, 200, 1_000));
        // Too soon (< 5000 ms)
        assert!(!d.observe(120, 200, 4_000));
        // Healthy traffic (RX advancing too)
        assert!(!d.observe(130, 205, 6_500));
        // TX advances by 12, RX flat across >= 5 s -> trigger!
        assert!(d.observe(142, 205, 12_000));
        // Inside 15 s cooldown -> suppressed
        assert!(!d.observe(160, 205, 18_000));
        // Past 15 s cooldown -> triggers again
        assert!(d.observe(175, 205, 27_500));
    }
}
