//! Live production recovery coordinator backed by the pure `cellcore-model`
//! admission and fencing state machine.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::Notify;

pub use cellcore_model::coordinator::{
    Action, Context, Gate, Lease, Phase, Proof, Refusal, Terminal,
};

#[derive(Debug)]
struct CoordinatorInner {
    gate: Gate,
    generation: u64,
    explicit_restore_pending: bool,
    restore_depth: usize,
    restore_pending: bool,
}

impl Default for CoordinatorInner {
    fn default() -> Self {
        Self {
            gate: Gate::new(),
            generation: 1,
            explicit_restore_pending: false,
            restore_depth: 0,
            restore_pending: false,
        }
    }
}

/// RAII scope keeping `restore_pending == true` across multi-step restore
/// operations without clobbering sibling or explicit restore fences.
#[derive(Debug)]
pub struct RestoreScopeGuard {
    coord: Arc<RecoveryCoordinator>,
}

impl Drop for RestoreScopeGuard {
    fn drop(&mut self) {
        {
            let mut st = self.coord.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.restore_depth = st.restore_depth.saturating_sub(1);
            st.restore_pending = st.explicit_restore_pending || st.restore_depth > 0;
        }
        self.coord.notify.notify_waiters();
    }
}

/// Process-wide coordinator for mutually exclusive radio recovery and mutation paths.
#[derive(Debug)]
pub struct RecoveryCoordinator {
    inner: Mutex<CoordinatorInner>,
    notify: Notify,
}

impl Default for RecoveryCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl RecoveryCoordinator {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CoordinatorInner::default()),
            notify: Notify::new(),
        }
    }

    #[allow(dead_code)]
    pub fn generation(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation
    }

    pub fn bump_generation(&self) -> u64 {
        let g = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.generation = st.generation.saturating_add(1).max(1);
            st.generation
        };
        self.notify.notify_waiters();
        g
    }

    #[allow(dead_code)]
    pub fn restore_pending(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .restore_pending
    }

    #[cfg(test)]
    pub fn set_restore_pending(&self, pending: bool) {
        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.explicit_restore_pending = pending;
            st.restore_pending = st.explicit_restore_pending || st.restore_depth > 0;
        }
        self.notify.notify_waiters();
    }

    pub fn enter_restore_scope(self: &Arc<Self>) -> RestoreScopeGuard {
        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.restore_depth = st.restore_depth.saturating_add(1);
            st.restore_pending = true;
        }
        self.notify.notify_waiters();
        RestoreScopeGuard {
            coord: Arc::clone(self),
        }
    }

    pub fn active_owner(&self) -> Option<(Lease, Phase, bool)> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .gate
            .active_owner()
    }

    fn now_ms() -> u64 {
        crate::state::mono_ms()
    }

    pub fn try_acquire(
        self: &Arc<Self>,
        action: Action,
        serving: bool,
        hold_budget: Duration,
    ) -> Result<OwnedLeaseGuard, Refusal> {
        let now = Self::now_ms();
        let budget_ms = u64::try_from(hold_budget.as_millis()).unwrap_or(u64::MAX).max(1);
        let deadline = now.saturating_add(budget_ms);
        let lease = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let generation = st.generation;
            let ctx = Context {
                generation,
                serving,
                restore_pending: st.restore_pending,
            };
            st.gate.acquire(action, generation, ctx, now, deadline)?
        };
        Ok(OwnedLeaseGuard {
            coord: Arc::clone(self),
            lease: Some(lease),
        })
    }

    /// Cooperatively wait up to `wait_budget` for any active writer to reach a
    /// safe terminal boundary, rechecking `is_serving()` and current
    /// generation after every wakeup. A timeout never grants a second writer.
    pub async fn acquire_cooperative(
        self: &Arc<Self>,
        action: Action,
        is_serving: impl Fn() -> bool,
        wait_budget: Duration,
        hold_budget: Duration,
    ) -> Result<OwnedLeaseGuard, Refusal> {
        let start = tokio::time::Instant::now();
        let budget_ms = u64::try_from(hold_budget.as_millis()).unwrap_or(u64::MAX).max(1);
        loop {
            let serving = is_serving();
            let now = Self::now_ms();
            let deadline = now.saturating_add(budget_ms);
            // Register the Notify waiter BEFORE dropping `self.inner` so any
            // concurrent finish()/bump_generation()/restore wakeup is never lost.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let res = {
                let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let generation = st.generation;
                let ctx = Context {
                    generation,
                    serving,
                    restore_pending: st.restore_pending,
                };
                st.gate.acquire(action, generation, ctx, now, deadline)
            };
            match res {
                Ok(lease) => {
                    return Ok(OwnedLeaseGuard {
                        coord: Arc::clone(self),
                        lease: Some(lease),
                    });
                }
                Err(err @ (Refusal::Busy | Refusal::Cancelling)) => {
                    let elapsed = start.elapsed();
                    if elapsed >= wait_budget {
                        return Err(err);
                    }
                    let rem = wait_budget.saturating_sub(elapsed);
                    let _ = tokio::time::timeout(rem, notified).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub fn check(&self, lease: Lease, serving: bool) -> Result<(), Refusal> {
        let now = Self::now_ms();
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ctx = Context {
            generation: st.generation,
            serving,
            restore_pending: st.restore_pending,
        };
        st.gate.check(lease, ctx, now)
    }

    pub fn begin_write(&self, lease: Lease, serving: bool) -> Result<(), Refusal> {
        let now = Self::now_ms();
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ctx = Context {
            generation: st.generation,
            serving,
            restore_pending: st.restore_pending,
        };
        st.gate.begin_write(lease, ctx, now)
    }

    pub fn acknowledge(&self, lease: Lease, proof: Proof) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.gate.acknowledge(lease, proof)
    }

    pub fn begin_reconnect(&self, lease: Lease, serving: bool) -> Result<(), Refusal> {
        let now = Self::now_ms();
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ctx = Context {
            generation: st.generation,
            serving,
            restore_pending: st.restore_pending,
        };
        st.gate.begin_reconnect(lease, ctx, now)
    }

    pub fn finish(&self, lease: Lease, reason: Terminal) -> bool {
        let ok = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.gate.finish(lease, reason)
        };
        if ok {
            self.notify.notify_waiters();
        }
        ok
    }

    #[allow(dead_code)]
    pub fn last_terminal(&self) -> Option<(Lease, Terminal)> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .gate
            .last
    }
}

/// Owned coordinator lease released deterministically on explicit terminal
/// transitions or safe cancellation on drop.
#[derive(Debug)]
pub struct OwnedLeaseGuard {
    coord: Arc<RecoveryCoordinator>,
    lease: Option<Lease>,
}

impl OwnedLeaseGuard {
    #[allow(dead_code)]
    pub fn lease(&self) -> Option<Lease> {
        self.lease
    }

    pub fn check(&self, serving: bool) -> Result<(), Refusal> {
        let lease = self.lease.ok_or(Refusal::Stale)?;
        self.coord.check(lease, serving)
    }

    pub fn begin_write(&self, serving: bool) -> Result<(), Refusal> {
        let lease = self.lease.ok_or(Refusal::Stale)?;
        self.coord.begin_write(lease, serving)
    }

    pub fn acknowledge(&self, proof: Proof) -> bool {
        let Some(lease) = self.lease else {
            return false;
        };
        self.coord.acknowledge(lease, proof)
    }

    pub fn begin_reconnect(&self, serving: bool) -> Result<(), Refusal> {
        let lease = self.lease.ok_or(Refusal::Stale)?;
        self.coord.begin_reconnect(lease, serving)
    }

    pub fn finish(mut self, reason: Terminal) -> bool {
        let Some(lease) = self.lease else {
            return false;
        };
        if self.coord.finish(lease, reason) {
            self.lease = None;
            true
        } else {
            false
        }
    }

    pub fn finish_with_fallback(mut self, reason: Terminal) -> Terminal {
        let Some(lease) = self.lease.take() else {
            return reason;
        };
        if self.coord.finish(lease, reason) {
            return reason;
        }
        for fb in [
            Terminal::CancelledBeforeWrite,
            Terminal::Restored,
            Terminal::Failed,
        ] {
            if fb != reason && self.coord.finish(lease, fb) {
                return fb;
            }
        }
        self.lease = Some(lease);
        reason
    }
}

impl Drop for OwnedLeaseGuard {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take()
            && !self.coord.finish(lease, Terminal::CancelledBeforeWrite)
            && !self.coord.finish(lease, Terminal::Restored)
        {
            let _ = self.coord.finish(lease, Terminal::Failed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;

    const IDLE: Context = Context {
        generation: 1,
        serving: false,
        restore_pending: false,
    };

    #[test]
    fn v7_02_reconnect_refusal_requires_explicit_drain_and_cannot_be_retried() {
        for (ctx, now, reason) in [
            (
                Context {
                    generation: 2,
                    ..IDLE
                },
                2,
                Refusal::Stale,
            ),
            (
                Context {
                    serving: true,
                    ..IDLE
                },
                2,
                Refusal::Serving,
            ),
            (
                Context {
                    restore_pending: true,
                    ..IDLE
                },
                2,
                Refusal::RestoreFirst,
            ),
            (IDLE, 10, Refusal::Stalled),
        ] {
            for (action, proof) in [
                (PreferredSim, Proof::SlotVerified),
                (CfunRecovery, Proof::RadioOnline),
            ] {
                let mut gate = Gate::default();
                let lease = gate.acquire(action, 1, IDLE, 0, 10).unwrap();
                gate.begin_write(lease, IDLE, 1).unwrap();
                assert!(gate.acknowledge(lease, proof));
                assert!(!gate.acknowledge(lease, Proof::NoReconnectPending));
                assert_eq!(gate.begin_reconnect(lease, ctx, now), Err(reason));
                assert_eq!(
                    gate.begin_reconnect(lease, IDLE, now + 1),
                    Err(Refusal::Busy)
                );
                assert!(!gate.finish(lease, Terminal::Restored));
                assert!(!gate.acknowledge(lease, Proof::ReconnectFinished));
                assert!(gate.acknowledge(lease, Proof::NoReconnectPending));
                assert!(!gate.finish(lease, Terminal::Completed));
                assert!(gate.finish(lease, Terminal::Restored));
            }
        }
    }

    #[test]
    fn v7_02_inflight_reconnect_cannot_be_skipped_during_emergency() {
        let mut gate = Gate::default();
        let lease = gate.acquire(CfunRecovery, 1, IDLE, 0, 10).unwrap();
        gate.begin_write(lease, IDLE, 1).unwrap();
        assert_eq!(gate.begin_reconnect(lease, IDLE, 2), Err(Refusal::Busy));
        assert!(gate.acknowledge(lease, Proof::RadioOnline));
        gate.begin_reconnect(lease, IDLE, 3).unwrap();
        assert_eq!(gate.begin_reconnect(lease, IDLE, 4), Err(Refusal::Busy));
        assert_eq!(
            gate.acquire(Route10, 1, IDLE, 5, 20),
            Err(Refusal::Cancelling)
        );
        assert!(!gate.acknowledge(lease, Proof::NoReconnectPending));
        assert!(!gate.finish(lease, Terminal::Restored));
        assert_eq!(
            gate.acquire(Route10, 1, IDLE, 11, 20),
            Err(Refusal::Stalled)
        );
        assert!(gate.acknowledge(lease, Proof::ReconnectFinished));
        assert!(!gate.finish(lease, Terminal::Completed));
        assert!(gate.finish(lease, Terminal::Restored));
        let next = gate.acquire(Route10, 1, IDLE, 12, 20).unwrap();
        assert_eq!(gate.begin_reconnect(lease, IDLE, 13), Err(Refusal::Stale));
        assert_eq!(gate.check(next, IDLE, 14), Ok(()));
    }

    #[test]
    fn v7_02_readback_does_not_authorize_or_prove_reconnect() {
        for (action, proof) in [
            (PreferredSim, Proof::SlotVerified),
            (CfunRecovery, Proof::RadioOnline),
        ] {
            let mut gate = Gate::default();
            let lease = gate.acquire(action, 1, IDLE, 0, 10).unwrap();
            gate.begin_write(lease, IDLE, 1).unwrap();
            assert!(gate.acknowledge(lease, proof));
            assert!(!gate.acknowledge(lease, Proof::ReconnectFinished));
            assert!(!gate.finish(lease, Terminal::Completed));
            assert_eq!(gate.check(lease, IDLE, 2), Ok(()));
        }
    }

    #[test]
    fn v7_02_admission_alone_cannot_prove_recovery() {
        for action in [PreferredSim, CfunRecovery] {
            let mut gate = Gate::default();
            let lease = gate.acquire(action, 1, IDLE, 0, 10).unwrap();
            assert!(!gate.finish(lease, Terminal::Completed));
            assert!(!gate.finish(lease, Terminal::Restored));
            assert_eq!(gate.last, None);
            assert_eq!(gate.check(lease, IDLE, 1), Ok(()));
            assert_eq!(
                gate.acquire(Route10, 1, IDLE, 2, 12),
                Err(Refusal::Cancelling)
            );
            assert!(!gate.finish(lease, Terminal::Completed));
            assert!(gate.finish(lease, Terminal::CancelledBeforeWrite));
            assert!(gate.acquire(Route10, 1, IDLE, 3, 12).is_ok());
        }
    }

    #[test]
    fn v7_02_cfun_cannot_claim_completion_while_radio_may_be_off() {
        let mut gate = Gate::default();
        let holder = gate.acquire(CfunRecovery, 1, IDLE, 0, 10).unwrap();
        gate.begin_write(holder, IDLE, 1).unwrap();
        assert!(!gate.finish(holder, Terminal::Completed));
        assert!(!gate.finish(holder, Terminal::Restored));
        assert_eq!(
            gate.acquire(Route10, 1, IDLE, 11, 20),
            Err(Refusal::Stalled)
        );
        assert!(!gate.acknowledge(holder, Proof::ReconnectFinished));
        assert!(!gate.acknowledge(holder, Proof::SlotVerified));
        assert!(gate.acknowledge(holder, Proof::RadioOnline));
        assert!(!gate.finish(holder, Terminal::Restored));
        assert_eq!(
            gate.begin_reconnect(holder, IDLE, 11),
            Err(Refusal::Stalled)
        );
        assert!(!gate.acknowledge(holder, Proof::ReconnectFinished));
        assert!(gate.acknowledge(holder, Proof::NoReconnectPending));
        assert!(gate.finish(holder, Terminal::Restored));
        assert!(gate.acquire(Route10, 1, IDLE, 12, 20).is_ok());
        assert!(!gate.acknowledge(holder, Proof::RadioOnline));
    }

    #[test]
    fn v7_02_sim_requires_slot_readback_then_quiescence() {
        let mut gate = Gate::default();
        let holder = gate.acquire(PreferredSim, 1, IDLE, 0, 10).unwrap();
        gate.begin_write(holder, IDLE, 1).unwrap();
        assert_eq!(gate.begin_write(holder, IDLE, 2), Err(Refusal::Busy));
        assert!(!gate.acknowledge(holder, Proof::RadioOnline));
        assert!(!gate.finish(holder, Terminal::Completed));
        assert!(gate.acknowledge(holder, Proof::SlotVerified));
        assert!(!gate.acknowledge(holder, Proof::SlotVerified));
        assert!(!gate.finish(holder, Terminal::Restored));
        gate.begin_reconnect(holder, IDLE, 3).unwrap();
        assert!(gate.acknowledge(holder, Proof::ReconnectFinished));
        assert!(!gate.finish(holder, Terminal::CancelledBeforeWrite));
        assert!(gate.finish(holder, Terminal::Completed));
    }

    #[test]
    fn v7_02_no_false_cancellation_after_first_write() {
        let mut gate = Gate::default();
        let holder = gate.acquire(CfunRecovery, 1, IDLE, 0, 10).unwrap();
        gate.begin_write(holder, IDLE, 1).unwrap();
        assert_eq!(
            gate.acquire(Route10, 1, IDLE, 2, 15),
            Err(Refusal::Cancelling)
        );
        assert!(!gate.finish(holder, Terminal::CancelledBeforeWrite));
        assert_eq!(gate.begin_write(holder, IDLE, 3), Err(Refusal::Cancelling));
        assert!(gate.acknowledge(holder, Proof::RadioOnline));
        assert_eq!(
            gate.begin_reconnect(holder, IDLE, 3),
            Err(Refusal::Cancelling)
        );
        assert!(!gate.acknowledge(holder, Proof::ReconnectFinished));
        assert!(gate.acknowledge(holder, Proof::NoReconnectPending));
        assert!(gate.finish(holder, Terminal::Restored));
        assert_eq!(
            gate.acquire(PreferredSim, 1, IDLE, 4, 8),
            Err(Refusal::Busy)
        );
        assert!(gate.acquire(Route10, 1, IDLE, 5, 15).is_ok());
    }

    #[test]
    fn v7_02_abandoned_reservation_is_bounded() {
        let mut gate = Gate::default();
        let holder = gate.acquire(PreferredSim, 1, IDLE, 0, 10).unwrap();
        assert_eq!(
            gate.acquire(Route10, 1, IDLE, 2, 5),
            Err(Refusal::Cancelling)
        );
        assert!(gate.finish(holder, Terminal::CancelledBeforeWrite));
        assert_eq!(
            gate.acquire(CfunRecovery, 1, IDLE, 4, 9),
            Err(Refusal::Busy)
        );
        assert!(gate.acquire(CfunRecovery, 1, IDLE, 5, 9).is_ok());
    }

    #[test]
    fn v7_02_recheck_role_and_generation_after_wait() {
        let mut gate = Gate::default();
        let active = Context {
            serving: true,
            ..IDLE
        };
        let changed = Context {
            generation: 2,
            ..IDLE
        };
        for action in [PreferredSim, CfunRecovery] {
            assert_eq!(
                gate.acquire(action, 1, active, 0, 10),
                Err(Refusal::Serving)
            );
            let lease = gate.acquire(action, 1, IDLE, 0, 10).unwrap();
            assert_eq!(gate.check(lease, active, 2), Err(Refusal::Serving));
            assert_eq!(gate.check(lease, changed, 2), Err(Refusal::Stale));
            assert!(gate.finish(lease, Terminal::CancelledBeforeWrite));
            assert_eq!(gate.last, Some((lease, Terminal::CancelledBeforeWrite)));
        }
        assert_eq!(
            gate.acquire(Route10, 1, changed, 3, 10),
            Err(Refusal::Stale)
        );
        assert!(gate.acquire(Route10, 1, active, 4, 10).is_ok());
    }

    #[test]
    fn v7_02_restore_precedes_emergencies_and_denies_expired_requests() {
        let pending = Context {
            restore_pending: true,
            ..IDLE
        };
        let mut gate = Gate::default();
        assert_eq!(
            gate.acquire(Route10, 1, pending, 0, 9),
            Err(Refusal::RestoreFirst)
        );
        assert_eq!(
            gate.acquire(Restore, 1, pending, 9, 9),
            Err(Refusal::Expired)
        );
        let lease = gate.acquire(Restore, 1, pending, 10, 20).unwrap();
        assert_eq!(gate.acquire(Route10, 1, IDLE, 12, 15), Err(Refusal::Busy));
        assert_eq!(gate.check(lease, pending, 13), Ok(()));
        assert!(gate.finish(lease, Terminal::Restored));
        assert_eq!(
            gate.acquire(Route10, 1, pending, 14, 20),
            Err(Refusal::RestoreFirst)
        );
    }

    #[test]
    fn v7_02_emergency_waits_for_cooperative_acknowledgement() {
        let mut gate = Gate::default();
        let first = gate.acquire(CfunRecovery, 1, IDLE, 0, 10).unwrap();
        assert_eq!(
            gate.acquire(Route10, 1, IDLE, 1, 10),
            Err(Refusal::Cancelling)
        );
        assert_eq!(gate.check(first, IDLE, 2), Err(Refusal::Cancelling));
        assert_eq!(
            gate.acquire(PreferredSim, 1, IDLE, 3, 10),
            Err(Refusal::Busy)
        );
        assert!(gate.finish(first, Terminal::CancelledBeforeWrite));
        let next = gate.acquire(Route10, 1, IDLE, 4, 10).unwrap();
        assert_eq!(gate.check(first, IDLE, 5), Err(Refusal::Stale));
        assert!(gate.finish(next, Terminal::Completed));
    }

    #[test]
    fn v7_02_timeout_cannot_grant_a_second_lease() {
        let mut gate = Gate::default();
        let first = gate.acquire(PreferredSim, 1, IDLE, 0, 10).unwrap();
        assert_eq!(
            gate.acquire(Route10, 1, IDLE, 5, 30),
            Err(Refusal::Cancelling)
        );
        assert_eq!(
            gate.acquire(Route10, 1, IDLE, 11, 30),
            Err(Refusal::Stalled)
        );
        assert_eq!(gate.check(first, IDLE, 11), Err(Refusal::Stalled));
        assert!(!gate.finish(first, Terminal::Restored));
        assert!(gate.finish(first, Terminal::CancelledBeforeWrite));
        let second = gate.acquire(Route10, 1, IDLE, 12, 30).unwrap();
        assert!(!gate.finish(first, Terminal::Completed));
        assert_eq!(gate.check(second, IDLE, 13), Ok(()));
    }

    #[tokio::test]
    async fn v7_02_live_coordinator_waits_for_cooperative_finish_and_never_breaks_lock_on_timeout() {
        let coord = Arc::new(RecoveryCoordinator::new());
        let first = coord
            .try_acquire(PreferredSim, false, Duration::from_secs(5))
            .unwrap();
        let c2 = Arc::clone(&coord);
        let waiter = tokio::spawn(async move {
            c2.acquire_cooperative(
                Route10,
                || false,
                Duration::from_millis(40),
                Duration::from_secs(5),
            )
            .await
        });
        // Waiter times out while first holds lease -> refused, no second writer granted.
        let refused = waiter.await.unwrap().expect_err("timeout must refuse");
        assert!(matches!(refused, Refusal::Cancelling | Refusal::Busy | Refusal::Stalled));
        assert_eq!(first.check(false), Err(Refusal::Cancelling));
        assert!(first.finish(Terminal::CancelledBeforeWrite));
        let second = coord
            .try_acquire(Route10, false, Duration::from_secs(5))
            .unwrap();
        assert!(second.finish(Terminal::Completed));
    }

    #[test]
    fn v7_02_terminal_failed_cannot_bypass_admitted_and_releases_post_write_phases() {
        let mut gate = Gate::default();
        let adm = gate.acquire(CfunRecovery, 1, IDLE, 0, 10).unwrap();
        // Admitted leases must cancel cleanly rather than failing prematurely.
        assert!(!gate.finish(adm, Terminal::Failed));
        gate.begin_write(adm, IDLE, 1).unwrap();
        // RadioMayBeOff cannot claim Completed or Restored, only Failed when recovery exhausts.
        assert!(!gate.finish(adm, Terminal::Completed));
        assert!(!gate.finish(adm, Terminal::Restored));
        assert!(gate.finish(adm, Terminal::Failed));
        assert_eq!(gate.last, Some((adm, Terminal::Failed)));
        assert!(gate.active_owner().is_none());
        let next = gate.acquire(Route10, 1, IDLE, 2, 12).unwrap();
        assert!(gate.finish(next, Terminal::Completed));
    }

    #[tokio::test]
    async fn v7_02_notify_wakeup_no_lost_wakeup() {
        // Hammer acquire_cooperative while a holder repeatedly releases synchronously
        // right on the heels of contention, verifying zero lost wakeups force a 10s sleep.
        for _ in 0..24 {
            let coord = Arc::new(RecoveryCoordinator::new());
            let first = coord
                .try_acquire(PreferredSim, false, Duration::from_secs(15))
                .unwrap();
            let c2 = Arc::clone(&coord);
            let t0 = tokio::time::Instant::now();
            let waiter = tokio::spawn(async move {
                c2.acquire_cooperative(
                    Route10,
                    || false,
                    Duration::from_secs(10),
                    Duration::from_secs(5),
                )
                .await
            });
            tokio::task::yield_now().await;
            assert!(first.finish(Terminal::CancelledBeforeWrite));
            let lease = tokio::time::timeout(Duration::from_millis(500), waiter)
                .await
                .expect("waiter must wake immediately instead of sleeping 10s on lost Notify")
                .unwrap()
                .expect("Route10 must acquire after cooperative release");
            assert!(
                t0.elapsed() < Duration::from_millis(500),
                "lost wakeup caused {}ms stall",
                t0.elapsed().as_millis()
            );
            assert!(lease.finish(Terminal::Completed));
        }
    }
}
