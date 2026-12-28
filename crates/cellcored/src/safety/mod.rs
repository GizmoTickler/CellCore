//! Deterministic admission contract. No modem I/O or runtime ownership yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    PreferredSim,
    CfunRecovery,
    Route10,
    Restore,
}

impl Action {
    fn priority(self) -> u8 {
        match self {
            Self::PreferredSim => 0,
            Self::CfunRecovery => 1,
            Self::Route10 => 2,
            Self::Restore => 3,
        }
    }
}

#[derive(Clone, Copy)]
struct Context {
    generation: u64,
    serving: bool,
    restore_pending: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lease {
    id: u64,
    generation: u64,
    action: Action,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Busy,
    Cancelling,
    Stalled,
    Stale,
    Serving,
    RestoreFirst,
    Expired,
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Terminal {
    Completed,
    Restored,
    CancelledBeforeWrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Admitted,
    RadioMayBeOff,
    SlotUnconfirmed,
    ReadBack,
    Draining,
    Drained,
    Reconnecting,
    Quiescent,
}

#[derive(Clone, Copy)]
enum Proof {
    RadioOnline,
    SlotVerified,
    NoReconnectPending,
    ReconnectFinished,
}

struct Owner {
    lease: Lease,
    deadline: u64,
    cancelling: bool,
    phase: Phase,
}

struct Reservation {
    action: Action,
    generation: u64,
    deadline: u64,
}

#[derive(Default)]
struct Gate {
    sequence: u64,
    owner: Option<Owner>,
    last: Option<(Lease, Terminal)>,
    reserved: Option<Reservation>,
}

impl Gate {
    fn eligible(action: Action, generation: u64, ctx: Context) -> Result<(), Refusal> {
        if ctx.generation != generation {
            return Err(Refusal::Stale);
        }
        if ctx.restore_pending && action != Action::Restore {
            return Err(Refusal::RestoreFirst);
        }
        if ctx.serving && matches!(action, Action::PreferredSim | Action::CfunRecovery) {
            return Err(Refusal::Serving);
        }
        Ok(())
    }

    // All actions in this first cohort conflict on radio ownership. Only a
    // holder reporting a safe boundary can free the slot, never a clock tick.
    fn acquire(
        &mut self,
        action: Action,
        generation: u64,
        ctx: Context,
        now: u64,
        deadline: u64,
    ) -> Result<Lease, Refusal> {
        Self::eligible(action, generation, ctx)?;
        if deadline <= now {
            return Err(Refusal::Expired);
        }
        if let Some(waiter) = &self.reserved {
            if waiter.deadline <= now
                || Self::eligible(waiter.action, waiter.generation, ctx).is_err()
            {
                self.reserved = None;
            } else if waiter.action.priority() > action.priority() {
                return Err(Refusal::Busy);
            }
        }
        if let Some(owner) = &mut self.owner {
            if action.priority() > owner.lease.action.priority() {
                owner.cancelling = true;
                self.reserved = Some(Reservation {
                    action,
                    generation,
                    deadline,
                });
            }
            if now >= owner.deadline {
                return Err(Refusal::Stalled);
            }
            if action.priority() > owner.lease.action.priority() {
                return Err(Refusal::Cancelling);
            }
            return Err(Refusal::Busy);
        }
        self.sequence = self.sequence.checked_add(1).ok_or(Refusal::Exhausted)?;
        let lease = Lease {
            id: self.sequence,
            generation,
            action,
        };
        self.reserved = None;
        self.owner = Some(Owner {
            lease,
            deadline,
            cancelling: false,
            phase: Phase::Admitted,
        });
        Ok(lease)
    }

    // Check again after every wait and before beginning any new mutation.
    // A refusal cannot excuse the current owner from completing restoration.
    fn check(&self, lease: Lease, ctx: Context, now: u64) -> Result<(), Refusal> {
        let owner = self
            .owner
            .as_ref()
            .filter(|o| o.lease == lease)
            .ok_or(Refusal::Stale)?;
        if now >= owner.deadline {
            return Err(Refusal::Stalled);
        }
        if owner.cancelling {
            return Err(Refusal::Cancelling);
        }
        Self::eligible(lease.action, lease.generation, ctx)
    }

    fn begin_write(&mut self, lease: Lease, ctx: Context, now: u64) -> Result<(), Refusal> {
        self.check(lease, ctx, now)?;
        let owner = self.owner.as_mut().ok_or(Refusal::Stale)?;
        if owner.phase != Phase::Admitted {
            return Err(Refusal::Busy);
        }
        // Record uncertainty before issuing the first command, even if
        // the reply is subsequently lost.
        owner.phase = match lease.action {
            Action::CfunRecovery => Phase::RadioMayBeOff,
            Action::PreferredSim => Phase::SlotUnconfirmed,
            // No modeled mutation path yet for these writers.
            Action::Restore | Action::Route10 => return Err(Refusal::Busy),
        };
        Ok(())
    }

    // Readback is evidence, not authority to start a second mutation.
    // Once refused, drain rather than retrying if the context oscillates.
    fn begin_reconnect(&mut self, lease: Lease, ctx: Context, now: u64) -> Result<(), Refusal> {
        let decision = self.check(lease, ctx, now);
        let owner = self
            .owner
            .as_mut()
            .filter(|o| o.lease == lease)
            .ok_or(Refusal::Stale)?;
        if owner.phase != Phase::ReadBack {
            return Err(Refusal::Busy);
        }
        owner.phase = if decision.is_ok() {
            Phase::Reconnecting
        } else {
            Phase::Draining
        };
        decision
    }

    // The original owner may still report restoration after cancellation
    // or expiry. These acknowledgements never authorize another write.
    fn acknowledge(&mut self, lease: Lease, proof: Proof) -> bool {
        let Some(owner) = self.owner.as_mut().filter(|o| o.lease == lease) else {
            return false;
        };
        owner.phase = match (owner.phase, proof) {
            (Phase::RadioMayBeOff, Proof::RadioOnline)
            | (Phase::SlotUnconfirmed, Proof::SlotVerified) => Phase::ReadBack,
            (Phase::Draining, Proof::NoReconnectPending) => Phase::Drained,
            (Phase::Reconnecting, Proof::ReconnectFinished) => Phase::Quiescent,
            _ => return false,
        };
        true
    }

    fn finish(&mut self, lease: Lease, reason: Terminal) -> bool {
        let Some(owner) = self.owner.as_ref() else {
            return false;
        };
        // Admission proves ownership, not an effect. The two external
        // writers still have no modeled write path; limit each to its own
        // terminal acknowledgement until their adapters are migrated.
        let allowed = match (owner.phase, reason) {
            (Phase::Admitted, Terminal::CancelledBeforeWrite)
            | (Phase::Drained | Phase::Quiescent, Terminal::Restored) => true,
            (Phase::Quiescent, Terminal::Completed) => !owner.cancelling,
            (Phase::Admitted, Terminal::Completed) => lease.action == Action::Route10,
            (Phase::Admitted, Terminal::Restored) => lease.action == Action::Restore,
            _ => false,
        };
        if owner.lease != lease || !allowed {
            return false;
        }
        self.owner = None;
        self.last = Some((lease, reason));
        true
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
}
