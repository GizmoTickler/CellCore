//! Pure, deterministic radio recovery admission and fencing state machine.
//!
//! Shared cleanly between `cellcored` and `#![no_std]` `cellcore-model` consumers
//! (including `cellcore-replay`).

/// Writer cohorts that compete for exclusive control of the modem radio path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    PreferredSim,
    CellLockScheduler,
    CfunRecovery,
    OperatorRadio,
    Route10,
    Restore,
}

impl Action {
    #[inline]
    pub const fn priority(self) -> u8 {
        match self {
            Self::PreferredSim | Self::CellLockScheduler => 0,
            Self::CfunRecovery | Self::OperatorRadio => 1,
            Self::Route10 => 2,
            Self::Restore => 3,
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PreferredSim => "preferred_sim",
            Self::CellLockScheduler => "cell_lock_scheduler",
            Self::CfunRecovery => "cfun_recovery",
            Self::OperatorRadio => "operator_radio",
            Self::Route10 => "route10",
            Self::Restore => "restore",
        }
    }
}

/// Live modem and restoration context evaluated at admission and after every wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub generation: u64,
    pub serving: bool,
    pub restore_pending: bool,
}

/// Monotonically numbered exclusive lease granted to one admitted writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub id: u64,
    pub generation: u64,
    pub action: Action,
}

/// Reason a request or continuation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Busy,
    Cancelling,
    Stalled,
    Stale,
    Serving,
    RestoreFirst,
    Expired,
    Exhausted,
}

/// How an admitted lease terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Terminal {
    Completed,
    Restored,
    CancelledBeforeWrite,
    Failed,
}

/// Lifecycle phase of the currently admitted lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Admitted,
    RadioMayBeOff,
    SlotUnconfirmed,
    ReadBack,
    Draining,
    Drained,
    Reconnecting,
    Quiescent,
}

/// Explicit readback or reconnect proof required to advance a lease phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    RadioOnline,
    SlotVerified,
    NoReconnectPending,
    ReconnectFinished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner {
    lease: Lease,
    deadline: u64,
    cancelling: bool,
    phase: Phase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reservation {
    action: Action,
    generation: u64,
    deadline: u64,
}

/// Deterministic coordinator gate enforcing single-writer exclusion,
/// priority reservation, cooperative cancellation, and post-write drain.
#[derive(Default, Clone, Debug)]
pub struct Gate {
    sequence: u64,
    owner: Option<Owner>,
    pub last: Option<(Lease, Terminal)>,
    reserved: Option<Reservation>,
}

impl Gate {
    pub const fn new() -> Self {
        Self {
            sequence: 0,
            owner: None,
            last: None,
            reserved: None,
        }
    }

    pub fn eligible(action: Action, generation: u64, ctx: Context) -> Result<(), Refusal> {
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

    pub fn active_owner(&self) -> Option<(Lease, Phase, bool)> {
        self.owner.map(|o| (o.lease, o.phase, o.cancelling))
    }

    /// All actions compete on radio ownership. Only a holder reporting a safe
    /// boundary via [`Self::finish`] frees the slot, never a clock tick alone.
    pub fn acquire(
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

    /// Recheck after every wait and before beginning any new mutation.
    /// A refusal never excuses the current owner from completing restoration.
    pub fn check(&self, lease: Lease, ctx: Context, now: u64) -> Result<(), Refusal> {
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

    pub fn begin_write(&mut self, lease: Lease, ctx: Context, now: u64) -> Result<(), Refusal> {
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
            // External write paths track admission + completion/cancellation directly.
            Action::Restore
            | Action::Route10
            | Action::OperatorRadio
            | Action::CellLockScheduler => return Err(Refusal::Busy),
        };
        Ok(())
    }

    /// Readback is evidence, not authority to start a second mutation.
    /// Once refused, drain rather than retrying if the context oscillates.
    pub fn begin_reconnect(
        &mut self,
        lease: Lease,
        ctx: Context,
        now: u64,
    ) -> Result<(), Refusal> {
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

    /// The original owner may still report restoration after cancellation
    /// or expiry. These acknowledgements never authorize another write.
    pub fn acknowledge(&mut self, lease: Lease, proof: Proof) -> bool {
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

    pub fn finish(&mut self, lease: Lease, reason: Terminal) -> bool {
        let Some(owner) = self.owner.as_ref() else {
            return false;
        };
        let allowed = match (owner.phase, reason) {
            (Phase::Admitted, Terminal::CancelledBeforeWrite)
            | (Phase::Drained | Phase::Quiescent, Terminal::Restored) => true,
            (Phase::Quiescent, Terminal::Completed) => !owner.cancelling,
            (Phase::Admitted, Terminal::Completed) => matches!(
                lease.action,
                Action::Route10 | Action::OperatorRadio | Action::CellLockScheduler
            ) && !owner.cancelling,
            (Phase::Admitted, Terminal::Restored) => matches!(
                lease.action,
                Action::Restore | Action::Route10 | Action::OperatorRadio | Action::CellLockScheduler
            ),
            (
                Phase::RadioMayBeOff
                | Phase::SlotUnconfirmed
                | Phase::ReadBack
                | Phase::Draining
                | Phase::Drained
                | Phase::Reconnecting,
                Terminal::Failed,
            ) => true,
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
    fn v7_02_model_operator_and_scheduler_respect_cancellation_and_restore() {
        let mut gate = Gate::default();
        let sched = gate.acquire(CellLockScheduler, 1, IDLE, 0, 10).unwrap();
        assert_eq!(gate.acquire(Route10, 1, IDLE, 2, 12), Err(Refusal::Cancelling));
        assert!(!gate.finish(sched, Terminal::Completed));
        assert!(gate.finish(sched, Terminal::CancelledBeforeWrite));
        let r10 = gate.acquire(Route10, 1, IDLE, 3, 12).unwrap();
        assert!(gate.finish(r10, Terminal::Completed));

        let op = gate.acquire(OperatorRadio, 1, IDLE, 4, 14).unwrap();
        assert_eq!(gate.acquire(Restore, 1, Context { restore_pending: true, ..IDLE }, 5, 20), Err(Refusal::Cancelling));
        assert!(gate.finish(op, Terminal::Restored));
        let rst = gate.acquire(Restore, 1, Context { restore_pending: true, ..IDLE }, 6, 20).unwrap();
        assert!(gate.finish(rst, Terminal::Restored));
    }
}
