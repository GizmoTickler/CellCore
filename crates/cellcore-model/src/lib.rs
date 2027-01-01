//! Pure, monotonic evidence for a single WAN view.
#![no_std]

pub mod capacity;
pub mod coordinator;
pub mod diagnosis;
pub mod incidents;
pub mod policy;
pub mod service_checks;

/// Rotate the boot epoch when the monotonic clock or generation counters reset.
/// Increment bearer on every new connection, including reconnection to the same SIM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Generation {
    pub boot_epoch: u64,
    pub sim: u64,
    pub bearer: u64,
    pub mode: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vantage {
    Gateway,
    Downstream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    Registration,
    Bearer,
    Transport,
    Application,
    Management,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub generation: Generation,
    pub family: Family,
    pub vantage: Vantage,
    pub layer: Layer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Modem,
    Kernel,
    Probe,
    Router,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Observed,
    Estimated,
    Inferred,
    Predicted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validity {
    ForMs(u64),
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation<T> {
    pub scope: Scope,
    pub origin: Origin,
    pub kind: Kind,
    pub sampled_ms: u64,
    pub validity: Validity,
    pub value: Option<T>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Disconnected,
    Unverified,
    Verified,
    Failed,
    Stale,
    Unsupported,
}

/// Evaluate the requested layer only. The caller supplies that layer's link
/// prerequisite, not a management or registration proxy for WAN service.
pub fn verdict(
    scope: Scope,
    connected: bool,
    now_ms: u64,
    observation: Option<&Observation<bool>>,
) -> Verdict {
    if !connected {
        return Verdict::Disconnected;
    }
    let Some(obs) = observation.filter(|obs| obs.scope == scope && obs.sampled_ms <= now_ms) else {
        return Verdict::Unverified;
    };
    let Validity::ForMs(ttl) = obs.validity else {
        return Verdict::Unsupported;
    };
    if obs.kind != Kind::Observed || obs.value.is_none() {
        return Verdict::Unverified;
    }
    if now_ms - obs.sampled_ms >= ttl {
        return Verdict::Stale;
    }
    if obs.value == Some(true) {
        Verdict::Verified
    } else {
        Verdict::Failed
    }
}

/// Carry this token through the asynchronous boundary without relabelling it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dispatch {
    scope: Scope,
    sequence: u64,
    sent_ms: u64,
    timeout_ms: u64,
    ttl_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Result(bool),
    Unsupported,
}

/// One outstanding check per family/vantage/layer. A new dispatch supersedes
/// the previous token, not the most recent valid sample. A missed reply does
/// nothing: evidence ages naturally and this model never schedules a reset.
#[derive(Default)]
pub struct ProbeSlot {
    sequence: u64,
    pending: Option<Dispatch>,
    last: Option<Observation<bool>>,
}

impl ProbeSlot {
    pub fn dispatch(
        &mut self,
        scope: Scope,
        now_ms: u64,
        healthy_cadence_ms: u64,
        timeout_ms: u64,
    ) -> Dispatch {
        self.sequence = self.sequence.wrapping_add(1);
        let tag = Dispatch {
            scope,
            sequence: self.sequence,
            sent_ms: now_ms,
            timeout_ms,
            ttl_ms: healthy_cadence_ms
                .saturating_mul(2)
                .saturating_add(timeout_ms),
        };
        self.pending = Some(tag);
        tag
    }

    /// A reply must arrive before the timeout. Reject duplicates, old scopes,
    /// clock regressions and superseded tags without overwriting the sample.
    pub fn receive(&mut self, tag: Dispatch, current: Scope, now_ms: u64, reply: Reply) -> bool {
        if self.pending != Some(tag) {
            return false;
        }
        self.pending = None;
        if current != tag.scope || now_ms < tag.sent_ms || now_ms - tag.sent_ms >= tag.timeout_ms {
            return false;
        }
        let (validity, value) = match reply {
            Reply::Result(ok) => (Validity::ForMs(tag.ttl_ms), Some(ok)),
            Reply::Unsupported => (Validity::Unsupported, None),
        };
        self.last = Some(Observation {
            scope: tag.scope,
            origin: Origin::Probe,
            kind: Kind::Observed,
            sampled_ms: now_ms,
            validity,
            value,
        });
        true
    }

    /// A copy, so a reader can retain an immutable historical snapshot.
    pub fn snapshot(&self) -> Option<Observation<bool>> {
        self.last
    }

    pub fn verdict(&self, current: Scope, connected: bool, now_ms: u64) -> Verdict {
        verdict(current, connected, now_ms, self.last.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIEW: Scope = Scope {
        generation: Generation {
            boot_epoch: 1,
            sim: 1,
            bearer: 1,
            mode: 1,
        },
        family: Family::V4,
        vantage: Vantage::Downstream,
        layer: Layer::Transport,
    };

    #[test]
    fn v7_01_connected_is_not_verified() {
        assert_eq!(verdict(VIEW, true, 100, None), Verdict::Unverified);
        assert_eq!(verdict(VIEW, false, 100, None), Verdict::Disconnected);
    }

    fn sample(value: Option<bool>) -> Observation<bool> {
        Observation {
            scope: VIEW,
            origin: Origin::Probe,
            kind: Kind::Observed,
            sampled_ms: 100,
            validity: Validity::ForMs(10),
            value,
        }
    }

    #[test]
    fn v7_01_disconnect_dominates_and_ttl_is_exclusive() {
        for (value, fresh, expired) in [
            (Some(true), Verdict::Verified, Verdict::Stale),
            (Some(false), Verdict::Failed, Verdict::Stale),
            (None, Verdict::Unverified, Verdict::Unverified),
        ] {
            let obs = sample(value);
            for (now, expected) in [
                (99, Verdict::Unverified),
                (100, fresh),
                (109, fresh),
                (110, expired),
            ] {
                assert_eq!(verdict(VIEW, true, now, Some(&obs)), expected);
                assert_eq!(verdict(VIEW, false, now, Some(&obs)), Verdict::Disconnected);
            }
        }
    }

    #[test]
    fn v7_01_non_observations_never_prove_service_or_failure() {
        for kind in [Kind::Estimated, Kind::Inferred, Kind::Predicted] {
            for value in [true, false] {
                let obs = Observation {
                    kind,
                    ..sample(Some(value))
                };
                assert_eq!(verdict(VIEW, true, 100, Some(&obs)), Verdict::Unverified);
            }
        }
        let unsupported = Observation {
            validity: Validity::Unsupported,
            ..sample(None)
        };
        assert_eq!(
            verdict(VIEW, true, 100, Some(&unsupported)),
            Verdict::Unsupported
        );
        assert_eq!(
            verdict(VIEW, false, 100, Some(&unsupported)),
            Verdict::Disconnected
        );
    }

    #[test]
    fn v7_01_generation_changes_invalidate_samples_and_pending_replies() {
        let old = VIEW.generation;
        for generation in [
            Generation {
                boot_epoch: 2,
                ..old
            },
            Generation { sim: 2, ..old },
            Generation { bearer: 2, ..old },
            Generation { mode: 2, ..old },
        ] {
            let current = Scope { generation, ..VIEW };
            let mut slot = ProbeSlot::default();
            let tag = slot.dispatch(VIEW, 100, 20, 5);
            assert!(slot.receive(tag, VIEW, 101, Reply::Result(true)));
            let previous = slot.snapshot();
            let late = slot.dispatch(VIEW, 102, 20, 5);
            assert!(!slot.receive(late, current, 103, Reply::Result(true)));
            assert_eq!(slot.snapshot(), previous);
            assert_eq!(slot.verdict(current, true, 103), Verdict::Unverified);
            let fresh = slot.dispatch(current, 104, 20, 5);
            assert!(slot.receive(fresh, current, 105, Reply::Result(false)));
            assert_eq!(slot.verdict(current, true, 105), Verdict::Failed);
            assert_eq!(previous.unwrap().value, Some(true));
        }
    }

    #[test]
    fn v7_01_missed_check_keeps_dispatch_ttl_not_new_cadence() {
        let mut slot = ProbeSlot::default();
        let good = slot.dispatch(VIEW, 100, 20, 5);
        assert!(slot.receive(good, VIEW, 101, Reply::Result(true)));
        assert_eq!(slot.snapshot().unwrap().validity, Validity::ForMs(45));
        let missed = slot.dispatch(VIEW, 120, 1, 2);
        assert!(!slot.receive(missed, VIEW, 122, Reply::Result(false)));
        assert_eq!(slot.verdict(VIEW, true, 145), Verdict::Verified);
        assert_eq!(slot.verdict(VIEW, true, 146), Verdict::Stale);
        let skipped = slot.dispatch(VIEW, 150, 20, 5);
        assert!(slot.receive(skipped, VIEW, 151, Reply::Unsupported));
        assert_eq!(slot.verdict(VIEW, true, 151), Verdict::Unsupported);
    }

    #[test]
    fn v7_01_late_duplicate_and_superseded_replies_are_ignored() {
        let mut slot = ProbeSlot::default();
        let old = slot.dispatch(VIEW, 100, 20, 5);
        let new = slot.dispatch(VIEW, 100, 20, 5);
        assert!(!slot.receive(old, VIEW, 101, Reply::Result(true)));
        assert!(slot.receive(new, VIEW, 102, Reply::Result(false)));
        assert!(!slot.receive(new, VIEW, 103, Reply::Result(true)));
        let future = slot.dispatch(VIEW, 200, 20, 5);
        assert!(!slot.receive(future, VIEW, 199, Reply::Result(true)));
        assert_eq!(slot.snapshot().unwrap().value, Some(false));
        let late = slot.dispatch(VIEW, 210, 20, 5);
        assert!(!slot.receive(late, VIEW, 216, Reply::Result(true)));
        assert_eq!(slot.verdict(VIEW, true, 216), Verdict::Stale);
    }

    #[test]
    fn v7_01_views_and_layers_are_independent() {
        for scope in [
            Scope {
                family: Family::V6,
                ..VIEW
            },
            Scope {
                vantage: Vantage::Gateway,
                ..VIEW
            },
            Scope {
                layer: Layer::Registration,
                ..VIEW
            },
            Scope {
                layer: Layer::Bearer,
                ..VIEW
            },
            Scope {
                layer: Layer::Application,
                ..VIEW
            },
            Scope {
                layer: Layer::Management,
                ..VIEW
            },
        ] {
            let obs = Observation {
                scope,
                ..sample(Some(true))
            };
            assert_eq!(verdict(VIEW, true, 100, Some(&obs)), Verdict::Unverified);
            assert_eq!(verdict(scope, true, 100, Some(&obs)), Verdict::Verified);
        }
    }
}
