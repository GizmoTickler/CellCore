//! One reducer per configured service, family and vantage. No polling or I/O.
use crate::diagnosis::{
    self, CauseCode, ConfidenceBand, DiagnosisCandidate, DiagnosisResult, DiagnosisScope,
    MAX_SIGNAL_AGE_MS, OpeningSnapshot, Signal, SignalKind, next_check_for,
};
use crate::{Family, Generation, Vantage, Verdict};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Transport,
    Dns,
    Tcp,
    Tls,
    Http,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub generation: Generation,
    pub family: Family,
    pub vantage: Vantage,
    pub service: Service,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Opened,
    Recovered,
    Retired,
}

pub struct Reducer {
    key: Key,
    minimum_ms: u64,
    cadence_ms: u64,
    latest: Option<u64>,
    first_miss: Option<u64>,
    misses: u8,
    first_success: Option<u64>,
    open: bool,
}

impl Reducer {
    /// A zero sampling cadence disables this check. A zero minimum duration
    /// alone still requires three distinct misses at a nonzero cadence.
    pub fn new(key: Key, minimum_ms: u64, cadence_ms: u64) -> Self {
        Self {
            key,
            minimum_ms,
            cadence_ms,
            latest: None,
            first_miss: None,
            misses: 0,
            first_success: None,
            open: false,
        }
    }

    /// Preserve open incidents across standby/active changes, but never
    /// combine recovery samples collected under different timing policies.
    pub fn set_cadence(&mut self, cadence_ms: u64) {
        if cadence_ms != self.cadence_ms {
            self.cadence_ms = cadence_ms;
            self.interrupt();
        }
    }

    /// A gap is not a new observation and cannot close an open incident.
    pub fn interrupt(&mut self) {
        self.first_success = None;
        self.first_miss = None;
        self.misses = 0;
    }

    /// Only the control plane may rotate the key. An old sample cannot roll it back.
    pub fn rotate(&mut self, key: Key) -> Option<Change> {
        if self.key == key {
            return None;
        }
        let end = self.open.then_some(Change::Retired);
        *self = Self::new(key, self.minimum_ms, self.cadence_ms);
        end
    }

    /// Pass the observation timestamp, never the scrape time. A missing or
    /// disabled check breaks a streak but is neither an outage nor a recovery.
    pub fn observe(&mut self, key: Key, at: u64, result: Verdict) -> Option<Change> {
        if self.cadence_ms == 0 || key != self.key || self.latest.is_some_and(|last| at <= last) {
            return None;
        }
        self.latest = Some(at);
        if result == Verdict::Failed {
            self.first_success = None;
            let start = *self.first_miss.get_or_insert(at);
            self.misses = self.misses.saturating_add(1);
            if !self.open && self.misses >= 3 && at - start >= self.minimum_ms {
                self.open = true;
                return Some(Change::Opened);
            }
        } else {
            self.first_miss = None;
            self.misses = 0;
            if result != Verdict::Verified || !self.open {
                self.first_success = None;
            } else if let Some(first) = self.first_success {
                if at - first >= self.cadence_ms {
                    self.open = false;
                    self.first_success = None;
                    return Some(Change::Recovered);
                }
            } else {
                self.first_success = Some(at);
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SummaryCandidate {
    pub cause: CauseCode,
    pub confidence: ConfidenceBand,
    /// Packed 4-bit indices into `Summary::nearby_event_ids` (0..=3, or 0xf = none).
    pub support_pair: u8,
    /// Index into `Summary::nearby_event_ids` (0..=3), or `u8::MAX` for none.
    pub contrary_idx: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SummaryDiagnosis {
    pub rule_version: u8,
    pub primary_at_open: CauseCode,
    pub veto_cfun_at_open: bool,
    pub validity_secs: u8,
    pub candidates: [Option<SummaryCandidate>; 3],
}

impl SummaryDiagnosis {
    fn from_result(res: &DiagnosisResult, nearby_event_ids: [u64; 4]) -> Self {
        let index_of = |id: u64| -> u8 {
            if id == 0 {
                return 0x0f;
            }
            nearby_event_ids
                .iter()
                .position(|&x| x == id)
                .map_or(0x0f, |i| i as u8)
        };
        let mut candidates = [None; 3];
        for (dst, src) in candidates.iter_mut().zip(res.ranked_at_open.iter()) {
            *dst = src.map(|c| SummaryCandidate {
                cause: c.cause,
                confidence: c.confidence,
                support_pair: (index_of(c.supporting_ids[0]) & 0x0f)
                    | ((index_of(c.supporting_ids[1]) & 0x0f) << 4),
                contrary_idx: c.contrary_id.map_or(u8::MAX, index_of),
            });
        }
        Self {
            rule_version: res.rule_version.min(u8::MAX as u32) as u8,
            primary_at_open: res.primary_at_open,
            veto_cfun_at_open: res.veto_cfun_at_open,
            validity_secs: (res.expires_in_ms / 1_000).min(u8::MAX as u64) as u8,
            candidates,
        }
    }

    pub fn to_result(self, nearby_event_ids: [u64; 4], elapsed_since_open_ms: u64) -> DiagnosisResult {
        let lookup = |idx: u8| -> u64 {
            if idx < 4 {
                nearby_event_ids[usize::from(idx)]
            } else {
                0
            }
        };
        let mut ranked = [None; 3];
        for (dst, src) in ranked.iter_mut().zip(self.candidates.iter()) {
            *dst = src.map(|c| {
                let s0 = lookup(c.support_pair & 0x0f);
                let s1 = lookup((c.support_pair >> 4) & 0x0f);
                let contrary = (c.contrary_idx < 4)
                    .then(|| lookup(c.contrary_idx))
                    .filter(|&id| id != 0);
                DiagnosisCandidate {
                    cause: c.cause,
                    confidence: c.confidence,
                    supporting_ids: [s0, s1],
                    contrary_id: contrary,
                    next_check: next_check_for(c.cause),
                }
            });
        }
        let ttl_ms = u64::from(self.validity_secs) * 1_000;
        DiagnosisResult {
            rule_version: u32::from(self.rule_version),
            primary_at_open: self.primary_at_open,
            ranked_at_open: ranked,
            veto_cfun_at_open: self.veto_cfun_at_open,
            expires_in_ms: ttl_ms.saturating_sub(elapsed_since_open_ms),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub id: u64,
    pub key: Key,
    pub opened_ms: u64,
    /// Nearby event-ring IDs at open, newest first. Zero is an empty slot.
    pub nearby_event_ids: [u64; 4],
    pub diagnosis: SummaryDiagnosis,
    pub end: Option<(u64, Change)>,
}

impl Summary {
    pub fn diagnosis_at(&self, now_ms: u64) -> DiagnosisResult {
        self.diagnosis
            .to_result(self.nearby_event_ids, now_ms.saturating_sub(self.opened_ms))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    pub cursor: u64,
    pub id: u64,
    pub at_ms: u64,
    pub change: Change,
}

/// Volatile, per-process history. An incident ID is the opening cursor.
/// Pair cursors with the boot epoch when exposing them to clients.
#[derive(Clone)]
pub struct History {
    summaries: [Option<Summary>; 16],
    events: [Option<Transition>; 64],
    cursor: u64,
    pub lost_summaries: u64,
    pub lost_events: u64,
}

impl Default for History {
    fn default() -> Self {
        Self {
            summaries: [None; 16],
            events: [None; 64],
            cursor: 0,
            lost_summaries: 0,
            lost_events: 0,
        }
    }
}

impl History {
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    pub fn summaries(&self) -> impl Iterator<Item = &Summary> {
        self.summaries.iter().flatten()
    }

    pub fn since(&self, after: u64) -> impl Iterator<Item = &Transition> {
        let first = self.cursor.saturating_sub(64).max(after);
        (first..self.cursor).filter_map(|i| self.events[(i % 64) as usize].as_ref())
    }

    pub fn record(&mut self, key: Key, at_ms: u64, change: Change) -> Option<u64> {
        self.record_with_context(key, at_ms, change, [0; 4])
    }

    pub fn record_with_context(
        &mut self,
        key: Key,
        at_ms: u64,
        change: Change,
        nearby_event_ids: [u64; 4],
    ) -> Option<u64> {
        let mut signals = [Signal {
            id: 0,
            kind: SignalKind::ContextualEvent,
            age_ms: 0,
        }; 4];
        let mut count = 0usize;
        for &id in &nearby_event_ids {
            if id != 0 {
                signals[count] = Signal {
                    id,
                    kind: SignalKind::ContextualEvent,
                    age_ms: 0,
                };
                count += 1;
            }
        }
        let scope = match (key.vantage, key.service) {
            (Vantage::Downstream, Service::Transport) => DiagnosisScope::Downstream,
            (_, Service::Transport) => DiagnosisScope::Transport,
            (_, Service::Dns) => DiagnosisScope::Dns,
            (_, Service::Tcp) => DiagnosisScope::Tcp,
            (_, Service::Tls) => DiagnosisScope::Tls,
            (_, Service::Http) => DiagnosisScope::Http,
        };
        let diag = diagnosis::diagnose(&OpeningSnapshot {
            incident_id: self.cursor.saturating_add(1),
            scope,
            signals: &signals[..count],
            validity_ms: MAX_SIGNAL_AGE_MS,
        });
        self.record_with_diagnosis(key, at_ms, change, nearby_event_ids, &diag)
    }

    pub fn record_with_diagnosis(
        &mut self,
        key: Key,
        at_ms: u64,
        change: Change,
        nearby_event_ids: [u64; 4],
        diagnosis: &DiagnosisResult,
    ) -> Option<u64> {
        let cursor = self.cursor.checked_add(1)?;
        let active = self
            .summaries
            .iter()
            .position(|s| s.is_some_and(|v| v.key == key && v.end.is_none()));
        let id = if change == Change::Opened {
            if active.is_some() {
                return None;
            }
            let index = if let Some(empty) = self.summaries.iter().position(Option::is_none) {
                empty
            } else {
                self.lost_summaries = self.lost_summaries.saturating_add(1);
                self.summaries()
                    .enumerate()
                    .filter_map(|(i, s)| Some((s.end?.0, i)))
                    .min()?
                    .1
            };
            self.summaries[index] = Some(Summary {
                id: cursor,
                key,
                opened_ms: at_ms,
                nearby_event_ids,
                diagnosis: SummaryDiagnosis::from_result(diagnosis, nearby_event_ids),
                end: None,
            });
            cursor
        } else {
            let summary = self.summaries[active?].as_mut()?;
            if at_ms < summary.opened_ms {
                return None;
            }
            summary.end = Some((at_ms, change));
            summary.id
        };
        let slot = &mut self.events[(self.cursor % 64) as usize];
        if slot.is_some() {
            self.lost_events = self.lost_events.saturating_add(1);
        }
        *slot = Some(Transition {
            cursor,
            id,
            at_ms,
            change,
        });
        self.cursor = cursor;
        Some(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DNS: Key = Key {
        generation: Generation {
            boot_epoch: 1,
            sim: 1,
            bearer: 1,
            mode: 1,
        },
        family: Family::V4,
        vantage: Vantage::Downstream,
        service: Service::Dns,
    };

    #[test]
    fn v7_03_zero_cadence_disables_incident_transitions() {
        let mut r = Reducer::new(DNS, 0, 0);
        for at in 0..6 {
            assert_eq!(r.observe(DNS, at, Verdict::Failed), None);
        }
        assert_eq!(r.observe(DNS, 6, Verdict::Verified), None);
        assert_eq!(r.observe(DNS, 7, Verdict::Verified), None);
        assert_eq!(
            r.rotate(Key {
                family: Family::V6,
                ..DNS
            }),
            None
        );

        let mut enabled = Reducer::new(DNS, 0, 1);
        assert_eq!(enabled.observe(DNS, 0, Verdict::Failed), None);
        assert_eq!(enabled.observe(DNS, 1, Verdict::Failed), None);
        assert_eq!(
            enabled.observe(DNS, 2, Verdict::Failed),
            Some(Change::Opened)
        );
    }

    #[test]
    fn v7_03_family_and_vantage_are_independent() {
        let mut r = Reducer::new(DNS, 10, 5);
        for other in [
            Key {
                family: Family::V6,
                ..DNS
            },
            Key {
                vantage: Vantage::Gateway,
                ..DNS
            },
        ] {
            for at in [100, 105, 110] {
                assert_eq!(r.observe(other, at, Verdict::Failed), None);
            }
        }
        assert_eq!(r.observe(DNS, 0, Verdict::Failed), None);
        assert_eq!(r.observe(DNS, 5, Verdict::Failed), None);
        assert_eq!(r.observe(DNS, 10, Verdict::Failed), Some(Change::Opened));
        for other in [
            Key {
                family: Family::V6,
                ..DNS
            },
            Key {
                vantage: Vantage::Gateway,
                ..DNS
            },
        ] {
            assert_eq!(r.observe(other, 15, Verdict::Verified), None);
            assert_eq!(r.observe(other, 20, Verdict::Verified), None);
        }
        assert_eq!(r.observe(DNS, 15, Verdict::Verified), None);
        assert_eq!(
            r.observe(DNS, 20, Verdict::Verified),
            Some(Change::Recovered)
        );
    }

    #[test]
    fn v7_03_generation_rollover_retires_without_inheriting_streaks() {
        let g = DNS.generation;
        for generation in [
            Generation { boot_epoch: 2, ..g },
            Generation { sim: 2, ..g },
            Generation { bearer: 2, ..g },
            Generation { mode: 2, ..g },
        ] {
            let next = Key { generation, ..DNS };
            let mut r = Reducer::new(DNS, 10, 5);
            assert_eq!(r.observe(DNS, 100, Verdict::Failed), None);
            assert_eq!(r.observe(DNS, 105, Verdict::Failed), None);
            assert_eq!(r.observe(DNS, 110, Verdict::Failed), Some(Change::Opened));
            assert_eq!(r.observe(DNS, 115, Verdict::Verified), None);
            assert_eq!(r.rotate(next), Some(Change::Retired));
            assert_eq!(r.rotate(next), None);
            assert_eq!(r.observe(DNS, 120, Verdict::Verified), None);
            assert_eq!(r.observe(next, 0, Verdict::Failed), None);
            assert_eq!(r.observe(next, 10, Verdict::Failed), None);
            assert_eq!(r.observe(next, 15, Verdict::Failed), Some(Change::Opened));
        }
    }

    #[test]
    fn v7_03_old_observations_do_not_interrupt_current_streaks() {
        let mut r = Reducer::new(DNS, 10, 5);
        assert_eq!(r.observe(DNS, 10, Verdict::Failed), None);
        assert_eq!(r.observe(DNS, 15, Verdict::Failed), None);
        assert_eq!(r.observe(DNS, 12, Verdict::Verified), None);
        assert_eq!(r.observe(DNS, 20, Verdict::Failed), Some(Change::Opened));
        assert_eq!(r.observe(DNS, 25, Verdict::Verified), None);
        assert_eq!(r.observe(DNS, 23, Verdict::Failed), None);
        assert_eq!(
            r.observe(DNS, 30, Verdict::Verified),
            Some(Change::Recovered)
        );
    }

    #[test]
    fn v7_03_disabled_flaky_and_unrelated_checks_do_not_prove_recovery() {
        let mut r = Reducer::new(DNS, 2, 1);
        let tcp = Key {
            service: Service::Tcp,
            ..DNS
        };
        for (i, v) in [
            Verdict::Failed,
            Verdict::Unsupported,
            Verdict::Failed,
            Verdict::Disconnected,
            Verdict::Failed,
            Verdict::Verified,
            Verdict::Failed,
            Verdict::Failed,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(r.observe(DNS, i as u64, v), None);
        }
        assert_eq!(r.observe(DNS, 8, Verdict::Failed), Some(Change::Opened));
        assert_eq!(r.observe(tcp, 9, Verdict::Verified), None);
        assert_eq!(r.observe(DNS, 10, Verdict::Verified), None);
        assert_eq!(r.observe(DNS, 11, Verdict::Stale), None);
        assert_eq!(r.observe(DNS, 12, Verdict::Verified), None);
        let mut next = DNS;
        next.generation.boot_epoch += 1;
        assert_eq!(r.rotate(next), Some(Change::Retired));
        assert_eq!(r.observe(DNS, 13, Verdict::Verified), None);
        assert_eq!(r.observe(next, 0, Verdict::Failed), None);
    }

    #[test]
    fn v7_03_bounded_history_preserves_active_and_orders_cursors() {
        let mut log = History::default();
        let active = log.record(DNS, 0, Change::Opened).unwrap();
        for i in 1..=40 {
            let key = Key {
                service: Service::Http,
                ..DNS
            };
            let id = log.record(key, i * 2, Change::Opened).unwrap();
            assert_eq!(log.record(key, i * 2 + 1, Change::Recovered), Some(id));
        }
        assert_eq!(log.summaries().count(), 16);
        assert!(log.summaries().any(|s| s.id == active && s.end.is_none()));
        assert_eq!((log.lost_summaries, log.lost_events), (25, 17));
        assert!(log.since(0).map(|e| e.cursor).eq(18..=81));
        assert_eq!(log.since(80).count(), 1);
        assert_eq!(log.since(u64::MAX).count(), 0);
        assert!(core::mem::size_of::<History>() <= 4096);
    }

    #[test]
    fn v7_03_all_open_drops_new_summary_without_fabricating_close() {
        let mut log = History::default();
        for i in 0..17 {
            let mut key = DNS;
            key.generation.bearer = i;
            assert_eq!(log.record(key, i, Change::Opened).is_some(), i < 16);
        }
        assert_eq!(log.lost_summaries, 1);
        assert_eq!(log.since(0).count(), 16);
        assert!(log.summaries().all(|s| s.end.is_none()));
    }

    #[test]
    fn v7_03_duplicate_scrapes_cannot_open_or_close() {
        let mut r = Reducer::new(DNS, 10, 5);
        for time in [1, 1, 6, 6, 9] {
            assert_eq!(r.observe(DNS, time, Verdict::Failed), None);
        }
        assert_eq!(r.observe(DNS, 11, Verdict::Failed), Some(Change::Opened));
        for time in [12, 12, 11, 16] {
            assert_eq!(r.observe(DNS, time, Verdict::Verified), None);
        }
        assert_eq!(
            r.observe(DNS, 17, Verdict::Verified),
            Some(Change::Recovered)
        );
    }

    #[test]
    fn v7_06_incident_summary_attaches_diagnosis_within_4k_history_bound() {
        assert!(core::mem::size_of::<History>() <= 4096);
        let mut h = History::default();
        // Contextual IDs only -> Unknown and empty ranked list.
        let id = h
            .record_with_context(DNS, 100, Change::Opened, [42, 41, 0, 0])
            .unwrap();
        let s = h.summaries().find(|x| x.id == id).unwrap();
        let untyped = s.diagnosis_at(100);
        assert_eq!(untyped.primary_at_open, CauseCode::Unknown);
        assert_eq!(untyped.ranked_at_open, [None; 3]);
        assert!(!untyped.veto_cfun_at_open);
        assert_eq!(h.record(DNS, 200, Change::Recovered), Some(id));

        // Typed opening diagnosis preserved and expires cleanly.
        let typed = diagnosis::diagnose(&OpeningSnapshot {
            incident_id: 2,
            scope: DiagnosisScope::Dns,
            signals: &[
                Signal { id: 77, kind: SignalKind::DnsFail, age_ms: 50 },
                Signal { id: 88, kind: SignalKind::GatewayTransportOk, age_ms: 50 },
            ],
            validity_ms: MAX_SIGNAL_AGE_MS,
        });
        let id2 = h
            .record_with_diagnosis(DNS, 300, Change::Opened, [88, 77, 0, 0], &typed)
            .unwrap();
        let s2 = h.summaries().find(|x| x.id == id2).unwrap();
        let d2 = s2.diagnosis_at(310);
        assert_eq!(d2.primary_at_open, CauseCode::Dns);
        assert!(d2.veto_cfun_at_open);
        assert_eq!(d2.ranked_at_open[0].unwrap().supporting_ids, [77, 88]);
        assert_eq!(d2.expires_in_ms, 29_990);
        assert_eq!(s2.diagnosis_at(40_000).expires_in_ms, 0);
    }
}
