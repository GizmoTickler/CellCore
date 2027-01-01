//! Gateway probe evidence is separate from v6 usability and recovery counters.
//! No I/O, no timers, and no locks held across awaits.

use super::liveness::{LIVENESS_PROBE_TIMEOUT, liveness_probe_interval_ms};
use crate::state::{AppState, mono_ms};
use cellcore_model::incidents::{History, Key, Reducer, Service};
use cellcore_model::{
    Dispatch, Family, Generation, Layer, ProbeSlot, Reply, Scope, Vantage, Verdict,
};
use std::sync::{
    Arc, LazyLock, Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WanEvidence {
    pub family: Family,
    pub vantage: Vantage,
    pub verdict: Verdict,
    pub age_ms: Option<u64>,
    pub expires_in_ms: Option<u64>,
}

#[derive(Default)]
struct Bearer {
    recent: [(u64, u64); 4],
    generation: u64,
    slot: ProbeSlot,
    pending: Option<(Dispatch, u64)>,
    track: Option<(Key, Reducer)>,
}

impl Bearer {
    fn nearby(&self, now: u64) -> [u64; 4] {
        self.recent.map(|(at, id)| {
            if now.checked_sub(at).is_some_and(|age| age <= 30_000) {
                id
            } else {
                0
            }
        })
    }
}

/// Capture before entering the event store. Never nest its lock with CACHE.
pub(crate) struct EventStamp {
    at: u64,
    generations: [Generation; 2],
}

pub(crate) fn event_stamp(kind: crate::obs::EventKind) -> Option<EventStamp> {
    use crate::obs::EventKind::*;
    match kind {
        Handover | BandChange | RatChange | CaChange | RegistrationLost | RegistrationRegained
        | BearerChange | FailoverStart | FailoverEnd | ThermalThrottle | AntennaDegraded
        | SarBackoff => Some(cache().stamp(mono_ms())),
        _ => None,
    }
}

impl EventStamp {
    pub(crate) fn published(self, id: u64) {
        cache().remember(self, id);
    }
}

#[derive(Default)]
struct Cache {
    boot: u64,
    sim: u64,
    mode: u64,
    passthrough: bool,
    native: bool,
    v4: Bearer,
    v6: Bearer,
    history: History,
    // Only the existing slot and switch markers, never SIM identifiers.
    markers: Option<(Arc<AtomicI32>, Arc<AtomicU64>)>,
    last_sim: (i32, u64),
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Mutex::default);

fn cache() -> MutexGuard<'static, Cache> {
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    c.sync_sim();
    c
}

/// Preserve atomic reads for existing callers. Serialize edge detection with
/// snapshots so a disconnect/reconnect between two reads cannot reuse proof.
pub(super) struct Connection {
    family: Family,
    up: AtomicBool,
}

impl Connection {
    pub(super) const fn new(family: Family) -> Self {
        Self {
            family,
            up: AtomicBool::new(false),
        }
    }

    pub(super) fn load(&self, ordering: Ordering) -> bool {
        self.up.load(ordering)
    }

    pub(super) fn store(&self, up: bool, ordering: Ordering) {
        let mut c = cache();
        if self.up.swap(up, ordering) != up {
            c.rotate(self.family);
        }
    }
}

impl Cache {
    fn stamp(&self, at: u64) -> EventStamp {
        EventStamp {
            at,
            generations: [Family::V4, Family::V6].map(|f| self.scope(f).generation),
        }
    }

    fn remember(&mut self, stamp: EventStamp, id: u64) {
        for (family, generation) in [Family::V4, Family::V6].into_iter().zip(stamp.generations) {
            if self.scope(family).generation != generation {
                continue;
            }
            // Concurrent emitters can finish out of order. Keep the newest four.
            let recent = &mut self.bearer(family).recent;
            let entry = (stamp.at, id);
            if let Some(i) = recent.iter().position(|&old| old < entry) {
                recent[i..].rotate_right(1);
                recent[i] = entry;
            }
        }
    }

    fn sync_sim(&mut self) {
        if let Some((slot, switched)) = &self.markers {
            let current = (
                slot.load(Ordering::Acquire),
                switched.load(Ordering::Acquire),
            );
            if self.last_sim != current {
                self.last_sim = current;
                self.sim = self.sim.wrapping_add(1);
                self.retire_all();
            }
        }
    }

    fn configure(&mut self, native: bool, passthrough: bool) {
        if (self.native, self.passthrough) != (native, passthrough) {
            self.mode = self.mode.wrapping_add(1);
            self.native = native;
            self.passthrough = passthrough;
            self.retire_all();
        }
    }

    fn bearer(&mut self, family: Family) -> &mut Bearer {
        match family {
            Family::V4 => &mut self.v4,
            Family::V6 => &mut self.v6,
        }
    }

    fn rotate(&mut self, family: Family) {
        self.rotate_at(family, mono_ms());
    }

    fn rotate_at(&mut self, family: Family, now: u64) {
        let bearer = self.bearer(family);
        bearer.generation = bearer.generation.wrapping_add(1);
        self.retire(family, now);
    }

    fn retire_all(&mut self) {
        let now = mono_ms();
        self.retire(Family::V4, now);
        self.retire(Family::V6, now);
    }

    fn retire(&mut self, family: Family, now: u64) {
        let bearer = self.bearer(family);
        bearer.recent = [(0, 0); 4];
        bearer.pending = None;
        if let Some((key, mut reducer)) = bearer.track.take() {
            let next = Key {
                generation: self.scope(family).generation,
                ..key
            };
            if let Some(change) = reducer.rotate(next) {
                self.history.record(key, now, change);
            }
        }
    }

    fn scope(&self, family: Family) -> Scope {
        Scope {
            generation: Generation {
                boot_epoch: self.boot,
                sim: self.sim,
                mode: self.mode,
                bearer: match family {
                    Family::V4 => self.v4.generation,
                    Family::V6 => self.v6.generation,
                },
            },
            family,
            vantage: Vantage::Gateway,
            layer: Layer::Transport,
        }
    }

    fn dispatch(&mut self, family: Family, now: u64, failover: bool) -> Dispatch {
        let scope = self.scope(family);
        let cadence = liveness_probe_interval_ms(failover, false);
        let bearer = self.bearer(family);
        if bearer.pending.is_some()
            && let Some((_, reducer)) = &mut bearer.track
        {
            reducer.interrupt();
        }
        let tag = bearer.slot.dispatch(
            scope,
            now,
            cadence,
            LIVENESS_PROBE_TIMEOUT.as_millis() as u64,
        );
        bearer.pending = Some((tag, cadence));
        tag
    }

    fn receive(&mut self, family: Family, tag: Dispatch, now: u64, ok: bool) -> bool {
        let scope = self.scope(family);
        let bearer = self.bearer(family);
        let Some((pending, cadence)) = bearer.pending else {
            return false;
        };
        if pending != tag {
            return false;
        }
        bearer.pending = None;
        let expired = bearer.slot.verdict(scope, true, now) == Verdict::Stale;
        let valid = bearer.slot.receive(tag, scope, now, Reply::Result(ok));
        let key = Key {
            generation: scope.generation,
            family,
            vantage: Vantage::Gateway,
            service: Service::Transport,
        };
        let (_, reducer) = bearer
            .track
            .get_or_insert_with(|| (key, Reducer::new(key, 10_000, cadence)));
        reducer.set_cadence(cadence);
        if expired {
            reducer.interrupt();
        }
        // A timeout interrupts a streak. Neither a scrape nor a late result
        // can establish a failure or refresh the last valid observation.
        let verdict = if !valid {
            Verdict::Unverified
        } else if ok {
            Verdict::Verified
        } else {
            Verdict::Failed
        };
        if let Some(change) = reducer.observe(key, now, verdict) {
            let nearby = bearer.nearby(now);
            self.history.record_with_context(key, now, change, nearby);
        }
        valid
    }

    fn view(&self, family: Family, vantage: Vantage, connected: bool, now: u64) -> WanEvidence {
        let scope = Scope {
            vantage,
            ..self.scope(family)
        };
        let slot = match family {
            Family::V4 => &self.v4.slot,
            Family::V6 => &self.v6.slot,
        };
        let verdict = if !connected || !self.native {
            Verdict::Disconnected
        } else if family == Family::V4 && self.passthrough && vantage == Vantage::Gateway {
            Verdict::Unsupported
        } else {
            slot.verdict(scope, true, now)
        };
        let (age_ms, expires_in_ms) = match verdict {
            Verdict::Verified | Verdict::Failed | Verdict::Stale => slot
                .snapshot()
                .and_then(|obs| {
                    let age = now.checked_sub(obs.sampled_ms)?;
                    let cellcore_model::Validity::ForMs(ttl) = obs.validity else {
                        return None;
                    };
                    Some((age, ttl.saturating_sub(age)))
                })
                .unzip(),
            _ => (None, None),
        };
        WanEvidence {
            family,
            vantage,
            verdict,
            age_ms,
            expires_in_ms,
        }
    }
}

pub(super) fn begin(state: &AppState) {
    // In-memory only: no sample or token survives a process restart. Also
    // invalidate detached tasks on supervisor restart and modem SSR.
    let mut c = cache();
    c.boot = c.boot.wrapping_add(1);
    c.retire_all();
    c.markers = Some((
        state.last_sim_slot.clone(),
        state.sim_switched_at_ms.clone(),
    ));
}

pub(super) fn configure(native: bool, passthrough: bool) {
    cache().configure(native, passthrough);
}

pub(super) fn replace_bearer(family: Family) {
    cache().rotate(family);
}

pub(super) fn dispatch(family: Family) -> Dispatch {
    let failover = crate::obs::failover::is_active();
    cache().dispatch(family, mono_ms(), failover)
}

pub(super) fn receive(family: Family, tag: Dispatch, ok: bool) {
    cache().receive(family, tag, mono_ms(), ok);
}

/// One lock, one monotonic instant, four bounded-label transport views.
pub(crate) fn wan_evidence() -> [WanEvidence; 4] {
    let c = cache();
    views(&c)
}

pub(crate) fn assurance_paths() -> (bool, [(WanEvidence, Generation); 4]) {
    let c = cache();
    (
        c.native,
        views(&c).map(|v| (v, c.scope(v.family).generation)),
    )
}

pub(crate) fn assurance_history() -> History {
    cache().history.clone()
}

fn views(c: &Cache) -> [WanEvidence; 4] {
    let now = mono_ms();
    let v4 = super::is_wds_v4_connected();
    let v6 = super::is_wds_v6_connected();
    [
        c.view(Family::V4, Vantage::Gateway, v4, now),
        c.view(Family::V4, Vantage::Downstream, v4, now),
        c.view(Family::V6, Vantage::Gateway, v6, now),
        c.view(Family::V6, Vantage::Downstream, v6, now),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use Family::{V4, V6};
    use Vantage::{Downstream, Gateway};
    use Verdict::{Disconnected, Failed, Stale, Unsupported, Unverified, Verified};

    fn connected() -> Cache {
        let mut c = Cache::default();
        c.configure(true, false);
        c
    }

    #[test]
    fn v7_03_event_context_is_bounded_scoped_and_frozen_at_open() {
        let mut c = connected();
        let delayed = c.stamp(10_000);
        c.rotate_at(V4, 10_001);
        c.remember(delayed, 9);
        assert_eq!(c.v4.nearby(10_002), [0; 4]);
        assert_eq!(c.v6.nearby(10_002), [9, 0, 0, 0]);
        for id in [1, 5, 2, 4, 3] {
            c.remember(c.stamp(11_000 + id), id);
        }
        assert_eq!(c.v4.nearby(11_005), [5, 4, 3, 2]);
        assert_eq!(c.v4.nearby(41_004), [5, 4, 0, 0]);
        assert_eq!(c.v4.nearby(11_000), [0; 4]);
        for at in [31_003, 36_003, 41_003] {
            let tag = c.dispatch(V4, at, true);
            assert!(c.receive(V4, tag, at + 1, false));
        }
        c.remember(c.stamp(41_005), 6);
        c.rotate_at(V4, 41_006);
        assert_eq!(c.v4.nearby(41_007), [0; 4]);
        let summary = c.history.summaries().next().unwrap();
        assert_eq!(summary.nearby_event_ids, [5, 4, 0, 0]);
        assert_eq!(summary.end.unwrap().0, 41_006);
    }

    #[test]
    fn v7_03_event_context_excludes_private_and_unrelated_kinds() {
        use crate::obs::EventKind::*;
        for kind in [
            SmsReceived,
            LoginThrottled,
            PublicIpChange,
            Certificate,
            DaemonStart,
        ] {
            assert!(event_stamp(kind).is_none());
        }
        assert!(event_stamp(Handover).is_some());
    }

    #[test]
    fn v7_03_only_distinct_completions_drive_incidents() {
        use cellcore_model::incidents::Change;
        let mut c = connected();
        for now in [10, 5010, 10010] {
            let tag = c.dispatch(V4, now, true);
            assert!(c.receive(V4, tag, now + 1, false));
            assert!(!c.receive(V4, tag, now + 2, false));
            let _ = c.view(V4, Gateway, true, now + 3);
            let _ = c.view(V4, Downstream, true, now + 4);
        }
        assert_eq!(c.history.cursor(), 1);
        let other = c.dispatch(V6, 11000, true);
        assert!(c.receive(V6, other, 11001, true));
        for now in [15010, 19010] {
            let tag = c.dispatch(V4, now, true);
            assert!(c.receive(V4, tag, now + 1, true));
        }
        assert_eq!(c.history.cursor(), 1);
        let tag = c.dispatch(V4, 20010, true);
        assert!(c.receive(V4, tag, 20011, true));
        assert_eq!(c.history.since(1).next().unwrap().change, Change::Recovered);
        for now in [25010, 30010, 35010] {
            let tag = c.dispatch(V4, now, true);
            assert!(c.receive(V4, tag, now + 1, false));
        }
        let late = c.dispatch(V4, 36000, true);
        c.rotate_at(V4, 36001);
        assert!(!c.receive(V4, late, 36002, true));
        assert_eq!(c.history.since(3).next().unwrap().change, Change::Retired);
        assert_eq!(c.history.cursor(), 4);
    }

    #[test]
    fn v7_03_do_not_bridge_expired_or_superseded_samples() {
        for gap in [false, true] {
            let mut c = connected();
            for at in [10, 5010] {
                let tag = c.dispatch(V4, at, true);
                assert!(c.receive(V4, tag, at + 1, false));
            }
            let missing = (!gap).then(|| c.dispatch(V4, 9000, true));
            let next = if gap { 20010 } else { 10010 };
            let current = c.dispatch(V4, next, true);
            if let Some(old) = missing {
                assert!(!c.receive(V4, old, next + 1, true));
            }
            assert!(c.receive(V4, current, next + 2, false));
            assert_eq!(c.history.cursor(), 0);
            for at in [next + 5000, next + 10000] {
                let tag = c.dispatch(V4, at, true);
                assert!(c.receive(V4, tag, at + 2, false));
            }
            assert_eq!(c.history.cursor(), 1);
        }
    }

    #[test]
    fn v7_03_timeouts_and_cadence_changes_break_streaks() {
        let mut c = connected();
        for (now, active, delay) in [
            (10, true, 1),
            (5010, true, 1),
            (10010, true, 3000),
            (15010, true, 1),
            (20010, true, 1),
            (25010, false, 1),
            (85010, false, 1),
        ] {
            let tag = c.dispatch(V6, now, active);
            assert_eq!(c.receive(V6, tag, now + delay, false), delay < 3000);
        }
        assert_eq!(c.history.cursor(), 0);
        let tag = c.dispatch(V6, 145010, false);
        assert!(c.receive(V6, tag, 145011, false));
        assert_eq!(c.history.cursor(), 1);
        for at in [150010, 155010] {
            let tag = c.dispatch(V6, at, false);
            assert!(c.receive(V6, tag, at + 1, true));
        }
        assert_eq!(c.history.cursor(), 1);
        let tag = c.dispatch(V6, 210010, false);
        assert!(c.receive(V6, tag, 210011, true));
        assert_eq!(c.history.cursor(), 2);
    }

    #[test]
    fn v7_01_reconnect_rotates_only_its_family() {
        let mut c = connected();
        for family in [V4, V6] {
            let tag = c.dispatch(family, 100, true);
            assert!(c.receive(family, tag, 101, true));
        }
        let old = c.view(V4, Gateway, true, 102);
        let late = c.dispatch(V4, 103, true);
        c.rotate(V4);
        assert_eq!(c.view(V4, Gateway, false, 104).verdict, Disconnected);
        assert!(!c.receive(V4, late, 105, true));
        assert_eq!(c.view(V4, Gateway, true, 106).verdict, Unverified);
        assert_eq!(c.view(V4, Gateway, true, 106).age_ms, None);
        assert_eq!(c.view(V6, Gateway, true, 106).verdict, Verified);
        assert_eq!(old.verdict, Verified);
        assert_eq!(old.age_ms, Some(1));
    }

    #[test]
    fn v7_01_passthrough_is_not_customer_verification() {
        let mut c = connected();
        let tag = c.dispatch(V4, 100, false);
        assert!(c.receive(V4, tag, 101, true));
        let late = c.dispatch(V4, 102, false);
        c.configure(true, true);
        assert!(!c.receive(V4, late, 103, true));
        let tag6 = c.dispatch(V6, 104, false);
        assert!(c.receive(V6, tag6, 105, true));
        assert_eq!(c.view(V6, Gateway, true, 106).verdict, Verified);
        assert_eq!(c.view(V4, Gateway, true, 106).verdict, Unsupported);
        assert_eq!(c.view(V4, Gateway, false, 106).verdict, Disconnected);
        for family in [V4, V6] {
            let client = c.view(family, Downstream, true, 106);
            assert_eq!(client.verdict, Unverified);
            assert_eq!(client.age_ms, None);
        }
        c.configure(true, false);
        assert_eq!(c.view(V4, Gateway, true, 107).verdict, Unverified);
    }

    #[test]
    fn v7_01_cached_sim_markers_and_restart_reject_late_success() {
        let mut c = connected();
        let slot = Arc::new(AtomicI32::new(1));
        let switched = Arc::new(AtomicU64::new(0));
        c.markers = Some((slot.clone(), switched.clone()));
        c.sync_sim();
        for change in 0..3 {
            let good = c.dispatch(V4, 100, false);
            assert!(c.receive(V4, good, 101, true));
            let late = c.dispatch(V4, 102, false);
            match change {
                0 => slot.store(2, Ordering::Release),
                1 => switched.store(103, Ordering::Release),
                _ => c.boot += 1,
            }
            c.sync_sim();
            assert!(!c.receive(V4, late, 104, true));
            assert_eq!(c.view(V4, Gateway, true, 105).verdict, Unverified);
        }
    }

    #[test]
    fn v7_01_dispatch_cadence_timeout_and_age() {
        for (active, ttl) in [(true, 13_000), (false, 123_000)] {
            let mut c = connected();
            let tag = c.dispatch(V4, 1, active);
            assert!(c.receive(V4, tag, 10, false));
            let missed = c.dispatch(V4, 12, !active);
            assert!(!c.receive(V4, missed, 3012, true));
            let fresh = c.view(V4, Gateway, true, 10);
            assert_eq!(fresh.verdict, Failed);
            assert_eq!(fresh.age_ms, Some(0));
            assert_eq!(fresh.expires_in_ms, Some(ttl));
            let decaying = c.view(V4, Gateway, true, 9 + ttl);
            assert_eq!(decaying.verdict, Failed);
            assert_eq!(decaying.age_ms, Some(ttl - 1));
            assert_eq!(decaying.expires_in_ms, Some(1));
            let expired = c.view(V4, Gateway, true, 10 + ttl);
            assert_eq!(expired.verdict, Stale);
            assert_eq!(expired.age_ms, Some(ttl));
            assert_eq!(expired.expires_in_ms, Some(0));
            let overdue = c.view(V4, Gateway, true, 50 + ttl);
            assert_eq!(overdue.verdict, Stale);
            assert_eq!(overdue.age_ms, Some(ttl + 40));
            assert_eq!(overdue.expires_in_ms, Some(0));
            let absent = c.view(V4, Downstream, true, 10);
            assert_eq!(absent.verdict, Unverified);
            assert_eq!(absent.age_ms, None);
            assert_eq!(absent.expires_in_ms, None);
            let disconnected = c.view(V4, Gateway, false, 10);
            assert_eq!(disconnected.verdict, Disconnected);
            assert_eq!(disconnected.age_ms, None);
            assert_eq!(disconnected.expires_in_ms, None);
        }
    }
}
