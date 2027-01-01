//! Admission model only. No sockets, credentials, redirects or scheduling.
//! One shared ledger across all destinations, families and generations.
use crate::{Family, Generation, Verdict};
use core::net::SocketAddr;
use core::sync::atomic::{AtomicU64, Ordering};

// Tickets are process-local and never serialized. A restored ledger must
// not accept a still-live ticket from any earlier owner, even on the same
// path. Only uniqueness matters, not synchronization of the ledger data.
static NEXT_TICKET: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Dns,
    Tcp,
    Tls,
    HttpsHead,
}

/// ID refers to an immutable approved profile (including DNS question or
/// TLS hostname and HTTP path). Editing a profile must rotate its ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub profile: u64,
    pub peer: SocketAddr,
    pub interface: u32,
    pub check: Check,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    pub target: Target,
    pub deadline_ms: u32,
    pub response_bytes: u32,
    /// Conservative upper bound, including request and protocol overhead.
    /// Zero means unknown and cannot be admitted.
    pub wire_bytes: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    pub generation: Generation,
    pub family: Family,
    pub interface: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Denied {
    Disabled,
    NotApproved,
    NoPath,
    InvalidLimits,
    Busy,
    Budget,
    Storage,
    Clock,
}

/// Non-cloneable: the caller must stop I/O before consuming this ticket.
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket {
    serial: u64,
    path: Path,
    approval: Approval,
    expires: u64,
}

impl Ticket {
    pub fn expires_at(&self) -> u64 {
        self.expires
    }

    pub fn limits(&self) -> Approval {
        self.approval
    }
}

/// A fixed 24-hour accounting window, not a rolling rate estimate.
/// A cold start without trustworthy carry-over grants no allowance for
/// 24 hours. Do not instantiate a fresh ledger on a path or profile change.
pub struct Ledger<J> {
    journal: J,
    checkpoint: Option<Checkpoint>,
    prepaid: u64,
    failed: bool,
    limit: u64,
    remaining: u64,
    start: u64,
    latest: u64,
    serial: u64,
    busy: bool,
}

const DAY: u64 = 86_400_000;

/// Exclusive ownership is required for the lifetime of the ledger.
/// A commit may report success only after the new snapshot is durable.
pub trait Journal {
    type Error;
    fn load(&self) -> Result<Option<Checkpoint>, Self::Error>;
    fn commit(&mut self, next: Checkpoint) -> Result<(), Self::Error>;
}

/// No identifiers, endpoints or wall clock. Paired complements detect
/// accidental damage, not malicious replacement or backup rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    limit: u64,
    unreserved: u64,
}

impl Checkpoint {
    pub fn encode(self) -> [u8; 40] {
        let mut bytes = [0; 40];
        bytes[..8].copy_from_slice(b"CCBUDG01");
        for (chunk, word) in bytes[8..].as_chunks_mut::<8>().0.iter_mut().zip([
            self.limit,
            !self.limit,
            self.unreserved,
            !self.unreserved,
        ]) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 40 || &bytes[..8] != b"CCBUDG01" {
            return None;
        }
        let mut words = bytes[8..].as_chunks::<8>().0.iter();
        let mut read = || words.next().copied().map(u64::from_le_bytes);
        let limit = read()?;
        if read()? != !limit {
            return None;
        }
        let unreserved = read()?;
        (read()? == !unreserved && unreserved <= limit).then_some(Self { limit, unreserved })
    }
}

fn validate(a: Approval, requested: Target, path: Path) -> Result<(), Denied> {
    if requested != a.target || requested.profile == 0 || requested.peer.port() == 0 {
        return Err(Denied::NotApproved);
    }
    if path.interface == 0
        || path.interface != requested.interface
        || requested.peer.is_ipv4() != (path.family == Family::V4)
        || requested.peer.ip().is_unspecified()
        || requested.peer.ip().is_multicast()
        || requested.peer.ip().is_loopback()
        || match requested.peer {
            SocketAddr::V4(v4) => v4.ip().is_broadcast() || v4.ip().is_link_local(),
            SocketAddr::V6(v6) => {
                v6.ip().to_ipv4_mapped().is_some()
                    || v6.ip().is_unicast_link_local()
                    || v6.scope_id() != 0
            }
        }
    {
        return Err(Denied::NoPath);
    }
    if !(1..=5_000).contains(&a.deadline_ms)
        || !(1..=16_384).contains(&a.response_bytes)
        || a.wire_bytes <= a.response_bytes
    {
        return Err(Denied::InvalidLimits);
    }
    Ok(())
}

/// Inert round-robin proposals only. Admission still requires a fresh
/// approval, a live wire-cost guard and the shared durable ledger.
#[derive(Default)]
pub struct Schedule {
    profiles: [Option<Approval>; 16],
    count: usize,
    cursor: usize,
    latest: u64,
    next: Option<u64>,
    interval: u64,
}

impl Schedule {
    /// Revoke the old schedule even if its replacement is invalid.
    pub fn configure(
        &mut self,
        now: u64,
        interval: u64,
        profiles: &[Approval],
    ) -> Result<(), Denied> {
        *self = Self {
            latest: self.latest,
            ..Self::default()
        };
        if now < self.latest {
            return Err(Denied::Clock);
        }
        self.latest = now;
        if profiles.is_empty() {
            return Ok(());
        }
        if interval == 0 || profiles.len() > self.profiles.len() {
            return Err(Denied::InvalidLimits);
        }
        for (i, a) in profiles.iter().enumerate() {
            if a.target.profile == 0
                || profiles[..i]
                    .iter()
                    .any(|b| b.target.profile == a.target.profile)
            {
                return Err(Denied::NotApproved);
            }
        }
        self.next = Some(now.checked_add(interval).ok_or(Denied::Clock)?);
        self.interval = interval;
        self.count = profiles.len();
        for (entry, a) in self.profiles.iter_mut().zip(profiles) {
            *entry = Some(*a);
        }
        Ok(())
    }

    /// Cached lookup only. No catch-up bursts after suspend or denial.
    pub fn due(
        &mut self,
        now: u64,
        mut bound: impl FnMut(Target) -> Option<(Path, u32)>,
    ) -> Result<Option<(Approval, Path)>, Denied> {
        if now < self.latest {
            return Err(Denied::Clock);
        }
        self.latest = now;
        if self.next.is_none_or(|next| now < next) {
            return Ok(None);
        }
        self.next = now.checked_add(self.interval);
        if self.next.is_none() {
            return Err(Denied::Clock);
        }
        for _ in 0..self.count {
            let slot = self.cursor;
            self.cursor = (slot + 1) % self.count;
            let Some(a) = self.profiles[slot] else {
                continue;
            };
            let Some((path, cost)) = bound(a.target) else {
                continue;
            };
            if cost > 0 && cost <= a.wire_bytes && validate(a, a.target, path).is_ok() {
                return Ok(Some((a, path)));
            }
        }
        Ok(None)
    }
}

impl<J: Journal> Ledger<J> {
    pub fn restore(now: u64, limit: u64, journal: J) -> Result<Self, Denied> {
        let checkpoint = journal.load().map_err(|_| Denied::Storage)?;
        let remaining = checkpoint
            .filter(|saved| saved.limit == limit)
            .map_or(0, |saved| saved.unreserved);
        Ok(Self {
            journal,
            checkpoint,
            prepaid: 0,
            failed: false,
            limit,
            remaining,
            start: now,
            latest: now,
            serial: 0,
            busy: false,
        })
    }

    // At most sixteen successful checkpoints per fixed window. Never
    // refund unused prepaid credit after a crash or across a window edge.
    fn reserve(&mut self, cost: u64) -> Result<(), Denied> {
        let after = self.remaining.checked_sub(cost).ok_or(Denied::Budget)?;
        match self.journal.load() {
            Ok(saved) if saved == self.checkpoint => {}
            _ => {
                self.failed = true;
                return Err(Denied::Storage);
            }
        }
        if cost > self.prepaid {
            let available = self.remaining - self.prepaid;
            let block = (cost - self.prepaid)
                .max(self.limit.div_ceil(16))
                .min(available);
            let next = Checkpoint {
                limit: self.limit,
                unreserved: available - block,
            };
            // An error after rename may leave either value on disk. Stop
            // until a fresh owner reloads it; do not retry on every tick.
            self.failed = true;
            self.journal.commit(next).map_err(|_| Denied::Storage)?;
            self.checkpoint = Some(next);
            self.failed = false;
            self.prepaid += block;
        }
        self.prepaid -= cost;
        self.remaining = after;
        Ok(())
    }

    pub fn admit(
        &mut self,
        now: u64,
        approval: Option<Approval>,
        requested: Target,
        bound: Option<Path>,
    ) -> Result<Ticket, Denied> {
        if now < self.latest {
            return Err(Denied::Clock);
        }
        self.latest = now;
        let a = approval.ok_or(Denied::Disabled)?;
        let path = bound.ok_or(Denied::NoPath)?;
        validate(a, requested, path)?;
        if self.busy {
            return Err(Denied::Busy);
        }
        if self.failed {
            return Err(Denied::Storage);
        }
        if now - self.start >= DAY {
            self.start = now;
            self.remaining = self.limit;
            self.prepaid = 0;
        }
        let expires = now.checked_add(a.deadline_ms.into()).ok_or(Denied::Clock)?;
        let serial = NEXT_TICKET
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Denied::Budget)?;
        self.reserve(a.wire_bytes.into())?;
        self.serial = serial;
        self.busy = true;
        Ok(Ticket {
            serial,
            path,
            approval: a,
            expires,
        })
    }

    /// Charge the whole reservation even on cancellation. A timeout never
    /// frees the slot until the caller has actually stopped the operation.
    pub fn finish(
        &mut self,
        ticket: Ticket,
        now: u64,
        current: Option<Path>,
        current_approval: Option<Approval>,
        result: Option<bool>,
    ) -> Verdict {
        if !self.busy || ticket.serial != self.serial {
            return Verdict::Unverified;
        }
        self.busy = false;
        let regressed = now < self.latest;
        self.latest = self.latest.max(now);
        if regressed
            || now >= ticket.expires
            || current != Some(ticket.path)
            || current_approval != Some(ticket.approval)
        {
            return Verdict::Unverified;
        }
        match result {
            Some(true) => Verdict::Verified,
            Some(false) => Verdict::Failed,
            None => Verdict::Unverified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Memory {
        saved: Option<Checkpoint>,
        reads: core::cell::Cell<u32>,
        writes: u32,
        fail_after: Option<bool>,
        fail_load: bool,
    }

    impl Journal for Memory {
        type Error = ();
        fn load(&self) -> Result<Option<Checkpoint>, ()> {
            self.reads.set(self.reads.get() + 1);
            if self.fail_load {
                return Err(());
            }
            Ok(self.saved)
        }
        fn commit(&mut self, next: Checkpoint) -> Result<(), ()> {
            self.writes += 1;
            if self.fail_after == Some(false) {
                return Err(());
            }
            self.saved = Some(next);
            if self.fail_after == Some(true) {
                return Err(());
            }
            Ok(())
        }
    }

    type Ledger = super::Ledger<Memory>;
    impl Ledger {
        fn new(now: u64, limit: u64, remaining: Option<u64>) -> Self {
            Self::restore(
                now,
                limit,
                Memory {
                    saved: remaining.map(|unreserved| Checkpoint { limit, unreserved }),
                    ..Memory::default()
                },
            )
            .unwrap()
        }
    }

    #[test]
    fn v7_03_schedule_never_catches_up_or_spends_on_unknown_cost() {
        let (a, p) = fixture();
        let mut b = a;
        b.target.profile = 2;
        let mut s = Schedule::default();
        let ready = |_: Target| Some((p, a.wire_bytes));
        assert_eq!(s.due(0, ready), Ok(None));
        s.configure(1, 1000, &[a, b]).unwrap();
        assert_eq!(s.due(1000, ready), Ok(None));
        assert_eq!(s.due(1001, |_| None), Ok(None));
        assert_eq!(s.due(1002, ready), Ok(None));
        assert_eq!(s.due(2001, |_| Some((p, 0))), Ok(None));
        assert_eq!(s.due(3001, |_| Some((p, a.wire_bytes + 1))), Ok(None));
        let mut wrong = p;
        wrong.interface += 1;
        assert_eq!(s.due(4001, |_| Some((wrong, 1))), Ok(None));
        assert_eq!(s.due(DAY, ready), Ok(Some((a, p))));
        assert_eq!(s.due(DAY, ready), Ok(None));
        assert_eq!(s.due(DAY - 1, ready), Err(Denied::Clock));
        assert_eq!(s.due(DAY + 1000, ready), Ok(Some((b, p))));
        s.configure(DAY + 1001, 0, &[]).unwrap();
        assert_eq!(s.due(2 * DAY, ready), Ok(None));
    }

    #[test]
    fn v7_03_invalid_reconfiguration_revokes_previous_schedule() {
        let (a, p) = fixture();
        let mut s = Schedule::default();
        s.configure(0, 1000, &[a]).unwrap();
        assert!(s.configure(1, 1000, &[a, a]).is_err());
        assert_eq!(s.due(2000, |_| Some((p, 1))), Ok(None));
        assert!(s.configure(2001, 0, &[a]).is_err());
        assert!(s.configure(2002, 1000, &[a; 17]).is_err());
        assert!(s.configure(u64::MAX, 1000, &[a]).is_err());
    }

    #[test]
    fn v7_03_old_ticket_cannot_finish_a_restored_ledgers_check() {
        let (a, p) = fixture();
        let mut old = Ledger::new(0, 32768, Some(32768));
        let stale = old.admit(1, Some(a), a.target, Some(p)).unwrap();
        let mut next = Ledger::restore(2, 32768, old.journal).unwrap();
        let current = next.admit(3, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(
            next.finish(stale, 4, Some(p), Some(a), Some(true)),
            Verdict::Unverified
        );
        assert_eq!(next.admit(5, Some(a), a.target, Some(p)), Err(Denied::Busy));
        assert_eq!(
            next.finish(current, 6, Some(p), Some(a), Some(false)),
            Verdict::Failed
        );
    }

    #[test]
    fn v7_03_checkpoint_rejects_short_long_and_single_bit_damage() {
        let checkpoint = Checkpoint {
            limit: u64::MAX,
            unreserved: 12345,
        };
        let bytes = checkpoint.encode();
        assert_eq!(Checkpoint::decode(&bytes), Some(checkpoint));
        for length in 0..40 {
            assert_eq!(Checkpoint::decode(&bytes[..length]), None);
        }
        let mut extra = [0; 41];
        extra[..40].copy_from_slice(&bytes);
        assert_eq!(Checkpoint::decode(&extra), None);
        for bit in 0..320 {
            let mut damaged = bytes;
            damaged[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(Checkpoint::decode(&damaged), None);
        }
        assert_eq!(
            Checkpoint::decode(
                &Checkpoint {
                    limit: 1,
                    unreserved: 2
                }
                .encode()
            ),
            None
        );
    }

    #[test]
    fn v7_03_crash_during_reservation_never_grants_a_ticket() {
        let (a, p) = fixture();
        for after in [false, true] {
            let mut l = Ledger::new(0, 32768, Some(32768));
            l.journal.fail_after = Some(after);
            assert_eq!(l.admit(1, Some(a), a.target, Some(p)), Err(Denied::Storage));
            assert_eq!(
                l.admit(DAY, Some(a), a.target, Some(p)),
                Err(Denied::Storage)
            );
            assert_eq!(l.journal.writes, 1);
            assert!(!l.busy);
            l.journal.fail_after = None;
            let restored = Ledger::restore(0, 32768, l.journal).unwrap();
            assert_eq!(restored.remaining, if after { 30720 } else { 32768 });
        }
    }

    #[test]
    fn v7_03_restart_forfeits_unused_credit_and_never_resets_on_limit_change() {
        let (a, p) = fixture();
        let mut l = Ledger::new(0, 65536, Some(65536));
        let _in_flight = l.admit(1, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(l.prepaid, 3072);
        let restored = Ledger::restore(0, 65536, l.journal).unwrap();
        assert_eq!(restored.remaining, 61440);
        assert_eq!(restored.prepaid, 0);
        let mut changed = Ledger::restore(0, 131072, restored.journal).unwrap();
        assert_eq!(
            changed.admit(DAY - 1, Some(a), a.target, Some(p)),
            Err(Denied::Budget)
        );
        assert!(changed.admit(DAY, Some(a), a.target, Some(p)).is_ok());
    }

    #[test]
    fn v7_03_many_checks_use_bounded_checkpoints_and_discard_old_credit() {
        let (a, p) = fixture();
        let mut l = Ledger::new(0, 1024 * 1024, Some(1024 * 1024));
        for i in 0..1023 {
            let t = l.admit(i, Some(a), a.target, Some(p)).unwrap();
            l.finish(t, i, Some(p), Some(a), None);
        }
        assert_eq!(l.journal.writes, 16);
        assert_eq!(l.prepaid, 1024);
        assert_eq!(l.journal.saved.unwrap().unreserved, 0);
        let _t = l.admit(DAY, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(l.journal.writes, 17);
        assert_eq!(l.journal.saved.unwrap().unreserved, 15 * 65536);
    }
    fn fixture() -> (Approval, Path) {
        let target = Target {
            profile: 1,
            peer: "192.0.2.1:53".parse().unwrap(),
            interface: 3,
            check: Check::Dns,
        };
        (
            Approval {
                target,
                deadline_ms: 500,
                response_bytes: 512,
                wire_bytes: 1024,
            },
            Path {
                generation: Generation {
                    boot_epoch: 1,
                    sim: 1,
                    bearer: 1,
                    mode: 1,
                },
                family: Family::V4,
                interface: 3,
            },
        )
    }

    #[test]
    fn v7_03_ambiguous_peers_cannot_cross_families_or_interfaces() {
        let (mut a, mut p) = fixture();
        let mut ledger = Ledger::new(0, 1024, Some(1024));
        for peer in [
            "255.255.255.255:53",
            "169.254.1.1:53",
            "[::ffff:192.0.2.1]:53",
            "[fe80::1]:53",
            "[2001:db8::1%4]:53",
        ] {
            a.target.peer = peer.parse().unwrap();
            p.family = if a.target.peer.is_ipv4() {
                Family::V4
            } else {
                Family::V6
            };
            assert_eq!(
                ledger.admit(1, Some(a), a.target, Some(p)),
                Err(Denied::NoPath)
            );
        }
        a.target.peer = "[2001:db8::1]:53".parse().unwrap();
        let ticket = ledger.admit(2, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(
            ledger.finish(ticket, 3, Some(p), Some(a), Some(true)),
            Verdict::Verified
        );
    }

    #[test]
    fn v7_03_dns_failure_is_not_a_transport_incident() {
        use crate::incidents::{Change, Key, Reducer, Service};
        let (a, p) = fixture();
        let mut ledger = Ledger::new(0, 3072, Some(3072));
        let dns = Key {
            family: p.family,
            generation: p.generation,
            vantage: crate::Vantage::Gateway,
            service: Service::Dns,
        };
        let transport = Key {
            service: Service::Transport,
            ..dns
        };
        let mut dns_state = Reducer::new(dns, 10_000, 5_000);
        let mut transport_state = Reducer::new(transport, 10_000, 5_000);
        for at in [1, 5001, 10001] {
            let t = ledger.admit(at, Some(a), a.target, Some(p)).unwrap();
            let verdict = ledger.finish(t, at + 1, Some(p), Some(a), Some(false));
            assert_eq!(
                dns_state.observe(dns, at + 1, verdict),
                (at == 10001).then_some(Change::Opened)
            );
            assert_eq!(transport_state.observe(dns, at + 1, verdict), None);
            assert_eq!(
                transport_state.observe(transport, at + 1, Verdict::Verified),
                None
            );
        }
        assert_eq!(transport_state.rotate(dns), None);
    }

    #[test]
    fn v7_03_no_approval_no_bearer_or_wrong_destination_never_spends() {
        let (a, p) = fixture();
        let mut l = Ledger::new(0, 1024, Some(1024));
        assert_eq!(l.admit(1, None, a.target, Some(p)), Err(Denied::Disabled));
        assert_eq!(l.admit(2, Some(a), a.target, None), Err(Denied::NoPath));
        for target in [
            Target {
                profile: 2,
                ..a.target
            },
            Target {
                check: Check::Tcp,
                ..a.target
            },
            Target {
                peer: "192.0.2.2:53".parse().unwrap(),
                ..a.target
            },
        ] {
            assert_eq!(
                l.admit(3, Some(a), target, Some(p)),
                Err(Denied::NotApproved)
            );
        }
        for path in [
            Path { interface: 4, ..p },
            Path {
                family: Family::V6,
                ..p
            },
        ] {
            assert_eq!(
                l.admit(4, Some(a), a.target, Some(path)),
                Err(Denied::NoPath)
            );
        }
        for bad in [
            Approval { wire_bytes: 0, ..a },
            Approval {
                deadline_ms: 5001,
                ..a
            },
            Approval {
                response_bytes: 16385,
                ..a
            },
        ] {
            assert_eq!(
                l.admit(5, Some(bad), a.target, Some(p)),
                Err(Denied::InvalidLimits)
            );
        }
        assert_eq!(l.remaining, 1024);
    }

    #[test]
    fn v7_03_restart_deadline_and_cancellation_cannot_mint_budget() {
        let (a, p) = fixture();
        let mut l = Ledger::new(0, 1024, None);
        let request = |l: &mut Ledger, t| l.admit(t, Some(a), a.target, Some(p));
        assert_eq!(request(&mut l, DAY - 1), Err(Denied::Budget));
        let t = request(&mut l, DAY).unwrap();
        assert_eq!(request(&mut l, DAY + 500), Err(Denied::Busy));
        assert_eq!(
            l.finish(t, DAY + 500, Some(p), Some(a), Some(true)),
            Verdict::Unverified
        );
        assert_eq!(request(&mut l, DAY + 501), Err(Denied::Budget));
        assert_eq!(request(&mut l, 0), Err(Denied::Clock));
        let t = request(&mut l, 2 * DAY).unwrap();
        assert_eq!(
            l.finish(t, 2 * DAY + 1, Some(p), Some(a), None),
            Verdict::Unverified
        );
        assert_eq!(l.remaining, 0);
    }

    #[test]
    fn v7_03_service_results_require_current_path_and_approval() {
        let (a, p) = fixture();
        let mut l = Ledger::new(0, 4096, Some(4096));
        let mut changed = p;
        changed.generation.bearer += 1;
        for (path, approval, expected) in [
            (changed, Some(a), Verdict::Unverified),
            (p, None, Verdict::Unverified),
            (p, Some(a), Verdict::Failed),
        ] {
            let t = l.admit(10, Some(a), a.target, Some(p)).unwrap();
            assert_eq!(l.finish(t, 10, Some(path), approval, Some(false)), expected);
        }
        let tls = Approval {
            target: Target {
                profile: 2,
                check: Check::Tls,
                peer: "192.0.2.1:443".parse().unwrap(),
                ..a.target
            },
            ..a
        };
        let t = l.admit(11, Some(tls), tls.target, Some(p)).unwrap();
        assert_eq!(
            l.finish(t, 12, Some(p), Some(tls), Some(true)),
            Verdict::Verified
        );
        assert_eq!(l.admit(13, Some(a), a.target, Some(p)), Err(Denied::Budget));
    }

    #[test]
    fn v7_03_prepaid_rereads_checkpoint_without_writes_and_blocks_mismatch() {
        let (a, p) = fixture();
        // 16_384 / 16 = 1_024? Make limit 32_768 so block = 2_048 -> 1 commit funds 2 tickets of 1_024.
        let mut l = Ledger::new(0, 32_768, Some(32_768));
        let reads_at_restore = l.journal.reads.get();
        let t1 = l.admit(1, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(l.journal.writes, 1);
        assert_eq!(l.journal.reads.get(), reads_at_restore + 1);
        assert_eq!(l.finish(t1, 2, Some(p), Some(a), Some(true)), Verdict::Verified);

        // Second ticket uses prepaid credit: rereads checkpoint, zero extra writes.
        let t2 = l.admit(3, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(l.journal.writes, 1);
        assert_eq!(l.journal.reads.get(), reads_at_restore + 2);
        assert_eq!(l.finish(t2, 4, Some(p), Some(a), Some(true)), Verdict::Verified);

        // Another block committed (prepaid = 0), then external checkpoint drift before prepaid hit.
        let t3 = l.admit(5, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(l.journal.writes, 2);
        assert_eq!(l.finish(t3, 6, Some(p), Some(a), Some(true)), Verdict::Verified);

        let expected = l.journal.saved;
        l.journal.saved = Some(Checkpoint {
            limit: 32_768,
            unreserved: 32_768,
        });
        assert_eq!(l.admit(7, Some(a), a.target, Some(p)), Err(Denied::Storage));
        assert_eq!(l.journal.writes, 2);
        assert!(!l.busy);

        // Even restoring the old checkpoint leaves the ledger locked until reopened.
        l.journal.saved = expected;
        assert_eq!(l.admit(8, Some(a), a.target, Some(p)), Err(Denied::Storage));
        assert_eq!(l.admit(DAY, Some(a), a.target, Some(p)), Err(Denied::Storage));

        // Read error on prepaid path also fails closed permanently.
        let mut l2 = Ledger::new(0, 32_768, Some(32_768));
        let t = l2.admit(1, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(l2.finish(t, 2, Some(p), Some(a), Some(true)), Verdict::Verified);
        l2.journal.fail_load = true;
        assert_eq!(l2.admit(3, Some(a), a.target, Some(p)), Err(Denied::Storage));
        l2.journal.fail_load = false;
        assert_eq!(l2.admit(4, Some(a), a.target, Some(p)), Err(Denied::Storage));
    }
}
