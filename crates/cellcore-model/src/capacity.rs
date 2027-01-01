//! Pure `#![no_std]` directional rate and 16-context passive capacity model.
//! Never equates PHY ceiling with sustainable customer throughput, and abstains
//! on idle, sparse, subsecond, unscheduled, or counter-reset observations.

use crate::Generation;

/// Maximum per-generation cell/direction contexts tracked simultaneously.
pub const MAX_CONTEXTS: usize = 16;
/// Minimum contiguous 1-2s demand-qualified intervals required before
/// emitting a sustainable throughput median and observed min/max range.
pub const MIN_QUALIFIED_SAMPLES: u32 = 5;
/// Maximum stale counter age (milliseconds) allowed for observed rates.
pub const MAX_COUNTER_AGE_MS: u64 = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Downlink,
    Uplink,
}

impl Direction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Downlink => "downlink",
            Self::Uplink => "uplink",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateBasis {
    PrimaryInterfaceCounter,
    ObservedCounter,
    ScheduledGrant,
    SustainedLoad,
    Unavailable,
}

impl RateBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryInterfaceCounter => "primaryInterfaceCounter",
            Self::ObservedCounter => "observedCounter",
            Self::ScheduledGrant => "scheduledGrant",
            Self::SustainedLoad => "sustainedLoad",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    None,
    Low,
    Medium,
    High,
}

impl Confidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectionalRate {
    pub delivered_bps: Option<u64>,
    pub scheduled_bps: Option<u64>,
    pub sustainable_bps: Option<u64>,
    pub sustainable_range_bps: Option<(u64, u64)>,
    pub basis: RateBasis,
    pub age_ms: Option<u64>,
    pub qualified_samples: u32,
    pub confidence: Confidence,
}

/// Evaluate a primary cellular interface counter snapshot without claiming
/// scheduled grants or sustainable throughput. Rejects samples older than
/// 2,000 ms, future timestamps, interface mismatches, down interfaces, and
/// ambiguous zero/reset readings.
pub fn observe_primary_counter(
    now_wall_ms: u64,
    sample_wall_ms: Option<u64>,
    primary_matches: bool,
    iface_up: bool,
    bytes_total: u64,
    bps: u64,
) -> Option<DirectionalRate> {
    let ts = sample_wall_ms?;
    if ts > now_wall_ms {
        return None;
    }
    let age_ms = now_wall_ms - ts;
    if age_ms > MAX_COUNTER_AGE_MS || !primary_matches || !iface_up || bytes_total == 0 || bps == 0 {
        return None;
    }
    Some(DirectionalRate {
        delivered_bps: Some(bps),
        scheduled_bps: None,
        sustainable_bps: None,
        sustainable_range_bps: None,
        basis: RateBasis::PrimaryInterfaceCounter,
        age_ms: Some(age_ms),
        qualified_samples: 0,
        confidence: Confidence::None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacitySample {
    pub generation: Generation,
    pub context_id: u64,
    pub direction: Direction,
    pub now_ms: u64,
    pub delta_ms: u64,
    pub counter_bytes: Option<u64>,
    pub demand_qualified: bool,
    pub schedule_fresh: bool,
    pub scheduled_bps: Option<u64>,
    pub mimo_rank: u8,
    pub offload_active: bool,
    pub thermal_throttled: bool,
}

#[derive(Clone, Copy, Debug)]
struct ContextSlot {
    context_id: u64,
    direction: Direction,
    last_ms: u64,
    mimo_rank: u8,
    offload_active: bool,
    thermal_throttled: bool,
    window: [u64; 16],
    len: u8,
    head: u8,
    streak: u32,
}

impl ContextSlot {
    fn new(sample: &CapacitySample) -> Self {
        Self {
            context_id: sample.context_id,
            direction: sample.direction,
            last_ms: 0,
            mimo_rank: sample.mimo_rank,
            offload_active: sample.offload_active,
            thermal_throttled: sample.thermal_throttled,
            window: [0; 16],
            len: 0,
            head: 0,
            streak: 0,
        }
    }

    fn reset_learning(&mut self) {
        self.len = 0;
        self.head = 0;
        self.streak = 0;
    }

    fn push_rate(&mut self, bps: u64) {
        let idx = usize::from(self.head);
        self.window[idx] = bps;
        self.head = (self.head + 1) % 16;
        if (self.len as usize) < 16 {
            self.len += 1;
        }
        self.streak = self.streak.saturating_add(1);
    }

    fn summary(&self) -> Option<(u64, u64, u64)> {
        let n = usize::from(self.len);
        if n == 0 || self.streak < MIN_QUALIFIED_SAMPLES {
            return None;
        }
        let mut sorted = [0u64; 16];
        for (i, dst) in sorted[..n].iter_mut().enumerate() {
            let start = if n == 16 { usize::from(self.head) } else { 0 };
            *dst = self.window[(start + i) % 16];
        }
        // Small fixed-size insertion sort (`n <= 16`).
        for i in 1..n {
            let v = sorted[i];
            let mut j = i;
            while j > 0 && sorted[j - 1] > v {
                sorted[j] = sorted[j - 1];
                j -= 1;
            }
            sorted[j] = v;
        }
        let min = sorted[0];
        let max = sorted[n - 1];
        let median = if n % 2 == 1 {
            sorted[n / 2]
        } else {
            sorted[n / 2 - 1].midpoint(sorted[n / 2])
        };
        Some((median, min, max))
    }
}

/// 16-context streaming capacity bank scoped to a single authoritative `Generation`.
#[derive(Clone, Debug, Default)]
pub struct CapacityTracker {
    generation: Option<Generation>,
    slots: [Option<ContextSlot>; MAX_CONTEXTS],
}

impl CapacityTracker {
    pub const fn new() -> Self {
        Self {
            generation: None,
            slots: [None; MAX_CONTEXTS],
        }
    }

    pub fn active_contexts(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn generation(&self) -> Option<Generation> {
        self.generation
    }

    pub fn observe(&mut self, sample: CapacitySample) -> DirectionalRate {
        if self.generation != Some(sample.generation) {
            self.slots = [None; MAX_CONTEXTS];
            self.generation = Some(sample.generation);
        }

        let idx = if let Some(pos) = self.slots.iter().position(|s| {
            s.is_some_and(|e| e.context_id == sample.context_id && e.direction == sample.direction)
        }) {
            pos
        } else if let Some(empty) = self.slots.iter().position(Option::is_none) {
            self.slots[empty] = Some(ContextSlot::new(&sample));
            empty
        } else {
            // Bounded LRU eviction by oldest `last_ms`.
            let lru = self
                .slots
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.map(|e| (e.last_ms, i)))
                .min_by_key(|&(ts, idx)| (ts, idx))
                .map_or(0, |(_, idx)| idx);
            self.slots[lru] = Some(ContextSlot::new(&sample));
            lru
        };

        let slot = self.slots[idx].as_mut().expect("slot initialized");

        // Clock regression: abstain without corrupting learning state.
        if sample.now_ms < slot.last_ms {
            return DirectionalRate {
                delivered_bps: None,
                scheduled_bps: None,
                sustainable_bps: None,
                sustainable_range_bps: None,
                basis: RateBasis::Unavailable,
                age_ms: None,
                qualified_samples: 0,
                confidence: Confidence::None,
            };
        }

        // Rank, offload, or thermal posture transitions restart learning.
        if slot.mimo_rank != sample.mimo_rank
            || slot.offload_active != sample.offload_active
            || slot.thermal_throttled != sample.thermal_throttled
        {
            slot.mimo_rank = sample.mimo_rank;
            slot.offload_active = sample.offload_active;
            slot.thermal_throttled = sample.thermal_throttled;
            slot.reset_learning();
        }

        // Sparse gaps (> 2,500 ms) break contiguity.
        if slot.last_ms > 0 && sample.now_ms - slot.last_ms > 2_500 {
            slot.reset_learning();
        }
        slot.last_ms = sample.now_ms;

        let delivered_bps = if sample.delta_ms == 0 || sample.delta_ms > MAX_COUNTER_AGE_MS {
            None
        } else {
            sample
                .counter_bytes
                .and_then(|b| b.checked_mul(8_000).map(|bits| bits / sample.delta_ms))
                .filter(|&bps| bps > 0)
        };

        let interval_ok = (1_000..=2_000).contains(&sample.delta_ms);
        if sample.demand_qualified && sample.schedule_fresh && interval_ok {
            if let Some(bps) = delivered_bps {
                slot.push_rate(bps);
            } else {
                slot.reset_learning();
            }
        } else {
            // Idle, unscheduled, subsecond burst, or missing counter resets streak
            // without inventing a fake zero capacity.
            slot.reset_learning();
        }

        if let (Some(bps), Some((median, min, max))) = (delivered_bps, slot.summary()) {
            let confidence = if sample.thermal_throttled {
                Confidence::Low
            } else if slot.streak >= 8 {
                Confidence::High
            } else {
                Confidence::Medium
            };
            DirectionalRate {
                delivered_bps: Some(bps),
                scheduled_bps: sample.scheduled_bps.filter(|_| sample.schedule_fresh),
                sustainable_bps: Some(median),
                sustainable_range_bps: Some((min, max)),
                basis: RateBasis::SustainedLoad,
                age_ms: Some(0),
                qualified_samples: slot.streak,
                confidence,
            }
        } else {
            let scheduled = if sample.demand_qualified && sample.schedule_fresh && delivered_bps.is_some() {
                sample.scheduled_bps
            } else {
                None
            };
            DirectionalRate {
                delivered_bps,
                scheduled_bps: scheduled,
                sustainable_bps: None,
                sustainable_range_bps: None,
                basis: if delivered_bps.is_some() {
                    RateBasis::ObservedCounter
                } else {
                    RateBasis::Unavailable
                },
                age_ms: delivered_bps.map(|_| 0),
                qualified_samples: slot.streak,
                confidence: Confidence::None,
            }
        }
    }
}

/// Deterministic `#![no_std]` square root using Newton-Raphson.
fn sqrt_f64(x: f64) -> f64 {
    if x <= 0.0 || !x.is_finite() {
        return 0.0;
    }
    let mut g = if x >= 1.0 { x } else { 1.0 };
    // Seed via IEEE-754 half-exponent approximation for rapid convergence.
    let bits = x.to_bits();
    let half = ((bits >> 1) + (0x3ff0_0000_0000_0000 >> 1)) & 0x7fff_ffff_ffff_ffff;
    let seed = f64::from_bits(half);
    if seed > 0.0 && seed.is_finite() {
        g = seed;
    }
    for _ in 0..8 {
        g = 0.5 * (g + x / g);
    }
    g
}

/// Two-sided 95% Wilson score interval without continuity correction.
/// Undefined denominators (`total == 0` or invalid `successes > total`) yield `None`.
pub fn wilson_95(successes: u64, total: u64) -> Option<(f64, f64)> {
    if total == 0 || successes > total {
        return None;
    }
    const Z: f64 = 1.959963984540054;
    let n = total as f64;
    let p = successes as f64 / n;
    let z2 = Z * Z;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let half = (Z * sqrt_f64((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom;
    let lo = if successes == 0 {
        0.0
    } else {
        (center - half).clamp(0.0, 1.0)
    };
    let hi = if successes == total {
        1.0
    } else {
        (center + half).clamp(0.0, 1.0)
    };
    Some((lo, hi))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GEN1: Generation = Generation {
        boot_epoch: 1,
        sim: 1,
        bearer: 1,
        mode: 1,
    };

    fn sample_at(now_ms: u64, bytes: u64) -> CapacitySample {
        CapacitySample {
            generation: GEN1,
            context_id: 41_521_310,
            direction: Direction::Downlink,
            now_ms,
            delta_ms: 1_000,
            counter_bytes: Some(bytes),
            demand_qualified: true,
            schedule_fresh: true,
            scheduled_bps: Some(500_000_000),
            mimo_rank: 4,
            offload_active: true,
            thermal_throttled: false,
        }
    }

    #[test]
    fn v7_05_counter_observation_rejects_stale_future_down_mismatch_and_zero() {
        let valid = observe_primary_counter(10_000, Some(9_000), true, true, 12_500, 100_000);
        assert_eq!(
            valid,
            Some(DirectionalRate {
                delivered_bps: Some(100_000),
                scheduled_bps: None,
                sustainable_bps: None,
                sustainable_range_bps: None,
                basis: RateBasis::PrimaryInterfaceCounter,
                age_ms: Some(1_000),
                qualified_samples: 0,
                confidence: Confidence::None,
            })
        );
        // Boundary: exactly 2,000 ms is valid; 2,001 ms is stale.
        assert!(observe_primary_counter(10_000, Some(8_000), true, true, 100, 1000).is_some());
        assert!(observe_primary_counter(10_000, Some(7_999), true, true, 100, 1000).is_none());
        // Future timestamp, missing sample, interface mismatch, down iface, zero counter/bps.
        assert!(observe_primary_counter(10_000, Some(10_001), true, true, 100, 1000).is_none());
        assert!(observe_primary_counter(10_000, None, true, true, 100, 1000).is_none());
        assert!(observe_primary_counter(10_000, Some(9_500), false, true, 100, 1000).is_none());
        assert!(observe_primary_counter(10_000, Some(9_500), true, false, 100, 1000).is_none());
        assert!(observe_primary_counter(10_000, Some(9_500), true, true, 0, 1000).is_none());
        assert!(observe_primary_counter(10_000, Some(9_500), true, true, 100, 0).is_none());
    }

    #[test]
    fn v7_05_idle_to_loaded_subsecond_sparse_and_abstain() {
        let mut t = CapacityTracker::new();
        // Idle traffic never fabricates a zero sustainable rate.
        let idle = t.observe(CapacitySample {
            demand_qualified: false,
            counter_bytes: Some(0),
            ..sample_at(1_000, 0)
        });
        assert_eq!(idle.delivered_bps, None);
        assert_eq!(idle.sustainable_bps, None);
        assert_eq!(idle.basis, RateBasis::Unavailable);

        // Subsecond burst (500 ms) gives delivered rate only, never qualifies learning.
        let burst = t.observe(CapacitySample {
            delta_ms: 500,
            ..sample_at(2_000, 1_000_000)
        });
        assert_eq!(burst.delivered_bps, Some(16_000_000));
        assert_eq!(burst.sustainable_bps, None);
        assert_eq!(burst.qualified_samples, 0);

        // 4 contiguous 1-s loaded samples still abstain (< 5 required).
        for i in 1..=4 {
            let r = t.observe(sample_at(2_000 + i * 1_000, 10_000_000 * i));
            assert_eq!(r.sustainable_bps, None);
            assert_eq!(r.qualified_samples, i as u32);
        }

        // Sparse gap (> 2,500 ms) resets streak back to 1.
        let sparse = t.observe(sample_at(9_500, 50_000_000));
        assert_eq!(sparse.sustainable_bps, None);
        assert_eq!(sparse.qualified_samples, 1);

        // Complete 5 contiguous 1-s samples: 100, 200, 300, 400, 500 Mbps.
        let rates_bytes = [12_500_000, 25_000_000, 37_500_000, 50_000_000, 62_500_000];
        let mut last = sparse;
        for (i, &b) in rates_bytes.iter().enumerate() {
            last = t.observe(sample_at(10_500 + (i as u64 + 1) * 1_000, b));
        }
        assert_eq!(last.qualified_samples, 6);
        assert_eq!(last.basis, RateBasis::SustainedLoad);
        assert!(last.sustainable_bps.is_some());
        assert_eq!(last.sustainable_range_bps.unwrap().0, 100_000_000);
        assert_eq!(last.sustainable_range_bps.unwrap().1, 500_000_000);
        assert_eq!(last.confidence, Confidence::Medium);
    }

    #[test]
    fn v7_05_transitions_and_resets_restart_learning() {
        let mut t = CapacityTracker::new();
        for i in 1..=5 {
            t.observe(sample_at(i * 1_000, 25_000_000));
        }
        let steady = t.observe(sample_at(6_000, 25_000_000));
        assert_eq!(steady.sustainable_bps, Some(200_000_000));

        // Rank drop restarts learning.
        let rank_drop = t.observe(CapacitySample {
            mimo_rank: 2,
            ..sample_at(7_000, 12_500_000)
        });
        assert_eq!(rank_drop.qualified_samples, 1);
        assert_eq!(rank_drop.sustainable_bps, None);

        // Build up 5 samples, then offload fallback restarts learning.
        for i in 1..=5 {
            t.observe(CapacitySample {
                mimo_rank: 2,
                ..sample_at(7_000 + i * 1_000, 12_500_000)
            });
        }
        let offload_fb = t.observe(CapacitySample {
            mimo_rank: 2,
            offload_active: false,
            ..sample_at(13_000, 10_000_000)
        });
        assert_eq!(offload_fb.qualified_samples, 1);
        assert_eq!(offload_fb.sustainable_bps, None);

        // Counter reset (`counter_bytes: None`) abstains and resets streak.
        let reset = t.observe(CapacitySample {
            mimo_rank: 2,
            offload_active: false,
            counter_bytes: None,
            ..sample_at(14_000, 0)
        });
        assert_eq!(reset.delivered_bps, None);
        assert_eq!(reset.qualified_samples, 0);

        // Thermal limitation restarts learning and lowers confidence even once qualified.
        for i in 1..=5 {
            let r = t.observe(CapacitySample {
                mimo_rank: 2,
                offload_active: false,
                thermal_throttled: true,
                ..sample_at(14_000 + i * 1_000, 5_000_000)
            });
            if i == 5 {
                assert_eq!(r.sustainable_bps, Some(40_000_000));
                assert_eq!(r.confidence, Confidence::Low);
            }
        }

        // Generation change wipes the entire bank.
        let next_gen = Generation { bearer: 2, ..GEN1 };
        let gen_changed = t.observe(CapacitySample {
            generation: next_gen,
            ..sample_at(1_000, 25_000_000)
        });
        assert_eq!(t.generation(), Some(next_gen));
        assert_eq!(t.active_contexts(), 1);
        assert_eq!(gen_changed.qualified_samples, 1);
        assert_eq!(gen_changed.sustainable_bps, None);
    }

    #[test]
    fn v7_05_sixteen_context_bank_caps_at_16_and_evicts_oldest() {
        let mut t = CapacityTracker::new();
        for ctx in 1..=20u64 {
            t.observe(CapacitySample {
                context_id: ctx,
                ..sample_at(ctx * 1_000, 10_000_000)
            });
        }
        assert_eq!(t.active_contexts(), MAX_CONTEXTS);
        // Contexts 1..=4 were evicted; 5..=20 remain.
        assert!(t.slots.iter().flatten().all(|s| s.context_id >= 5));
    }

    #[test]
    fn v7_05_wilson_95_handles_zero_and_known_intervals() {
        assert_eq!(wilson_95(0, 0), None);
        assert_eq!(wilson_95(5, 3), None);
        let (lo, hi) = wilson_95(9, 10).unwrap();
        assert!((lo - 0.5958).abs() < 0.001, "{lo}");
        assert!((hi - 0.9821).abs() < 0.001, "{hi}");
        let (lo0, hi0) = wilson_95(0, 10).unwrap();
        assert_eq!(lo0, 0.0);
        assert!((hi0 - 0.2775).abs() < 0.001, "{hi0}");
        let (lo1, hi1) = wilson_95(10, 10).unwrap();
        assert!((lo1 - 0.7225).abs() < 0.001, "{lo1}");
        assert_eq!(hi1, 1.0);
    }
}
