//! Lock-free runtime performance instrumentation for the v5.5 scorecard.
//!
//! Zero heap allocations on the hot path; every metric is backed by fixed-size
//! `AtomicU64` counters and bucket arrays exposed via `/api/v1/metrics`.

use std::sync::atomic::{AtomicU64, Ordering};

/// Bucket upper bounds (in milliseconds) for indication-to-consumer latency.
pub const IND_LATENCY_BUCKETS_MS: [u64; 11] =
    [1, 5, 10, 25, 50, 100, 250, 500, 1_000, 5_000, 15_000];

/// Bucket upper bounds (in milliseconds) for QMI supervisor pass duration.
pub const PASS_DURATION_BUCKETS_MS: [u64; 9] = [5, 15, 50, 100, 250, 500, 1_000, 5_000, 15_000];

/// Bucket upper bounds (in milliseconds) for `/api/*` HTTP request latency.
pub const HTTP_LATENCY_BUCKETS_MS: [u64; 10] = [1, 5, 10, 25, 50, 100, 250, 500, 1_000, 5_000];

pub const QMI_IND_KINDS: [&str; 5] = ["signal", "sys_info", "wds_status", "rf_band", "ca_info"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmiIndKind {
    Signal = 0,
    SysInfo = 1,
    WdsStatus = 2,
    RfBand = 3,
    CaInfo = 4,
}

struct Histogram<const N: usize> {
    bounds_ms: [u64; N],
    buckets: [AtomicU64; N],
    count: AtomicU64,
    sum_us: AtomicU64,
    last_us: AtomicU64,
}

impl<const N: usize> Histogram<N> {
    const fn new(bounds_ms: [u64; N]) -> Self {
        Self {
            bounds_ms,
            buckets: [const { AtomicU64::new(0) }; N],
            count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
            last_us: AtomicU64::new(0),
        }
    }

    fn record_us(&self, us: u64) {
        let ms = us / 1_000;
        for (i, &le) in self.bounds_ms.iter().enumerate() {
            if ms <= le {
                self.buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
        self.last_us.store(us, Ordering::Relaxed);
    }

    fn snapshot(&self) -> HistogramView {
        let mut buckets = Vec::with_capacity(N);
        for (i, &le) in self.bounds_ms.iter().enumerate() {
            buckets.push((le, self.buckets[i].load(Ordering::Relaxed)));
        }
        HistogramView {
            buckets,
            count: self.count.load(Ordering::Relaxed),
            sum_us: self.sum_us.load(Ordering::Relaxed),
            last_us: self.last_us.load(Ordering::Relaxed),
        }
    }
}

static IND_TO_CONSUMER: Histogram<11> = Histogram::new(IND_LATENCY_BUCKETS_MS);
static SUPERVISOR_PASS: Histogram<9> = Histogram::new(PASS_DURATION_BUCKETS_MS);
static HTTP_API_REQ: Histogram<10> = Histogram::new(HTTP_LATENCY_BUCKETS_MS);

static QMI_IND_TOTAL: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
static RECONNECT_COUNT: AtomicU64 = AtomicU64::new(0);
static RECONNECT_SUM_MS: AtomicU64 = AtomicU64::new(0);
static RECONNECT_LAST_MS: AtomicU64 = AtomicU64::new(0);
static WAN_GAP_LAST_MS: AtomicU64 = AtomicU64::new(0);
static READ_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static READ_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static PASSIVE_STALL_PROBES: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Default)]
pub struct HistogramView {
    pub buckets: Vec<(u64, u64)>,
    pub count: u64,
    pub sum_us: u64,
    pub last_us: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PerfView {
    pub ind_to_consumer: HistogramView,
    pub supervisor_pass: HistogramView,
    pub http_api_req: HistogramView,
    pub qmi_ind_total: [u64; 5],
    pub reconnect_count: u64,
    pub reconnect_sum_ms: u64,
    pub reconnect_last_ms: u64,
    pub wan_gap_last_ms: u64,
    pub read_cache_hits: u64,
    pub read_cache_misses: u64,
    pub passive_stall_probes: u64,
    pub process_cpu_seconds: f64,
}

pub fn record_qmi_indication(kind: QmiIndKind) {
    QMI_IND_TOTAL[kind as usize].fetch_add(1, Ordering::Relaxed);
}

pub fn record_indication_to_consumer_us(us: u64) {
    IND_TO_CONSUMER.record_us(us);
}

pub fn record_supervisor_pass_us(us: u64) {
    SUPERVISOR_PASS.record_us(us);
}

pub fn record_http_api_request_us(us: u64) {
    HTTP_API_REQ.record_us(us);
}

pub fn record_reconnect_ms(ms: u64) {
    RECONNECT_COUNT.fetch_add(1, Ordering::Relaxed);
    RECONNECT_SUM_MS.fetch_add(ms, Ordering::Relaxed);
    RECONNECT_LAST_MS.store(ms, Ordering::Relaxed);
}

pub fn record_wan_gap_ms(ms: u64) {
    WAN_GAP_LAST_MS.store(ms, Ordering::Relaxed);
}

pub fn record_read_cache_hit() {
    READ_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
}

pub fn record_read_cache_miss() {
    READ_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
}

pub fn record_passive_stall_probe() {
    PASSIVE_STALL_PROBES.fetch_add(1, Ordering::Relaxed);
}

/// Read cumulative user + system CPU seconds of this daemon from `/proc/self/stat`.
pub fn read_process_cpu_seconds() -> f64 {
    let Ok(raw) = std::fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    parse_proc_stat_cpu_seconds(&raw, clk_tck())
}

fn clk_tck() -> f64 {
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 { ticks as f64 } else { 100.0 }
}

pub(crate) fn parse_proc_stat_cpu_seconds(raw: &str, hz: f64) -> f64 {
    // Field 2 `(comm)` can contain spaces and parentheses; locate the final `)`.
    let Some(rparen) = raw.rfind(')') else {
        return 0.0;
    };
    let rest = raw[rparen + 1..].trim_start();
    // After `)`, field 3 (`state`) is index 0, so field 14 (`utime`) is index 11
    // and field 15 (`stime`) is index 12.
    let mut fields = rest.split_ascii_whitespace();
    let utime = fields.nth(11).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let stime = fields.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    if hz <= 0.0 {
        return 0.0;
    }
    (utime.saturating_add(stime)) as f64 / hz
}

pub fn snapshot() -> PerfView {
    let mut qmi_ind_total = [0u64; 5];
    for (i, slot) in qmi_ind_total.iter_mut().enumerate() {
        *slot = QMI_IND_TOTAL[i].load(Ordering::Relaxed);
    }
    PerfView {
        ind_to_consumer: IND_TO_CONSUMER.snapshot(),
        supervisor_pass: SUPERVISOR_PASS.snapshot(),
        http_api_req: HTTP_API_REQ.snapshot(),
        qmi_ind_total,
        reconnect_count: RECONNECT_COUNT.load(Ordering::Relaxed),
        reconnect_sum_ms: RECONNECT_SUM_MS.load(Ordering::Relaxed),
        reconnect_last_ms: RECONNECT_LAST_MS.load(Ordering::Relaxed),
        wan_gap_last_ms: WAN_GAP_LAST_MS.load(Ordering::Relaxed),
        read_cache_hits: READ_CACHE_HITS.load(Ordering::Relaxed),
        read_cache_misses: READ_CACHE_MISSES.load(Ordering::Relaxed),
        passive_stall_probes: PASSIVE_STALL_PROBES.load(Ordering::Relaxed),
        process_cpu_seconds: read_process_cpu_seconds(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_stat_handles_parens_in_comm() {
        let sample = "1234 (cell(cored) 1) S 1 1234 1234 0 -1 4194304 100 0 0 0 250 150 0 0 20 0 8 0";
        let secs = parse_proc_stat_cpu_seconds(sample, 100.0);
        assert!((secs - 4.0).abs() < 1e-6, "expected 4.0s, got {secs}");
    }

    #[test]
    fn histogram_records_cumulative_buckets() {
        let h = Histogram::new([1, 10, 100]);
        h.record_us(5_000); // 5ms -> fits <=10 and <=100
        h.record_us(500); // 0ms -> fits <=1, <=10, <=100
        let snap = h.snapshot();
        assert_eq!(snap.count, 2);
        assert_eq!(snap.sum_us, 5_500);
        assert_eq!(snap.last_us, 500);
        assert_eq!(snap.buckets, vec![(1, 1), (10, 2), (100, 2)]);
    }
}
