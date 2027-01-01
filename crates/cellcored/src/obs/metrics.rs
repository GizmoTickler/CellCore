//! Prometheus text exposition (format 0.0.4) built only from cached daemon
//! state: rendering a scrape never sends an AT command.
//!
//! Labels are bounded: chain (0-3), direction (rx/tx), event type and
//! suppression reason (fixed enums), sink (3), thermal sensor names and the
//! serving cell's RAT/band/PCI/ARFCN (a handful of live values; label
//! values are sanitised and length-capped).

use std::{collections::BTreeMap, fmt::Write as _, sync::atomic::Ordering};

use super::{
    events::EventKind,
    failover::Source,
    lock, notify, obs,
    usage_cycle::{self, Civil},
};
use crate::{
    smd::LATENCY_BUCKETS_US,
    state::{
        AppState, DataUsageState, LinkWatchRuntime, MemoryTelemetry, ModemSnapshot, PingPoint,
        SpeedtestRun, SystemInternals, TrafficInterfaceStats, UptimeTelemetry,
    },
};

pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
const MAX_LABEL_LEN: usize = 48;
/// Realtime ping samples used for the loss ratio.
const PING_WINDOW: usize = 60;

#[derive(Debug, Clone, Default)]
pub struct AtStatsView {
    pub healthy: bool,
    pub queued: u64,
    pub commands: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub preempted: u64,
    pub broken: u64,
    pub buckets: Vec<u64>,
    pub latency_count: u64,
    pub latency_sum_us: u64,
    pub last_latency_us: u64,
}

#[derive(Debug, Clone, Default)]
pub struct FailoverView {
    pub active: bool,
    pub source: Option<Source>,
    pub avg_bps: u64,
    pub baseline_bps: u64,
    pub hint_fresh: bool,
    pub episodes_total: u64,
    pub episode_secs: u64,
    pub episode_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct UsageView {
    pub cycle_rx: u64,
    pub cycle_tx: u64,
    pub projected: u64,
    pub quota: Option<u64>,
    pub cycle_days: i64,
    pub days_elapsed: f64,
    pub today_rx: u64,
    pub today_tx: u64,
    pub lifetime_rx: u64,
    pub lifetime_tx: u64,
    pub standby_today: u64,
}

#[derive(Debug, Clone, Default)]
pub struct NotifyView {
    pub sent: BTreeMap<&'static str, u64>,
    pub failed: BTreeMap<&'static str, u64>,
    pub suppressed: BTreeMap<&'static str, u64>,
    pub dropped: u64,
}

#[derive(Debug, Clone, Default)]
pub struct MetricsInput {
    pub version: String,
    pub now: u64,
    pub mono_now_ms: u64,
    pub modem: ModemSnapshot,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub observed_dl_bps: Option<u64>,
    pub observed_ul_bps: Option<u64>,
    pub interfaces: Vec<TrafficInterfaceStats>,
    pub ping: Vec<PingPoint>,
    pub memory: MemoryTelemetry,
    pub internals: SystemInternals,
    pub device_uptime: u64,
    pub session_uptime: Option<UptimeTelemetry>,
    pub wan_disconnects_total: u64,
    pub quecwatch_enabled: bool,
    pub quecwatch: LinkWatchRuntime,
    pub last_speedtest: Option<SpeedtestRun>,
    pub at: AtStatsView,
    pub events: BTreeMap<EventKind, u64>,
    pub failover: FailoverView,
    pub usage: UsageView,
    pub notify: NotifyView,
    pub dataplane: crate::dataplane::DataplaneMetricsView,
    pub wan_evidence: Option<[crate::dataplane::WanEvidence; 4]>,
    pub phy: crate::radio_tuning::PhyDiagnostics,
    pub dsp: crate::qmi::dsp::DspTelemetrySnapshot,
    pub tls_cert: crate::acme::ActiveCertInfo,
    pub cell_lock_active: bool,
    pub cell_lock_bypassed: bool,
    pub process_rss_bytes: u64,
    pub process_open_fds: u64,
    pub perf: super::perf::PerfView,
}

pub fn usage_view(u: &DataUsageState, today: Civil, secs: u32) -> UsageView {
    let cy = usage_cycle::cycle_bounds(today, u.billing_cycle_day);
    let (rx, tx) = usage_cycle::sum_days(&u.daily, cy.start, today);
    let (trx, ttx) = usage_cycle::sum_days(&u.daily, today, today);
    let el = usage_cycle::elapsed_days(&cy, today, secs);
    UsageView {
        cycle_rx: rx,
        cycle_tx: tx,
        projected: usage_cycle::project(rx.saturating_add(tx), el, cy.days()),
        quota: u.quota_bytes,
        cycle_days: cy.days(),
        days_elapsed: el,
        today_rx: trx,
        today_tx: ttx,
        ..Default::default()
    }
}

/// `mono_ms()` of the most recent metrics scrape (HTTP or IPC); 0 = never.
static LAST_SCRAPE_MONO_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// PHY and DSP telemetry older than this is reported as absent. The pollers
/// that produce it (`telemetry::dashboard_poll_period`) must run more often
/// than this even when nothing is watching.
pub const PHY_DSP_STALE_MS: u64 = 90_000;

/// True when Prometheus (or Route10 over IPC) scraped within `window_ms`.
/// Background pollers that only feed dashboards keep their normal cadence
/// while this holds and slow down when nothing reads their output.
pub fn scraped_within(window_ms: u64) -> bool {
    let last = LAST_SCRAPE_MONO_MS.load(Ordering::Relaxed);
    last != 0 && crate::state::mono_ms().saturating_sub(last) <= window_ms
}

/// Snapshot everything a scrape needs (read locks only).
pub async fn gather(state: &AppState) -> MetricsInput {
    gather_as(state, true).await
}

/// `scrape`: whether this read counts as a metrics scrape (it then keeps the
/// dashboard pollers at their watched cadence). The in-daemon benchmark reads
/// without counting.
pub async fn gather_as(state: &AppState, scrape: bool) -> MetricsInput {
    let now = crate::auth::now_secs();
    let mono_now_ms = crate::state::mono_ms();
    if scrape {
        LAST_SCRAPE_MONO_MS.store(mono_now_ms, Ordering::Relaxed);
    }
    let modem = state.modem.read().await.clone();
    let dp_snap = crate::dataplane::current_snapshot().await;
    let (rx_bps, tx_bps, interfaces, observed_dl_bps, observed_ul_bps) = {
        let tr = state.traffic.read().await;
        let (rx, tx) = tr
            .interfaces
            .iter()
            .find(|i| i.name == tr.primary_iface)
            .map(|p| (p.rx.bps, p.tx.bps))
            .unwrap_or((0, 0));
        let (dl, ul) = crate::dataplane::phy_capacity::observed_directional_rates(
            &tr,
            &dp_snap,
            now.saturating_mul(1_000),
        );
        (
            rx,
            tx,
            tr.interfaces.clone(),
            dl.and_then(|r| r.delivered_bps),
            ul.and_then(|r| r.delivered_bps),
        )
    };
    let ping: Vec<PingPoint> = {
        let rt = state.ping_realtime.read().await;
        rt.iter().rev().take(PING_WINDOW).cloned().collect()
    };
    let memory = state.memory.read().await.clone();
    let internals = state.internals.read().await.clone();
    let device_uptime = state.device_uptime.read().await.uptime_seconds;
    let session = state.session_uptime.read().await.clone();
    let wan_disconnects_total = u64::from(crate::telemetry::disconnect_count());
    let session_uptime = (session.is_connected == Some(true)).then_some(session);
    let (quecwatch_enabled, has_cell_lock) = {
        let cfg = state.settings.read().await;
        (
            cfg.quecwatch_enabled,
            !cfg.cell_lock_nr5g.is_empty() || !cfg.cell_lock_lte.is_empty(),
        )
    };
    let cell_lock_bypassed = state.cell_lock_bypassed.load(Ordering::Acquire);
    let cell_lock_active = has_cell_lock && !cell_lock_bypassed;
    let quecwatch = state.quecwatch.read().await.clone();
    let last_speedtest = state.speedtest_history.read().await.iter().max_by_key(|r| r.ts).cloned();
    let (today, secs) = usage_cycle::local_now();
    let mut usage = {
        let usage_state = state.data_usage.read().await;
        usage_view(&usage_state, today, secs)
    };

    let s = state.smd.stats();
    let at = AtStatsView {
        healthy: state.smd.is_healthy(),
        queued: s.queued.load(Ordering::Relaxed),
        commands: s.commands_total.load(Ordering::Relaxed),
        errors: s.at_errors.load(Ordering::Relaxed),
        timeouts: s.timeouts.load(Ordering::Relaxed),
        preempted: s.preempted.load(Ordering::Relaxed),
        broken: s.broken.load(Ordering::Relaxed),
        buckets: s.latency_buckets.iter().map(|b| b.load(Ordering::Relaxed)).collect(),
        latency_count: s.latency_count.load(Ordering::Relaxed),
        latency_sum_us: s.latency_sum_us.load(Ordering::Relaxed),
        last_latency_us: s.last_latency_us.load(Ordering::Relaxed),
    };

    let o = obs();
    let events = lock(&o.events).counts.clone();
    let (baseline_bps, hint_ttl) = {
        let cfg = lock(&o.config);
        (cfg.failover.baseline_bps, cfg.failover.hint_ttl_secs)
    };
    let (failover_episodes, lifetime_rx, lifetime_tx, standby_today) = {
        let p = lock(&o.persisted);
        let standby = if p.usage.standby_day == today.ymd() {
            p.usage.standby_bytes
        } else {
            0
        };
        (p.failover_episodes, p.lifetime_rx, p.lifetime_tx, standby)
    };
    let failover = {
        let f = lock(&o.failover);
        let mono_now = std::time::Instant::now();
        FailoverView {
            active: f.active,
            source: f.source,
            avg_bps: f.throughput.avg_bps,
            baseline_bps,
            hint_fresh: f.hint.is_some_and(|(_, at)| {
                mono_now.saturating_duration_since(at) <= std::time::Duration::from_secs(hint_ttl)
            }),
            episodes_total: failover_episodes,
            episode_secs: f.episode_elapsed_secs(now),
            episode_bytes: f.episode.as_ref().map(|e| e.bytes).unwrap_or(0),
        }
    };
    usage.lifetime_rx = lifetime_rx;
    usage.lifetime_tx = lifetime_tx;
    usage.standby_today = standby_today;
    let notify = {
        let n = lock(&o.notify);
        NotifyView { sent: n.sent.clone(), failed: n.failed.clone(), suppressed: n.suppressed.clone(), dropped: n.dropped }
    };
    let dataplane = crate::dataplane::metrics_view().await;
    // Clear stale PHY & DSP telemetry on CFUN=0, disconnected, or age > 90s.
    let phy_ts = state.phy_diag_updated_ms.load(Ordering::Acquire);
    let phy_stale = modem.identity.cfun != 1
        || !crate::telemetry::is_modem_registered(modem.serving.as_ref())
        || (phy_ts > 0 && mono_now_ms.saturating_sub(phy_ts) > PHY_DSP_STALE_MS);
    let phy = if phy_stale {
        crate::radio_tuning::PhyDiagnostics::default()
    } else {
        state.phy_diag.read().await.clone()
    };
    let dsp_ts = state.dsp_telemetry_updated_ms.load(Ordering::Acquire);
    let dsp_stale = modem.identity.cfun != 1
        || (dsp_ts > 0 && mono_now_ms.saturating_sub(dsp_ts) > PHY_DSP_STALE_MS);
    let dsp = if dsp_stale {
        crate::qmi::dsp::DspTelemetrySnapshot::default()
    } else {
        state.dsp_telemetry.read().await.clone()
    };
    let tls_cert = state.tls_cert_info.read().await.clone();
    let process_rss_bytes = state.process_rss_bytes.load(Ordering::Relaxed);
    let process_open_fds = state.process_open_fds.load(Ordering::Relaxed);
    let perf = super::perf::snapshot();

    MetricsInput {
        version: state.version.clone(),
        now,
        mono_now_ms,
        modem,
        rx_bps,
        tx_bps,
        observed_dl_bps,
        observed_ul_bps,
        interfaces,
        ping,
        memory,
        internals,
        device_uptime,
        session_uptime,
        wan_disconnects_total,
        quecwatch_enabled,
        quecwatch,
        last_speedtest,
        at,
        events,
        failover,
        usage,
        notify,
        wan_evidence: {
            crate::dataplane::ul_shaper::sync_router_reporter_token(|id| state.tokens.is_active(id));
            (dataplane.mode == "native").then(crate::dataplane::wan_evidence)
        },
        dataplane,
        phy,
        dsp,
        tls_cert,
        cell_lock_active,
        cell_lock_bypassed,
        process_rss_bytes,
        process_open_fds,
        perf,
    }
}

pub async fn render_state(state: &AppState) -> String {
    render(&gather(state).await)
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

const CHAIN_LABELS: [&str; 4] = ["0", "1", "2", "3"];
const INDEX_LABELS: [&str; 8] = ["0", "1", "2", "3", "4", "5", "6", "7"];

struct StackBuf {
    buf: [u8; 32],
    len: usize,
}

impl StackBuf {
    fn new() -> Self {
        Self { buf: [0; 32], len: 0 }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl std::fmt::Write for StackBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

fn write_label_value(out: &mut String, raw: &str) {
    for c in raw.chars().filter(|c| !c.is_control()).take(MAX_LABEL_LEN) {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
}

#[allow(dead_code)]
pub fn label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LABEL_LEN));
    write_label_value(&mut out, raw);
    out
}

fn write_value<W: std::fmt::Write>(out: &mut W, v: f64) {
    if v.is_nan() {
        let _ = out.write_str("NaN");
    } else if v.is_infinite() {
        let _ = out.write_str(if v > 0.0 { "+Inf" } else { "-Inf" });
    } else if v.fract() == 0.0 && v.abs() < 1e15 {
        let _ = write!(out, "{}", v as i64);
    } else {
        let _ = write!(out, "{v}");
    }
}

struct Prom {
    out: String,
}

impl Prom {
    fn head(&mut self, name: &str, help: &str, kind: &str) {
        let _ = writeln!(self.out, "# HELP cellcore_{name} {help}");
        let _ = writeln!(self.out, "# TYPE cellcore_{name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], v: f64) {
        self.out.push_str("cellcore_");
        self.out.push_str(name);
        if !labels.is_empty() {
            self.out.push('{');
            for (i, (k, val)) in labels.iter().enumerate() {
                if i > 0 {
                    self.out.push(',');
                }
                self.out.push_str(k);
                self.out.push_str("=\"");
                write_label_value(&mut self.out, val);
                self.out.push('"');
            }
            self.out.push('}');
        }
        self.out.push(' ');
        write_value(&mut self.out, v);
        self.out.push('\n');
    }

    fn gauge(&mut self, name: &str, help: &str, v: f64) {
        self.head(name, help, "gauge");
        self.sample(name, &[], v);
    }

    fn counter(&mut self, name: &str, help: &str, v: f64) {
        self.head(name, help, "counter");
        self.sample(name, &[], v);
    }

    fn opt_gauge(&mut self, name: &str, help: &str, v: Option<f64>) {
        if let Some(v) = v.filter(|v| v.is_finite()) {
            self.gauge(name, help, v);
        }
    }
}

fn b(v: bool) -> f64 {
    if v { 1.0 } else { 0.0 }
}

pub const QUECWATCH_STATES: [&str; 7] = [
    "idle",
    "healthy",
    "degraded",
    "failing",
    "recovering",
    "cooldown",
    "disabled",
];

pub fn parse_eth_speed_mbps(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.eq_ignore_ascii_case("down") {
        return Some(0.0);
    }
    let end = s.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return None;
    }
    s[..end].parse::<f64>().ok()
}

fn render_wan_evidence(p: &mut Prom, views: &[crate::dataplane::WanEvidence; 4]) {
    use cellcore_model::{Family, Vantage, Verdict};
    let labels = |view: &crate::dataplane::WanEvidence| {
        let family = match view.family { Family::V4 => "v4", Family::V6 => "v6" };
        let vantage = match view.vantage { Vantage::Gateway => "gateway", Vantage::Downstream => "downstream" };
        (family, vantage)
    };
    p.head("wan_family_evidence", "Current transport verdict by family and vantage; only the active verdict is emitted.", "gauge");
    for view in views {
        let (family, vantage) = labels(view);
        let verdict = match view.verdict {
            Verdict::Disconnected => "disconnected",
            Verdict::Unverified => "unverified",
            Verdict::Verified => "verified",
            Verdict::Failed => "failed",
            Verdict::Stale => "stale",
            Verdict::Unsupported => "unsupported",
        };
        p.sample("wan_family_evidence", &[("family", family), ("vantage", vantage), ("verdict", verdict)], 1.0);
    }
    p.head("wan_family_evidence_age_seconds", "Monotonic age of the applicable transport observation; omitted without a sample.", "gauge");
    for view in views {
        if let Some(ms) = view.age_ms {
            let (family, vantage) = labels(view);
            p.sample("wan_family_evidence_age_seconds", &[("family", family), ("vantage", vantage)], ms as f64 / 1000.0);
        }
    }
}

pub fn render(m: &MetricsInput) -> String {
    let mut p = Prom { out: String::with_capacity(14 * 1024) };

    p.head("build_info", "Daemon version.", "gauge");
    p.sample("build_info", &[("version", &m.version)], 1.0);

    // --- radio -----------------------------------------------------------
    let modem = &m.modem;
    let snap_age = if modem.updated_mono_ms > 0 && m.mono_now_ms >= modem.updated_mono_ms {
        (m.mono_now_ms.saturating_sub(modem.updated_mono_ms) / 1000) as f64
    } else if modem.updated_at == 0 {
        -1.0
    } else {
        m.now.saturating_sub(modem.updated_at) as f64
    };
    p.gauge(
        "snapshot_age_seconds",
        "Seconds since the cached modem snapshot was refreshed.",
        snap_age,
    );
    p.gauge("cfun", "Modem functionality level (AT+CFUN, 1 = full).", f64::from(modem.identity.cfun));
    for (name, help, vals) in [
        ("rsrp_dbm", "Per-chain RSRP (dBm).", &modem.mimo.rsrp),
        ("rsrq_db", "Per-chain RSRQ (dB).", &modem.mimo.rsrq),
        ("sinr_db", "Per-chain SINR (dB).", &modem.mimo.sinr),
    ] {
        if vals.iter().take(4).any(|v| v.is_some_and(f64::is_finite)) {
            p.head(name, help, "gauge");
            for (i, v) in vals.iter().take(4).enumerate() {
                if let Some(val) = v.filter(|x| x.is_finite()) {
                    p.sample(name, &[("chain", CHAIN_LABELS[i])], val);
                }
            }
        }
    }
    let registered = if modem.identity.cfun == 1
        && modem
            .serving
            .as_ref()
            .is_some_and(|s| s.state.eq_ignore_ascii_case("NOCONN") || s.state.eq_ignore_ascii_case("CONNECT"))
    {
        1.0
    } else {
        0.0
    };
    p.gauge("registered", "1 when registered on the network.", registered);
    let mut rsrp_count = 0usize;
    let mut rsrp_min = f64::INFINITY;
    let mut rsrp_max = f64::NEG_INFINITY;
    for v in modem.mimo.rsrp.iter().take(4).filter_map(|v| v.filter(|x| x.is_finite())) {
        rsrp_count += 1;
        if v < rsrp_min {
            rsrp_min = v;
        }
        if v > rsrp_max {
            rsrp_max = v;
        }
    }
    if registered == 1.0 {
        p.head(
            "antenna_chain_present",
            "1 if the receive antenna chain reports a valid RSRP reading, 0 otherwise.",
            "gauge",
        );
        for (i, chain_label) in CHAIN_LABELS.iter().enumerate() {
            let ok = modem
                .mimo
                .rsrp
                .get(i)
                .and_then(|v| *v)
                .is_some_and(f64::is_finite);
            p.sample("antenna_chain_present", &[("chain", chain_label)], b(ok));
        }
    }
    if registered == 1.0 || rsrp_count > 0 {
        p.gauge(
            "antenna_active_chains",
            "Number of active receive antenna chains reporting RSRP.",
            rsrp_count as f64,
        );
    }
    if rsrp_count > 0 {
        let spread = ((rsrp_max - rsrp_min) * 100.0).round() / 100.0;
        p.gauge(
            "antenna_rsrp_spread_db",
            "RSRP spread (max - min, dB) across active receive antenna chains.",
            spread,
        );
    }
    if let Some(s) = modem.serving.as_ref() {
        p.head("serving_cell_info", "Serving cell identity (value is always 1).", "gauge");
        let mut pci_buf = StackBuf::new();
        if let Some(v) = s.pci {
            let _ = write!(pci_buf, "{v}");
        }
        let mut arfcn_buf = StackBuf::new();
        if let Some(v) = s.arfcn {
            let _ = write!(arfcn_buf, "{v}");
        }
        p.sample(
            "serving_cell_info",
            &[
                ("rat", &s.rat),
                ("band", &s.band),
                ("pci", pci_buf.as_str()),
                ("arfcn", arfcn_buf.as_str()),
                ("duplex", &s.duplex_mode),
            ],
            1.0,
        );
        p.opt_gauge("serving_rsrp_dbm", "Serving cell RSRP (dBm).", s.rsrp);
        p.opt_gauge("serving_rsrq_db", "Serving cell RSRQ (dB).", s.rsrq);
        p.opt_gauge("serving_sinr_db", "Serving cell SINR (dB).", s.sinr);
        let tx_power = s
            .tx_power
            .or_else(|| m.phy.nr5g_tx_pwr_detail.as_ref().map(|t| f64::from(t.pusch_dbm)));
        p.opt_gauge("tx_power_dbm", "UE transmit power reported for the serving cell (dBm).", tx_power);
        p.opt_gauge("nsa_nr5g_rsrp_dbm", "EN-DC 5G NR NSA secondary leg RSRP (dBm).", s.nsa_nr5g_rsrp);
        p.opt_gauge("nsa_nr5g_sinr_db", "EN-DC 5G NR NSA secondary leg SINR (dB).", s.nsa_nr5g_sinr);
    }
    let ca_mhz: f64 = modem.carriers.iter().filter_map(|c| c.bandwidth_mhz).sum();
    p.gauge("ca_components", "Aggregated component carriers (PCC + SCCs).", modem.carriers.len() as f64);
    p.gauge("ca_bandwidth_mhz", "Total aggregated downlink bandwidth (MHz).", ca_mhz);
    let ul_carriers_count = modem.carriers.iter().filter(|c| c.ul_configured).count();
    let scc_ul = modem
        .carriers
        .iter()
        .any(|c| c.role.eq_ignore_ascii_case("SCC") && c.ul_configured);
    p.gauge(
        "ul_ca_active",
        "1 when uplink carrier aggregation (UL CA) is active.",
        b(ul_carriers_count > 1 || scc_ul),
    );
    let ul_bw_mhz: f64 = if !modem.carriers.is_empty() {
        modem
            .carriers
            .iter()
            .filter(|c| c.ul_configured)
            .filter_map(|c| {
                if c.role.eq_ignore_ascii_case("PCC") {
                    c.ul_bandwidth_mhz
                        .or_else(|| modem.serving.as_ref().and_then(|s| s.ul_bandwidth_mhz))
                        .or(c.bandwidth_mhz)
                } else {
                    c.ul_bandwidth_mhz.or(c.bandwidth_mhz)
                }
            })
            .sum()
    } else {
        modem
            .serving
            .as_ref()
            .and_then(|s| s.ul_bandwidth_mhz)
            .unwrap_or(0.0)
    };
    p.gauge("ul_bandwidth_mhz", "Total configured uplink bandwidth (MHz).", ul_bw_mhz);
    if !modem.carriers.is_empty() {
        p.head("ca_component_bandwidth_mhz", "Bandwidth of each component carrier (MHz).", "gauge");
        for (i, c) in modem.carriers.iter().take(8).enumerate() {
            p.sample(
                "ca_component_bandwidth_mhz",
                &[("index", INDEX_LABELS[i]), ("role", &c.role), ("band", &c.band)],
                c.bandwidth_mhz.unwrap_or(0.0),
            );
        }
        let has_dl_mimo = modem.carriers.iter().any(|c| c.dl_mimo_layers.is_some());
        if has_dl_mimo {
            p.head("ca_component_dl_mimo_layers", "Downlink MIMO layers reported per component carrier.", "gauge");
            for (i, c) in modem.carriers.iter().take(8).enumerate() {
                if let Some(dl) = c.dl_mimo_layers {
                    p.sample(
                        "ca_component_dl_mimo_layers",
                        &[("index", INDEX_LABELS[i]), ("role", &c.role), ("band", &c.band)],
                        f64::from(dl),
                    );
                }
            }
        }
        let has_ul_mimo = modem.carriers.iter().any(|c| c.ul_mimo_layers.is_some());
        if has_ul_mimo {
            p.head("ca_component_ul_mimo_layers", "Uplink MIMO layers reported per component carrier.", "gauge");
            for (i, c) in modem.carriers.iter().take(8).enumerate() {
                if let Some(ul) = c.ul_mimo_layers {
                    p.sample(
                        "ca_component_ul_mimo_layers",
                        &[("index", INDEX_LABELS[i]), ("role", &c.role), ("band", &c.band)],
                        f64::from(ul),
                    );
                }
            }
        }
    }
    let ta = &modem.time_advance;
    if ta.lte_ta.is_some() || ta.nr5g_raw.is_some() {
        p.head("timing_advance", "Timing advance in RAT-native units.", "gauge");
        if let Some(v) = ta.lte_ta {
            p.sample("timing_advance", &[("rat", "lte")], v as f64);
        }
        if let Some(v) = ta.nr5g_raw {
            p.sample("timing_advance", &[("rat", "nr")], v as f64);
        }
    }
    p.opt_gauge("timing_advance_meters", "Distance to the serving cell implied by timing advance (m).", ta.active_meters.map(|v| v as f64));
    if !modem.thermals.is_empty() {
        p.head("temperature_celsius", "Modem thermal sensors (°C).", "gauge");
        for t in modem.thermals.iter().take(24) {
            p.sample("temperature_celsius", &[("sensor", &t.sensor)], t.celsius);
        }
    }

    // --- AT channel ------------------------------------------------------
    let at = &m.at;
    p.gauge("at_channel_healthy", "1 while the AT device is open and answering.", b(at.healthy));
    p.gauge("at_queue_depth", "AT requests waiting or executing.", at.queued as f64);
    p.counter("at_commands_total", "AT commands written to the modem.", at.commands as f64);
    p.head("at_failures_total", "AT commands that did not complete normally, by kind.", "counter");
    for (k, v) in [("error", at.errors), ("timeout", at.timeouts), ("preempted", at.preempted), ("io", at.broken)] {
        p.sample("at_failures_total", &[("kind", k)], v as f64);
    }
    p.head("at_latency_seconds", "AT command round-trip latency.", "histogram");
    let mut cum = 0u64;
    for (i, le) in LATENCY_BUCKETS_US.iter().enumerate() {
        cum += at.buckets.get(i).copied().unwrap_or(0);
        let mut le_buf = StackBuf::new();
        write_value(&mut le_buf, *le as f64 / 1_000_000.0);
        p.sample("at_latency_seconds_bucket", &[("le", le_buf.as_str())], cum as f64);
    }
    p.sample("at_latency_seconds_bucket", &[("le", "+Inf")], at.latency_count as f64);
    p.sample("at_latency_seconds_sum", &[], at.latency_sum_us as f64 / 1_000_000.0);
    p.sample("at_latency_seconds_count", &[], at.latency_count as f64);
    p.gauge("at_last_latency_seconds", "Latency of the most recent AT command.", at.last_latency_us as f64 / 1_000_000.0);

    // --- traffic / usage ---------------------------------------------------
    p.head("wan_throughput_bps", "Current rmnet throughput (bit/s).", "gauge");
    p.sample("wan_throughput_bps", &[("direction", "rx")], m.rx_bps as f64);
    p.sample("wan_throughput_bps", &[("direction", "tx")], m.tx_bps as f64);
    if m.observed_dl_bps.is_some() || m.observed_ul_bps.is_some() {
        p.head(
            "wan_observed_counter_bps",
            "Fresh primary cellular interface counter rate (bit/s); not application goodput or available capacity. Missing directions omitted.",
            "gauge",
        );
        if let Some(dl) = m.observed_dl_bps {
            p.sample("wan_observed_counter_bps", &[("direction", "dl")], dl as f64);
        }
        if let Some(ul) = m.observed_ul_bps {
            p.sample("wan_observed_counter_bps", &[("direction", "ul")], ul as f64);
        }
    }
    let u = &m.usage;
    p.head("data_cycle_bytes", "Bytes used in the current billing cycle.", "gauge");
    p.sample("data_cycle_bytes", &[("direction", "rx")], u.cycle_rx as f64);
    p.sample("data_cycle_bytes", &[("direction", "tx")], u.cycle_tx as f64);
    p.gauge("data_cycle_projected_bytes", "Projected total at the end of the billing cycle.", u.projected as f64);
    p.gauge("data_cycle_days", "Length of the current billing cycle (days).", u.cycle_days as f64);
    p.gauge("data_cycle_days_elapsed", "Days into the current billing cycle.", (u.days_elapsed * 100.0).round() / 100.0);
    if let Some(q) = u.quota {
        p.gauge("data_quota_bytes", "Configured data quota per cycle.", q as f64);
        if q > 0 {
            p.gauge("data_cycle_used_ratio", "Cycle usage as a fraction of the quota.", (u.cycle_rx + u.cycle_tx) as f64 / q as f64);
        }
    }
    p.head("data_today_bytes", "Bytes used today (local date).", "gauge");
    p.sample("data_today_bytes", &[("direction", "rx")], u.today_rx as f64);
    p.sample("data_today_bytes", &[("direction", "tx")], u.today_tx as f64);
    p.head("data_lifetime_bytes", "Bytes carried since accounting began.", "counter");
    p.sample("data_lifetime_bytes", &[("direction", "rx")], u.lifetime_rx as f64);
    p.sample("data_lifetime_bytes", &[("direction", "tx")], u.lifetime_tx as f64);
    p.gauge("standby_bytes_today", "Bytes today while not carrying failover traffic.", u.standby_today as f64);

    // --- latency -----------------------------------------------------------
    if let Some(last) = m.ping.first() {
        p.gauge("ping_up", "1 if the most recent ping got a reply.", b(last.ok));
        let mut ok_count = 0usize;
        let mut ok_sum = 0.0f64;
        for x in &m.ping {
            if x.ok {
                ok_count += 1;
                ok_sum += x.latency;
            }
        }
        p.opt_gauge("ping_latency_ms", "Most recent ping round-trip (ms).", last.ok.then_some(last.latency));
        if ok_count > 0 {
            p.gauge("ping_latency_avg_ms", "Mean ping round-trip over the recent window (ms).", ok_sum / ok_count as f64);
        }
        p.gauge(
            "ping_loss_ratio",
            "Fraction of recent pings without a reply.",
            (m.ping.len() - ok_count) as f64 / m.ping.len() as f64,
        );
    }

    // --- LinkWatch / speedtest -------------------------------------------
    p.gauge("quecwatch_enabled", "1 when LinkWatch is enabled.", b(m.quecwatch_enabled));
    let qs = if m.quecwatch_enabled { m.quecwatch.status.as_str() } else { "disabled" };
    let qs = if QUECWATCH_STATES.contains(&qs) { qs } else { "idle" };
    p.head("quecwatch_state", "LinkWatch state (one-hot).", "gauge");
    for s in QUECWATCH_STATES {
        p.sample("quecwatch_state", &[("state", s)], b(s == qs));
    }
    p.gauge("quecwatch_retry", "Current LinkWatch recovery attempt.", f64::from(m.quecwatch.retry));
    p.gauge("cell_lock_active", "1 when a 4G/5G cell lock is configured and actively engaged.", b(m.cell_lock_active));
    p.gauge("cell_lock_bypassed", "1 when the dead-man's-switch has temporarily bypassed a configured cell lock.", b(m.cell_lock_bypassed));
    if let Some(st) = m.last_speedtest.as_ref() {
        p.gauge("speedtest_last_timestamp_seconds", "When the last speedtest finished (unix).", (st.ts / if st.ts > 10_000_000_000 { 1000 } else { 1 }) as f64);
        p.gauge("speedtest_last_download_mbps", "Last speedtest download (Mbit/s).", st.download_mbps);
        p.gauge("speedtest_last_upload_mbps", "Last speedtest upload (Mbit/s).", st.upload_mbps);
        p.gauge("speedtest_last_ping_ms", "Last speedtest idle latency (ms).", st.ping_ms);
        p.gauge("speedtest_last_jitter_ms", "Last speedtest jitter (ms).", st.jitter_ms);
        p.opt_gauge(
            "speedtest_dl_loaded_latency_ms",
            "Last speedtest download loaded latency IQM (ms).",
            st.dl_latency_iqm,
        );
        p.opt_gauge(
            "speedtest_ul_loaded_latency_ms",
            "Last speedtest upload loaded latency IQM (ms).",
            st.ul_latency_iqm,
        );
    }

    // --- system ------------------------------------------------------------
    let mem = &m.memory;
    if mem.total > 0 {
        p.head("memory_bytes", "System memory.", "gauge");
        p.sample("memory_bytes", &[("type", "total")], mem.total as f64);
        p.sample("memory_bytes", &[("type", "used")], mem.used as f64);
        p.sample("memory_bytes", &[("type", "available")], mem.available as f64);
    }
    let i = &m.internals;
    p.gauge("conntrack_entries", "Netfilter conntrack entries.", i.conntrack_count as f64);
    p.gauge("conntrack_max", "Netfilter conntrack table limit.", i.conntrack_max as f64);
    if i.usrdata_total_bytes > 0 {
        p.head("flash_bytes", "/usrdata flash usage.", "gauge");
        p.sample("flash_bytes", &[("type", "total")], i.usrdata_total_bytes as f64);
        p.sample("flash_bytes", &[("type", "used")], i.usrdata_used_bytes as f64);
        p.sample("flash_bytes", &[("type", "available")], i.usrdata_avail_bytes as f64);
    }
    p.gauge("device_uptime_seconds", "Modem OS uptime.", m.device_uptime as f64);
    p.gauge("wan_up", "1 when the cellular WAN interface is up.", b(m.session_uptime.is_some()));
    let wan_up_secs = m.session_uptime.as_ref().map(|s| s.uptime_seconds).unwrap_or(0);
    p.gauge("wan_session_uptime_seconds", "Current WAN session uptime (0 when down).", wan_up_secs as f64);
    let disconnects = m
        .session_uptime
        .as_ref()
        .and_then(|s| s.disconnect_count.map(u64::from))
        .unwrap_or(m.wan_disconnects_total)
        .max(m.wan_disconnects_total);
    p.counter("wan_disconnects_total", "WAN session drops seen by this daemon run.", disconnects as f64);
    p.opt_gauge(
        "eth0_speed_mbps",
        "Negotiated eth0 link speed in Mbit/s (0 when link is down).",
        parse_eth_speed_mbps(&i.eth_speed),
    );
    if !m.interfaces.is_empty() {
        p.head("iface_rx_errors_total", "Interface receive errors from /proc/net/dev.", "counter");
        for iface in &m.interfaces {
            p.sample("iface_rx_errors_total", &[("iface", &iface.name)], iface.rx.errors as f64);
        }
        p.head("iface_rx_drops_total", "Interface receive packet drops from /proc/net/dev.", "counter");
        for iface in &m.interfaces {
            p.sample("iface_rx_drops_total", &[("iface", &iface.name)], iface.rx.drops as f64);
        }
        p.head("iface_tx_errors_total", "Interface transmit errors from /proc/net/dev.", "counter");
        for iface in &m.interfaces {
            p.sample("iface_tx_errors_total", &[("iface", &iface.name)], iface.tx.errors as f64);
        }
        p.head("iface_tx_drops_total", "Interface transmit packet drops from /proc/net/dev.", "counter");
        for iface in &m.interfaces {
            p.sample("iface_tx_drops_total", &[("iface", &iface.name)], iface.tx.drops as f64);
        }
    }
    if m.process_rss_bytes > 0 {
        p.gauge(
            "process_resident_memory_bytes",
            "Resident set size (RSS) of cellcored in bytes.",
            m.process_rss_bytes as f64,
        );
    }
    if m.process_open_fds > 0 {
        p.gauge(
            "process_open_fds",
            "Number of open file descriptors held by cellcored.",
            m.process_open_fds as f64,
        );
    }
    if i.cloudflared_present || i.cloudflared_running {
        p.gauge(
            "cloudflared_up",
            "1 when local cloudflared tunnel daemon is running with active HA connections.",
            b(i.cloudflared_up),
        );
        p.gauge(
            "cloudflared_ha_connections",
            "Number of active Cloudflare Tunnel HA connections scraped from cloudflared.",
            i.cloudflared_ha_connections as f64,
        );
    }

    // --- events / failover / notifications ------------------------------
    p.head("events_total", "Events recorded since daemon start, by type.", "counter");
    for k in EventKind::ALL {
        p.sample("events_total", &[("type", k.as_str())], m.events.get(&k).copied().unwrap_or(0) as f64);
    }
    let f = &m.failover;
    p.gauge("failover_active", "1 while the modem is carrying failover (production) traffic.", b(f.active));
    p.head("failover_source", "What decided the failover state (one-hot; all 0 in standby).", "gauge");
    for (name, src) in [("hint", Source::Hint), ("throughput", Source::Throughput)] {
        p.sample("failover_source", &[("source", name)], b(f.active && f.source == Some(src)));
    }
    p.gauge("failover_hint_fresh", "1 while a Route10 role hint is fresh.", b(f.hint_fresh));
    p.gauge("failover_avg_bps", "Throughput average used for failover detection (bit/s).", f.avg_bps as f64);
    p.gauge("failover_baseline_bps", "Configured failover throughput baseline (bit/s).", f.baseline_bps as f64);
    p.counter("failover_episodes_total", "Failover episodes started.", f.episodes_total as f64);
    p.gauge("failover_episode_seconds", "Duration of the current episode (0 in standby).", f.episode_secs as f64);
    p.gauge("failover_episode_bytes", "Bytes carried in the current episode.", f.episode_bytes as f64);
    let n = &m.notify;
    p.head("notifications_sent_total", "Notifications delivered, by sink.", "counter");
    for s in notify::SINKS {
        p.sample("notifications_sent_total", &[("sink", s)], n.sent.get(s).copied().unwrap_or(0) as f64);
    }
    p.head("notifications_failed_total", "Notification deliveries that failed, by sink.", "counter");
    for s in notify::SINKS {
        p.sample("notifications_failed_total", &[("sink", s)], n.failed.get(s).copied().unwrap_or(0) as f64);
    }
    p.head("notifications_suppressed_total", "Events not notified, by reason.", "counter");
    for r in notify::Suppress::ALL {
        p.sample("notifications_suppressed_total", &[("reason", r.as_str())], n.suppressed.get(r.as_str()).copied().unwrap_or(0) as f64);
    }
    p.counter("notifications_dropped_total", "Events dropped because the notifier queue was full.", n.dropped as f64);

    // --- native dataplane -----------------------------------------------
    let dp = &m.dataplane;
    p.opt_gauge(
        "ipa_hardware_offload_pct",
        "Percentage of Ethernet packets offloaded in Qualcomm IPA hardware.",
        dp.ipa_hardware_offload_pct.map(f64::from),
    );
    p.counter(
        "qrtr_ssr_total",
        "Modem subsystem restarts (SSR) observed on the QRTR control bus.",
        dp.qrtr_ssr_total as f64,
    );
    if !dp.mode.is_empty() {
        p.head("dataplane_mode", "Active dataplane mode (one-hot: native or coexist).", "gauge");
        for mode in ["native", "coexist"] {
            p.sample("dataplane_mode", &[("mode", mode)], b(dp.mode == mode));
        }
        p.head("dataplane_wds_connected", "1 when the native QMI WDS session for the IP family is connected.", "gauge");
        p.sample("dataplane_wds_connected", &[("family", "v4")], b(dp.wds_v4_connected));
        p.sample("dataplane_wds_connected", &[("family", "v6")], b(dp.wds_v6_connected));
        if let Some(views) = &m.wan_evidence {
            render_wan_evidence(&mut p, views);
        }
        p.head("wan_family_usable", "Deprecated: legacy probe result or WDS connected flag when absent; not proof of service. Use wan_family_evidence.", "gauge");
        p.sample("wan_family_usable", &[("family", "v4")], b(dp.wds_v4_usable.unwrap_or(dp.wds_v4_connected)));
        p.sample("wan_family_usable", &[("family", "v6")], b(dp.wds_v6_usable.unwrap_or(dp.wds_v6_connected)));
        if dp.wds_tx_drops.is_some() || dp.wds_rx_drops.is_some() {
            p.head("qmi_wds_pkt_drops_total", "QMI WDS hardware packet drops reported by the modem baseband.", "counter");
            if let Some(v) = dp.wds_tx_drops {
                p.sample("qmi_wds_pkt_drops_total", &[("direction", "tx")], f64::from(v));
            }
            if let Some(v) = dp.wds_rx_drops {
                p.sample("qmi_wds_pkt_drops_total", &[("direction", "rx")], f64::from(v));
            }
        }
        if dp.wds_tx_overflows.is_some() || dp.wds_rx_overflows.is_some() {
            p.head("qmi_wds_pkt_overflows_total", "QMI WDS hardware buffer overflows reported by the modem baseband.", "counter");
            if let Some(v) = dp.wds_tx_overflows {
                p.sample("qmi_wds_pkt_overflows_total", &[("direction", "tx")], f64::from(v));
            }
            if let Some(v) = dp.wds_rx_overflows {
                p.sample("qmi_wds_pkt_overflows_total", &[("direction", "rx")], f64::from(v));
            }
        }
        p.opt_gauge("dataplane_ipa_clk_mhz", "Current Qualcomm IPA hardware offload clock rate (MHz).", dp.ipa_clk_mhz.map(|v| v as f64));
        p.gauge("dataplane_sfe_loaded", "1 when Qualcomm shortcut-fe (SFE) fastpath modules are loaded.", b(dp.sfe_loaded));
        p.gauge("dataplane_tuning_warnings", "Number of active high-throughput kernel tuning warnings.", dp.tuning_warnings as f64);
        p.counter("dataplane_indications_total", "QMI indications received by the native dataplane supervisor.", dp.indications_total as f64);
        p.counter("dataplane_netlink_updates_total", "Netlink address/route applies performed by the native dataplane.", dp.netlink_updates_total as f64);
        p.counter("dataplane_reconnect_attempts_total", "Native WDS reconnect attempts performed by the dataplane supervisor.", dp.reconnect_attempts_total as f64);
    }
    if dp.ioss_hwp_rx.is_some() || dp.ioss_hwp_tx.is_some() || dp.ioss_exp_rx.is_some() || dp.ioss_exp_tx.is_some() {
        p.head("ipa_ioss_packets_total", "Qualcomm IPAv5/IOSS Ethernet hardware vs exception packet counters.", "counter");
        if let Some(v) = dp.ioss_hwp_rx { p.sample("ipa_ioss_packets_total", &[("path", "hwp"), ("direction", "rx")], v as f64); }
        if let Some(v) = dp.ioss_hwp_tx { p.sample("ipa_ioss_packets_total", &[("path", "hwp"), ("direction", "tx")], v as f64); }
        if let Some(v) = dp.ioss_exp_rx { p.sample("ipa_ioss_packets_total", &[("path", "exp"), ("direction", "rx")], v as f64); }
        if let Some(v) = dp.ioss_exp_tx { p.sample("ipa_ioss_packets_total", &[("path", "exp"), ("direction", "tx")], v as f64); }
    }

    // --- SDX75 PHY / QoS / Security telemetry ---------------------------
    let phy = &m.phy;
    if let Some(csi) = phy.nr5g_csi.as_ref() {
        if csi.ri > 0 {
            p.gauge("nr5g_csi_ri", "5G NR Channel State Information Rank Indicator (RI).", f64::from(csi.ri));
        }
        if csi.cqi > 0 {
            p.gauge("nr5g_csi_cqi", "5G NR Channel State Information Channel Quality Indicator (CQI).", f64::from(csi.cqi));
        }
    }
    if let Some(tx) = phy.nr5g_tx_pwr_detail.as_ref() {
        p.head("nr5g_tx_power_dbm", "5G NR uplink transmit power by channel (dBm).", "gauge");
        p.sample("nr5g_tx_power_dbm", &[("channel", "pusch")], f64::from(tx.pusch_dbm));
        p.sample("nr5g_tx_power_dbm", &[("channel", "pucch")], f64::from(tx.pucch_dbm));
        p.sample("nr5g_tx_power_dbm", &[("channel", "max")], f64::from(tx.max_dbm));
        p.sample("nr5g_tx_power_dbm", &[("channel", "srs")], f64::from(tx.srs_dbm));
        p.gauge("nr5g_tx_headroom_db", "5G NR HPUE uplink power headroom (max - PUSCH, dB).", f64::from(tx.headroom_db));
    }
    p.opt_gauge("nr5g_pathloss_db", "5G NR RF pathloss between gNodeB and UE (dB).", phy.nr5g_pathloss_db.map(f64::from));
    if let Some(dl) = phy.nr5g_dl_mcs.as_ref() {
        p.gauge("nr5g_dl_mcs", "5G NR downlink Modulation and Coding Scheme index.", f64::from(dl.mcs));
        p.gauge("nr5g_dl_mod_order", "5G NR downlink modulation order (0=QPSK,1=16QAM,2=64QAM,3=256QAM).", f64::from(dl.mod_order));
    }
    if let Some(ul) = phy.nr5g_ul_mcs.as_ref() {
        p.gauge("nr5g_ul_mcs", "5G NR uplink Modulation and Coding Scheme index.", f64::from(ul.mcs));
        p.gauge("nr5g_ul_mod_order", "5G NR uplink modulation order (0=pi/2-BPSK,1=QPSK,2=16QAM,3=64QAM,4=256QAM).", f64::from(ul.mod_order));
    }
    p.opt_gauge("nr5g_mimo_layers", "5G NR active MIMO spatial layers.", phy.nr5g_mimo_layers.map(f64::from));
    p.opt_gauge(
        "nr5g_active_rank",
        "5G NR active spatial MIMO rank.",
        phy.nr5g_active_rank.or(phy.nr5g_mimo_layers).map(f64::from),
    );
    if let Some(beam) = phy.ssb_beams.iter().find(|b| b.is_serving).or_else(|| phy.ssb_beams.first()) {
        p.gauge("nr5g_ssb_beam_id", "Serving 5G NR Synchronization Signal Block (SSB) beam index.", f64::from(beam.beam_id));
    }
    if !phy.qos_bearers.is_empty() {
        p.head("nr5g_five_qi", "Carrier-provisioned 5G QoS Identifier (5QI) per PDU session.", "gauge");
        for q in phy.qos_bearers.iter().take(8) {
            let mut qfi_buf = StackBuf::new();
            let _ = write!(qfi_buf, "{}", q.qfi);
            p.sample(
                "nr5g_five_qi",
                &[("apn", &q.apn), ("qfi", qfi_buf.as_str())],
                f64::from(q.five_qi),
            );
        }
    }
    let capped_ambr: Vec<_> = phy
        .ambr_caps
        .iter()
        .take(8)
        .filter(|a| (!a.dl_unlimited && a.dl_mbps > 0) || (!a.ul_unlimited && a.ul_mbps > 0))
        .collect();
    if !capped_ambr.is_empty() {
        p.head("nr5g_ambr_mbps", "Carrier-provisioned Session-AMBR bandwidth cap (Mbit/s).", "gauge");
        for a in capped_ambr {
            if !a.dl_unlimited && a.dl_mbps > 0 {
                p.sample("nr5g_ambr_mbps", &[("apn", &a.apn), ("direction", "dl")], a.dl_mbps as f64);
            }
            if !a.ul_unlimited && a.ul_mbps > 0 {
                p.sample("nr5g_ambr_mbps", &[("apn", &a.apn), ("direction", "ul")], a.ul_mbps as f64);
            }
        }
    }
    if let Some(sec) = phy.air_security.as_ref() {
        p.gauge(
            "air_cipher_null",
            "1 if connected on a null air-interface cipher (NEA0/EEA0); 0 when encrypted or RRC idle.",
            b(sec.null_cipher_alert),
        );
    }
    if let Some(rrc) = phy.rrc_state.as_ref() {
        p.gauge("rrc_state_code", "RRC state code (0=disconnected, 1=idle, 2=connected, 3=inactive).", f64::from(rrc.state_code));
    }
    if let Some(res) = phy.rrc_residency.as_ref() {
        p.head(
            "rrc_residency_seconds_total",
            "Cumulative time spent in each RRC state reported by AT+QNWCFG=\"rrc_time_info\" (seconds).",
            "counter",
        );
        p.sample("rrc_residency_seconds_total", &[("state", "connected")], res.connected as f64);
        p.sample("rrc_residency_seconds_total", &[("state", "idle")], res.idle as f64);
        p.sample("rrc_residency_seconds_total", &[("state", "inactive")], res.inactive as f64);
    }
    p.opt_gauge("nr5g_dl_bler_pct", "5G NR downlink block error rate (%).", phy.nr5g_dl_bler);
    p.opt_gauge("nr5g_ul_bler_pct", "5G NR uplink block error rate (%).", phy.nr5g_ul_bler);
    p.opt_gauge("lte_dl_bler_pct", "LTE downlink block error rate (%).", phy.lte_dl_bler);

    // --- SDX75 QRTR QMI DSP telemetry (TMD thermal + SAR backoff) -------
    let dsp = &m.dsp;
    if dsp.qrtr_available {
        p.gauge("qmi_tmd_throttling", "1 when any QMI Thermal Mitigation Device is actively throttling.", b(dsp.any_throttling));
        if !dsp.tmd_devices.is_empty() {
            p.head("qmi_tmd_mitigation_level", "Current QMI TMD thermal mitigation level per DSP device.", "gauge");
            for d in dsp.tmd_devices.iter().take(24) {
                p.sample("qmi_tmd_mitigation_level", &[("device", &d.name)], f64::from(d.current_level));
            }
        }
        p.opt_gauge("qmi_sar_state", "Current QMI SAR RF transmit backoff state (0 = no backoff).", dsp.sar_rf_state.map(f64::from));
    }

    // --- TLS certificate health -----------------------------------------
    let cert = &m.tls_cert;
    if !cert.source.is_empty() {
        p.gauge("tls_cert_acme_active", "1 when HTTPS is serving an ACME-issued certificate.", b(cert.source == "acme"));
        p.opt_gauge(
            "tls_cert_days_remaining",
            "Days remaining until the active HTTPS TLS certificate expires.",
            cert.days_remaining.map(|d| d as f64),
        );
    }

    // --- v5.5 runtime performance instrumentation -----------------------
    let perf = &m.perf;
    p.counter(
        "process_cpu_seconds_total",
        "Total user and system CPU time spent by cellcored in seconds.",
        perf.process_cpu_seconds,
    );
    p.head(
        "qmi_indications_total",
        "Native AF_QIPCRTR QMI indications received since daemon start, by type.",
        "counter",
    );
    for (idx, kind) in super::perf::QMI_IND_KINDS.iter().enumerate() {
        p.sample("qmi_indications_total", &[("type", kind)], perf.qmi_ind_total[idx] as f64);
    }
    let ra = crate::dataplane::lan_ra::status();
    p.head("lan_ra_active", "1 while cellcored announces the cellular IPv6 prefix on the LAN.", "gauge");
    p.sample("lan_ra_active", &[], f64::from(u8::from(ra.active)));
    p.head("lan_ra_sent_total", "IPv6 router advertisements sent on the LAN.", "counter");
    p.sample("lan_ra_sent_total", &[], ra.sent as f64);
    p.head("lan_ra_solicitations_total", "IPv6 router solicitations received from LAN devices.", "counter");
    p.sample("lan_ra_solicitations_total", &[], ra.solicitations as f64);
    let dhcp = crate::dataplane::dhcp_lan::metrics();
    p.head("dhcp_serving", "1 while cellcored hands out IPv4 addresses on the LAN.", "gauge");
    p.sample("dhcp_serving", &[], f64::from(u8::from(dhcp.serving)));
    p.head("dhcp_leases", "Active DHCP leases.", "gauge");
    p.sample("dhcp_leases", &[], dhcp.leases as f64);
    p.head("dhcp_acks_total", "DHCP leases granted or renewed.", "counter");
    p.sample("dhcp_acks_total", &[], dhcp.acks as f64);
    p.head("dhcp_naks_total", "DHCP requests refused.", "counter");
    p.sample("dhcp_naks_total", &[], dhcp.naks as f64);
    p.head("dhcp_conflicts_total", "Addresses not offered because another device already used them.", "counter");
    p.sample("dhcp_conflicts_total", &[], dhcp.conflicts as f64);
    let ssh = crate::sshd::status();
    let clock = crate::timesync::status();
    p.head("clock_synced", "1 when CellCore has checked the clock against a time server, 0 before that, when time sync is off, or when another time service keeps the clock.", "gauge");
    p.sample("clock_synced", &[], f64::from(u8::from(clock.synced)));
    if let Some(ms) = clock.offset_ms {
        p.head("clock_offset_seconds", "How far the clock was off at the last check.", "gauge");
        p.sample("clock_offset_seconds", &[], ms / 1000.0);
    }
    p.head("ssh_serving", "1 while the SSH server built into cellcored answers, 0 while it is dropbear's turn.", "gauge");
    p.sample("ssh_serving", &[], f64::from(u8::from(ssh.serving)));
    p.head("ssh_connections", "Open SSH connections.", "gauge");
    p.sample("ssh_connections", &[], ssh.connections as f64);
    p.head("ssh_logins_total", "Successful SSH logins.", "counter");
    p.sample("ssh_logins_total", &[], ssh.logins as f64);
    p.head("ssh_refused_total", "SSH connections that ended without a login.", "counter");
    p.sample("ssh_refused_total", &[], ssh.refused as f64);
    let render_ms_hist = |p: &mut Prom, name: &str, help: &str, h: &super::perf::HistogramView| {
        p.head(name, help, "histogram");
        let bucket_name = format!("{name}_bucket");
        for &(le, cnt) in &h.buckets {
            let mut le_buf = StackBuf::new();
            let _ = write!(le_buf, "{le}");
            p.sample(&bucket_name, &[("le", le_buf.as_str())], cnt as f64);
        }
        p.sample(&bucket_name, &[("le", "+Inf")], h.count as f64);
        p.sample(&format!("{name}_sum"), &[], h.sum_us as f64 / 1_000.0);
        p.sample(&format!("{name}_count"), &[], h.count as f64);
    };
    render_ms_hist(
        &mut p,
        "indication_to_consumer_duration_ms",
        "Time from QMI indication arrival to consumer-visible snapshot update (ms).",
        &perf.ind_to_consumer,
    );
    p.gauge(
        "indication_to_consumer_last_ms",
        "Most recent indication-to-consumer propagation latency (ms).",
        perf.ind_to_consumer.last_us as f64 / 1_000.0,
    );
    render_ms_hist(
        &mut p,
        "supervisor_pass_duration_ms",
        "Duration of a single native QMI supervisor pass (ms).",
        &perf.supervisor_pass,
    );
    p.gauge(
        "supervisor_pass_last_ms",
        "Most recent QMI supervisor pass duration (ms).",
        perf.supervisor_pass.last_us as f64 / 1_000.0,
    );
    render_ms_hist(
        &mut p,
        "http_api_request_duration_ms",
        "API HTTP request latency measured inside cellcored (ms).",
        &perf.http_api_req,
    );
    p.counter("http_api_requests_total", "Total /api/* HTTP requests served.", perf.http_api_req.count as f64);
    p.counter("reconnect_total", "Completed cellular WAN reconnects.", perf.reconnect_count as f64);
    p.counter("reconnect_duration_ms_sum", "Cumulative WAN reconnect duration (ms).", perf.reconnect_sum_ms as f64);
    p.gauge("reconnect_duration_last_ms", "Most recent WAN reconnect duration (ms).", perf.reconnect_last_ms as f64);
    p.gauge("wan_gap_last_ms", "Most recent measured WAN outage/restart gap (ms).", perf.wan_gap_last_ms as f64);
    p.counter("read_cache_hits_total", "Modem-backed GET requests served from write-through cache (0 AT).", perf.read_cache_hits as f64);
    p.counter("read_cache_misses_total", "Modem-backed GET requests that required a live modem query.", perf.read_cache_misses as f64);
    p.counter("passive_stall_probes_total", "Liveness probes triggered by passive TX-advancing/RX-flat stall detection.", perf.passive_stall_probes as f64);

    p.out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::{CarrierComponent, ServingCellInfo, TempSensor};

    fn sample_input() -> MetricsInput {
        let mut m = MetricsInput { version: "4.1.1".into(), now: 1000, ..Default::default() };
        m.modem.updated_at = 990;
        m.modem.identity.cfun = 1;
        m.modem.mimo.rsrp = vec![Some(-95.0), Some(-101.5), None, Some(-140.0)];
        m.modem.mimo.sinr = vec![Some(12.0)];
        m.modem.serving = Some(ServingCellInfo {
            state: "NOCONN".into(),
            rat: "NR5G-SA".into(),
            band: "n41".into(),
            pci: Some(258),
            arfcn: Some(521310),
            tx_power: Some(-3.0),
            duplex_mode: "TDD".into(),
            ..Default::default()
        });
        m.modem.carriers = vec![
            CarrierComponent { role: "PCC".into(), band: "n41".into(), bandwidth_mhz: Some(100.0), ..Default::default() },
            CarrierComponent { role: "SCC".into(), band: "n25".into(), bandwidth_mhz: Some(20.0), ..Default::default() },
        ];
        m.modem.thermals = vec![TempSensor { sensor: "modem-lte-sub6-pa1".into(), celsius: 41.5, domain: String::new() }];
        m.at = AtStatsView { healthy: true, queued: 2, commands: 10, buckets: vec![1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], latency_count: 8, latency_sum_us: 9_000_000, ..Default::default() };
        m.events.insert(EventKind::Handover, 3);
        m.failover = FailoverView { active: true, source: Some(Source::Hint), episodes_total: 1, ..Default::default() };
        m.ping = vec![
            PingPoint { timestamp: String::new(), ts: 0, host: String::new(), latency: 30.0, packet_loss: 0.0, ok: true },
            PingPoint { timestamp: String::new(), ts: 0, host: String::new(), latency: 0.0, packet_loss: 100.0, ok: false },
        ];
        m.usage.quota = Some(1000);
        m.usage.cycle_rx = 400;
        m.usage.cycle_tx = 100;
        m
    }

    fn line_value(text: &str, prefix: &str) -> Option<String> {
        text.lines().find(|l| l.starts_with(prefix)).and_then(|l| l.rsplit(' ').next()).map(str::to_string)
    }

    #[test]
    fn renders_core_series() {
        let t = render(&sample_input());
        assert_eq!(line_value(&t, "cellcore_rsrp_dbm{chain=\"1\"}").as_deref(), Some("-101.5"));
        assert!(!t.contains("cellcore_rsrp_dbm{chain=\"2\"}"), "missing chain omitted");
        assert!(t.contains("cellcore_serving_cell_info{rat=\"NR5G-SA\",band=\"n41\",pci=\"258\",arfcn=\"521310\",duplex=\"TDD\"} 1\n"));
        assert!(!t.contains("state=\"NOCONN\""));
        assert_eq!(line_value(&t, "cellcore_registered ").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_ca_components ").as_deref(), Some("2"));
        assert_eq!(line_value(&t, "cellcore_ca_bandwidth_mhz ").as_deref(), Some("120"));
        assert_eq!(line_value(&t, "cellcore_tx_power_dbm ").as_deref(), Some("-3"));
        assert_eq!(line_value(&t, "cellcore_snapshot_age_seconds ").as_deref(), Some("10"));
        assert_eq!(line_value(&t, "cellcore_events_total{type=\"handover\"}").as_deref(), Some("3"));
        assert_eq!(line_value(&t, "cellcore_events_total{type=\"ca_change\"}").as_deref(), Some("0"), "all types always present");
        assert_eq!(line_value(&t, "cellcore_failover_active ").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_failover_source{source=\"hint\"}").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_ping_loss_ratio ").as_deref(), Some("0.5"));
        assert_eq!(line_value(&t, "cellcore_data_cycle_used_ratio ").as_deref(), Some("0.5"));
        assert_eq!(line_value(&t, "cellcore_quecwatch_state{state=\"disabled\"}").as_deref(), Some("1"));
        assert!(t.contains("cellcore_temperature_celsius{sensor=\"modem-lte-sub6-pa1\"} 41.5\n"));
    }

    #[test]
    fn histogram_is_cumulative_and_consistent() {
        let t = render(&sample_input());
        let buckets: Vec<f64> = t
            .lines()
            .filter(|l| l.starts_with("cellcore_at_latency_seconds_bucket"))
            .map(|l| l.rsplit(' ').next().unwrap().parse().unwrap())
            .collect();
        assert_eq!(
            buckets,
            vec![1.0, 3.0, 6.0, 6.0, 6.0, 6.0, 6.0, 6.0, 6.0, 6.0, 6.0, 6.0, 6.0, 7.0, 8.0]
        );
        assert!(buckets.windows(2).all(|w| w[0] <= w[1]));
        // Sub-millisecond resolution: the scale starts at 250 µs, not 25 ms.
        assert!(t.contains("cellcore_at_latency_seconds_bucket{le=\"0.00025\"} 1\n"));
        assert!(t.contains("cellcore_at_latency_seconds_bucket{le=\"0.001\"} 6\n"));
        assert!(t.contains("cellcore_at_latency_seconds_bucket{le=\"0.025\"} 6\n"));
        assert!(t.contains("cellcore_at_latency_seconds_bucket{le=\"5\"} 7\n"));
        assert!(t.contains("cellcore_at_latency_seconds_bucket{le=\"+Inf\"} 8\n"));
        assert_eq!(line_value(&t, "cellcore_at_latency_seconds_sum").as_deref(), Some("9"));
        assert_eq!(line_value(&t, "cellcore_at_queue_depth").as_deref(), Some("2"));
    }

    #[test]
    fn exposition_is_well_formed() {
        let t = render(&sample_input());
        let mut typed = std::collections::HashSet::new();
        for line in t.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let name = rest.split(' ').next().unwrap();
                assert!(typed.insert(name.to_string()), "duplicate TYPE for {name}");
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            let (series, value) = line.rsplit_once(' ').expect("name value");
            assert!(value == "+Inf" || value == "NaN" || value.parse::<f64>().is_ok(), "{line}");
            let name = series.split('{').next().unwrap();
            assert!(name.starts_with("cellcore_"));
            assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'), "{name}");
            let family = name.trim_end_matches("_bucket").trim_end_matches("_sum").trim_end_matches("_count");
            assert!(typed.contains(name) || typed.contains(family), "sample before TYPE: {name}");
        }
    }

    #[test]
    fn hostile_label_values_are_escaped_and_capped() {
        let mut m = sample_input();
        m.modem.thermals = vec![TempSensor { sensor: format!("a\"b\\c\nd{}", "x".repeat(200)), celsius: 1.0, domain: String::new() }];
        let t = render(&m);
        let line = t.lines().find(|l| l.starts_with("cellcore_temperature_celsius{")).unwrap();
        assert!(line.starts_with("cellcore_temperature_celsius{sensor=\"a\\\"b\\\\cd"), "{line}");
        assert!(line.len() < 120);
    }

    #[test]
    fn empty_state_renders_without_panicking() {
        let t = render(&MetricsInput::default());
        assert!(t.contains("cellcore_snapshot_age_seconds -1\n"));
        assert!(!t.contains("serving_cell_info{"));
        assert_eq!(line_value(&t, "cellcore_registered ").as_deref(), Some("0"));
    }

    #[test]
    fn renders_sdx75_phy_and_qmi_dsp_metrics() {
        let mut m = sample_input();
        m.phy.nr5g_tx_pwr_detail = Some(crate::radio_tuning::TxPowerDetail {
            pusch_dbm: 24,
            pucch_dbm: 18,
            max_dbm: 26,
            srs_dbm: 0,
            headroom_db: 2,
        });
        m.phy.nr5g_pathloss_db = Some(114);
        m.phy.nr5g_dl_mcs = Some(crate::radio_tuning::McsDetail {
            mcs: 28,
            mod_order: 3,
            modulation: "256QAM".into(),
        });
        m.phy.nr5g_mimo_layers = Some(4);
        m.phy.qos_bearers.push(crate::radio_tuning::QosBearerEntry {
            cid: 1,
            apn: "fast.t-mobile.com".into(),
            qfi: 1,
            five_qi: 6,
            priority_label: "Postpaid Priority (5QI 6)".into(),
        });
        m.phy.air_security = Some(crate::radio_tuning::AirSecurityInfo {
            rat: "NR5G".into(),
            cipher_id: 2,
            cipher_name: "128-NEA2 (AES-CTR)".into(),
            integrity_id: 2,
            integrity_name: "128-NIA2 (AES-CMAC)".into(),
            null_cipher_alert: false,
            unregistered: false,
        });
        m.dsp.qrtr_available = true;
        m.dsp.sar_rf_state = Some(0);
        m.dsp.tmd_devices.push(crate::qmi::dsp::TmdDeviceInfo {
            name: "pa".into(),
            max_level: 3,
            current_level: 0,
            requested_level: 0,
            throttling: false,
        });

        let t = render(&m);
        assert_eq!(line_value(&t, "cellcore_nr5g_tx_power_dbm{channel=\"pusch\"}").as_deref(), Some("24"));
        assert_eq!(line_value(&t, "cellcore_nr5g_tx_headroom_db ").as_deref(), Some("2"));
        assert_eq!(line_value(&t, "cellcore_nr5g_pathloss_db ").as_deref(), Some("114"));
        assert_eq!(line_value(&t, "cellcore_nr5g_dl_mcs ").as_deref(), Some("28"));
        assert_eq!(line_value(&t, "cellcore_nr5g_mimo_layers ").as_deref(), Some("4"));
        assert_eq!(line_value(&t, "cellcore_nr5g_five_qi{apn=\"fast.t-mobile.com\",qfi=\"1\"}").as_deref(), Some("6"));
        assert_eq!(line_value(&t, "cellcore_air_cipher_null ").as_deref(), Some("0"));
        assert_eq!(line_value(&t, "cellcore_qmi_tmd_throttling ").as_deref(), Some("0"));
        assert_eq!(line_value(&t, "cellcore_qmi_tmd_mitigation_level{device=\"pa\"}").as_deref(), Some("0"));
        assert_eq!(line_value(&t, "cellcore_qmi_sar_state ").as_deref(), Some("0"));
    }

    #[test]
    fn renders_v140_antenna_ul_ca_nsa_speedtest_and_ipa_metrics() {
        let mut m = sample_input();
        // RX0=-90, RX1=-96, RX2=None, RX3=-102 -> 3 active chains, spread = 12 dB
        m.modem.mimo.rsrp = vec![Some(-90.0), Some(-96.0), None, Some(-102.0)];
        if let Some(s) = m.modem.serving.as_mut() {
            s.nsa_nr5g_rsrp = Some(-93.5);
            s.nsa_nr5g_sinr = Some(16.0);
        }
        m.modem.carriers = vec![
            CarrierComponent {
                role: "PCC".into(),
                band: "n41".into(),
                bandwidth_mhz: Some(100.0),
                ul_configured: true,
                ul_bandwidth_mhz: Some(100.0),
                ..Default::default()
            },
            CarrierComponent {
                role: "SCC".into(),
                band: "n41".into(),
                bandwidth_mhz: Some(40.0),
                ul_configured: true,
                ul_bandwidth_mhz: Some(40.0),
                ..Default::default()
            },
        ];
        m.phy.nr5g_csi = Some(crate::radio_tuning::CsiMetrics {
            mcs: 27,
            ri: 4,
            cqi: 15,
            pmi: 3,
        });
        m.phy.nr5g_active_rank = Some(4);
        m.last_speedtest = Some(SpeedtestRun {
            ts: 1_700_000_000,
            download_mbps: 820.0,
            upload_mbps: 115.0,
            ping_ms: 18.0,
            jitter_ms: 2.5,
            dl_latency_iqm: Some(31.5),
            ul_latency_iqm: Some(44.0),
            ..Default::default()
        });
        m.dataplane.mode = "native";
        m.dataplane.ipa_hardware_offload_pct = Some(98);
        m.dataplane.qrtr_ssr_total = 2;

        let t = render(&m);
        assert_eq!(line_value(&t, "cellcore_antenna_chain_present{chain=\"0\"}").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_antenna_chain_present{chain=\"1\"}").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_antenna_chain_present{chain=\"2\"}").as_deref(), Some("0"));
        assert_eq!(line_value(&t, "cellcore_antenna_chain_present{chain=\"3\"}").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_antenna_active_chains ").as_deref(), Some("3"));
        assert_eq!(line_value(&t, "cellcore_antenna_rsrp_spread_db ").as_deref(), Some("12"));
        assert_eq!(line_value(&t, "cellcore_nr5g_csi_ri ").as_deref(), Some("4"));
        assert_eq!(line_value(&t, "cellcore_nr5g_csi_cqi ").as_deref(), Some("15"));
        assert_eq!(line_value(&t, "cellcore_nr5g_active_rank ").as_deref(), Some("4"));
        assert_eq!(line_value(&t, "cellcore_ul_ca_active ").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_ul_bandwidth_mhz ").as_deref(), Some("140"));
        assert_eq!(line_value(&t, "cellcore_nsa_nr5g_rsrp_dbm ").as_deref(), Some("-93.5"));
        assert_eq!(line_value(&t, "cellcore_nsa_nr5g_sinr_db ").as_deref(), Some("16"));
        assert_eq!(line_value(&t, "cellcore_speedtest_dl_loaded_latency_ms ").as_deref(), Some("31.5"));
        assert_eq!(line_value(&t, "cellcore_speedtest_ul_loaded_latency_ms ").as_deref(), Some("44"));
        assert_eq!(line_value(&t, "cellcore_ipa_hardware_offload_pct ").as_deref(), Some("98"));
        assert_eq!(line_value(&t, "cellcore_qrtr_ssr_total ").as_deref(), Some("2"));
    }

    #[test]
    fn renders_v160_wan_down_cooldown_eth_iface_process_rrc_and_cloudflared() {
        let mut m = sample_input();
        // WAN down with monotonic disconnect counter preserved
        m.session_uptime = None;
        m.wan_disconnects_total = 4;
        // LinkWatch in cooldown must NOT be masked as idle
        m.quecwatch_enabled = true;
        m.quecwatch.status = "cooldown".into();
        // Monotonic snapshot age overrides wall-clock jump
        m.modem.updated_mono_ms = 50_000;
        m.mono_now_ms = 57_400;
        // Fallback tx_power_dbm from phy_diag when serving.tx_power is None
        if let Some(s) = m.modem.serving.as_mut() {
            s.tx_power = None;
        }
        m.phy.nr5g_tx_pwr_detail = Some(crate::radio_tuning::TxPowerDetail {
            pusch_dbm: 19,
            pucch_dbm: 14,
            max_dbm: 26,
            srs_dbm: 0,
            headroom_db: 7,
        });
        m.phy.rrc_residency = Some(crate::radio_tuning::RrcResidencySecs {
            connected: 420,
            idle: 1800,
            inactive: 65,
        });
        m.phy.nr5g_dl_bler = Some(1.5);
        m.internals.eth_speed = "2500Mb/s".into();
        m.internals.cloudflared_present = true;
        m.internals.cloudflared_running = true;
        m.internals.cloudflared_up = true;
        m.internals.cloudflared_ha_connections = 4;
        m.process_rss_bytes = 18 * 1024 * 1024;
        m.process_open_fds = 42;
        m.interfaces = vec![TrafficInterfaceStats {
            name: "rmnet_data0".into(),
            state: "up".into(),
            rx: crate::state::TrafficDirectionStats {
                bytes_total: 1000,
                bps: 0,
                packets_per_sec: 0,
                errors: 3,
                drops: 7,
            },
            tx: crate::state::TrafficDirectionStats {
                bytes_total: 500,
                bps: 0,
                packets_per_sec: 0,
                errors: 1,
                drops: 2,
            },
        }];

        let t = render(&m);
        assert_eq!(line_value(&t, "cellcore_wan_up ").as_deref(), Some("0"));
        assert_eq!(line_value(&t, "cellcore_wan_session_uptime_seconds ").as_deref(), Some("0"));
        assert_eq!(line_value(&t, "cellcore_wan_disconnects_total ").as_deref(), Some("4"));
        assert_eq!(line_value(&t, "cellcore_quecwatch_state{state=\"cooldown\"}").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_quecwatch_state{state=\"idle\"}").as_deref(), Some("0"));
        assert_eq!(line_value(&t, "cellcore_snapshot_age_seconds ").as_deref(), Some("7"));
        assert_eq!(line_value(&t, "cellcore_tx_power_dbm ").as_deref(), Some("19"));
        assert_eq!(line_value(&t, "cellcore_eth0_speed_mbps ").as_deref(), Some("2500"));
        assert_eq!(line_value(&t, "cellcore_iface_rx_errors_total{iface=\"rmnet_data0\"}").as_deref(), Some("3"));
        assert_eq!(line_value(&t, "cellcore_iface_rx_drops_total{iface=\"rmnet_data0\"}").as_deref(), Some("7"));
        assert_eq!(line_value(&t, "cellcore_iface_tx_errors_total{iface=\"rmnet_data0\"}").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_iface_tx_drops_total{iface=\"rmnet_data0\"}").as_deref(), Some("2"));
        assert_eq!(line_value(&t, "cellcore_process_resident_memory_bytes ").as_deref(), Some("18874368"));
        assert_eq!(line_value(&t, "cellcore_process_open_fds ").as_deref(), Some("42"));
        assert_eq!(line_value(&t, "cellcore_rrc_residency_seconds_total{state=\"connected\"}").as_deref(), Some("420"));
        assert_eq!(line_value(&t, "cellcore_rrc_residency_seconds_total{state=\"idle\"}").as_deref(), Some("1800"));
        assert_eq!(line_value(&t, "cellcore_rrc_residency_seconds_total{state=\"inactive\"}").as_deref(), Some("65"));
        assert_eq!(line_value(&t, "cellcore_nr5g_dl_bler_pct ").as_deref(), Some("1.5"));
        assert_eq!(line_value(&t, "cellcore_cloudflared_up ").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_cloudflared_ha_connections ").as_deref(), Some("4"));
        assert_eq!(parse_eth_speed_mbps("down"), Some(0.0));
        assert_eq!(parse_eth_speed_mbps("1000Mb/s"), Some(1000.0));
        assert_eq!(parse_eth_speed_mbps(""), None);
    }

    #[test]
    fn v7_00_replay_v4() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/v7/manifest.json");
        let cases: Vec<serde_json::Value> = serde_json::from_slice(&std::fs::read(path).expect("missing v7 fixtures")).unwrap();
        assert_eq!(cases.len(), 8);
        for case in cases {
            for frame in case["frames"].as_array().unwrap() {
                let mut m = sample_input();
                m.dataplane.mode = "native";
                m.dataplane.wds_v4_connected = frame["connected"].as_bool().unwrap();
                m.dataplane.wds_v4_usable = serde_json::from_value(frame["probe"].clone()).unwrap();
                m.now += frame["offset_ms"].as_u64().unwrap() / 1000;
                m.failover.active = case["case"] == "active-failover";
                // Legacy connected/None maps to 1, not proof of service.
                let text = render(&m);
                let (v4, _) = crate::ipc::resolve_wan_family_usable(
                    m.dataplane.wds_v4_usable, None, true, m.dataplane.wds_v4_connected, false, 0,
                );
                assert_eq!(frame["legacy"], v4, "{}", case["case"]);
                assert_eq!(line_value(&text, "cellcore_wan_family_usable{family=\"v4\"}").unwrap(), v4.to_string());
                assert_eq!(line_value(&text, "cellcore_failover_active ").unwrap(), u8::from(m.failover.active).to_string());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn v7_00_cached_contracts() {
        use axum::{body::Body, http::Request};
        use crate::ipc::{IpcRequest, dispatch_ipc};
        use futures_util::StreamExt;
        use std::{sync::atomic::Ordering, time::Duration};
        use tower::ServiceExt;

        let sbx = crate::paths::TestSandbox::new("v7-cached");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        let session = app.auth.create_session().await.unwrap();
        let log = sbx.write("children", "");
        for tool in ["ubus", "uci", "ip", "ifconfig", "qmicli", "cat", "sh", "ethtool"] {
            sbx.write_exec(&format!("bin/{tool}"), "#!/bin/sh\necho called >> \"${0%/*}/../children\"\nexit 1\n");
        }
        let at_count = || app.smd.stats().commands_total.load(Ordering::Relaxed);
        let before = at_count();
        let core = "wan_up wan_uptime l3_device modem_uptime_s at_token_ok cfun rsrp_dbm rat band mode \
                    lte_band lte_rsrp_dbm lte_rsrq_db nr_band nr_rsrp_dbm nr_sinr_db nr_rsrq_db";
        let suffix = "wan_v4_usable wan_v6_usable dl_phy_ceiling_mbps ul_phy_ceiling_mbps \
                      pre_congestion_signal ul_power_headroom_db hw_offload_mode hw_offload_pct";
        for paused in [false, true] {
            app.antenna_align.write().await.active = paused;
            let status = dispatch_ipc(app.clone(), IpcRequest::R10Status, false).await;
            assert!(status.ok && status.output.ends_with('\n'));
            let keys = status.output.lines().map(|line| line.split_once('=').unwrap().0).collect::<Vec<_>>();
            let pause = if paused { " maintenance_pause" } else { "" };
            assert_eq!(keys.join(" "), format!("{core}{pause} {suffix}"));
            assert_eq!(status.output.lines().any(|s| s == "maintenance_pause=1"), paused);
        }

        let router = crate::obs::metrics_routes().merge(crate::dataplane::routes())
            .with_state(crate::http::HttpCtx { app: app.clone(), enforce_uhttpd_loopback: true });
        let get = async |uri: &'static str| {
            let request = Request::builder().uri(uri).header("cookie", format!("qm_session={}", session.token))
                .body(Body::empty()).unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), 200);
            response
        };
        for (op, uri, mime) in [
            ("metrics", "/api/v1/metrics", "text/plain; version=0.0.4; charset=utf-8"),
            ("phy-capacity", "/api/v1/dataplane/phy-capacity", "application/json"),
        ] {
            let parsed = crate::cli::parse_cellctl_args(&[op.to_string(), "--json".into()]).unwrap();
            assert!(parsed.json && parsed.args.is_empty());
            assert_eq!(parsed.command, op);
            let req = serde_json::from_value(serde_json::json!({"op": parsed.command})).unwrap();
            let cli = dispatch_ipc(app.clone(), req, false).await;
            assert!(cli.ok);
            let response = get(uri).await;
            assert_eq!(response.headers()["content-type"], mime);
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
            for text in [cli.output.as_str(), std::str::from_utf8(&bytes).unwrap()] {
                if op == "metrics" {
                    assert!(line_value(text, "cellcore_failover_active ").is_some());
                } else {
                    let cap: serde_json::Value = serde_json::from_str(text).unwrap();
                    assert!(cap["dlPhyCeilingMbps"].is_number() && cap["preCongestionSignal"].is_string());
                }
            }
        }
        let response = get("/api/v1/dataplane/phy-capacity/stream").await;
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        let mut stream = response.into_body().into_data_stream();
        let start = tokio::time::Instant::now();
        let first = stream.next().await.unwrap().unwrap();
        assert!(first.starts_with(b"event: phy_capacity\ndata: "));
        assert_eq!(start.elapsed(), Duration::ZERO);
        // One shared fanout snapshot can follow the per-client initial event.
        let mut saw_heartbeat = false;
        for _ in 0..2 {
            let last = tokio::time::Instant::now();
            let frame = tokio::time::timeout(Duration::from_millis(5010), stream.next()).await.unwrap().unwrap().unwrap();
            if frame.starts_with(b": heartbeat") {
                assert!((5000..=5002).contains(&last.elapsed().as_millis()));
                saw_heartbeat = true;
                break;
            }
            assert!(frame.starts_with(b"event: phy_capacity"));
        }
        assert!(saw_heartbeat);
        assert_eq!(at_count() - before, 0);
        assert_eq!(std::fs::read_to_string(log).unwrap().lines().count(), 0);
    }

    #[test]
    fn v7_01_evidence_is_scoped_and_missing_age_is_not_zero() {
        use crate::dataplane::WanEvidence;
        use cellcore_model::{Family::*, Vantage::*, Verdict::*};
        let mut m = sample_input();
        m.dataplane.mode = "native";
        m.dataplane.wds_v4_connected = true;
        m.dataplane.wds_v6_connected = true;
        m.wan_evidence = Some([
            WanEvidence { family: V4, vantage: Gateway, verdict: Unsupported, age_ms: None, expires_in_ms: None },
            WanEvidence { family: V4, vantage: Downstream, verdict: Unverified, age_ms: None, expires_in_ms: None },
            WanEvidence { family: V6, vantage: Gateway, verdict: Verified, age_ms: Some(1250), expires_in_ms: Some(121_750) },
            WanEvidence { family: V6, vantage: Downstream, verdict: Unverified, age_ms: None, expires_in_ms: None },
        ]);
        let t = render(&m);
        assert_eq!(t.matches("\ncellcore_wan_family_evidence{").count(), 4);
        assert_eq!(t.matches("\ncellcore_wan_family_evidence_age_seconds{").count(), 1);
        assert!(t.contains("cellcore_wan_family_evidence_age_seconds{family=\"v6\",vantage=\"gateway\"} 1.25\n"));
        for (family, vantage, verdict) in [
            ("v4", "gateway", "unsupported"), ("v4", "downstream", "unverified"),
            ("v6", "gateway", "verified"), ("v6", "downstream", "unverified"),
        ] {
            assert!(t.contains(&format!("cellcore_wan_family_evidence{{family=\"{family}\",vantage=\"{vantage}\",verdict=\"{verdict}\"}} 1\n")));
        }
    }

    #[test]
    fn v7_01_legacy_help_warns_about_bearer_fallback() {
        let mut m = sample_input();
        m.dataplane.mode = "native";
        m.dataplane.wds_v4_connected = true;
        let t = render(&m);
        assert_eq!(line_value(&t, "cellcore_wan_family_usable{family=\"v4\"}").as_deref(), Some("1"));
        assert!(t.contains("# HELP cellcore_wan_family_usable Deprecated"));
    }

    #[test]
    fn renders_v200_wan_family_usable_and_qmi_wds_pkt_drop_counters() {
        let mut m = sample_input();
        m.dataplane.mode = "native";
        m.dataplane.wds_v4_connected = true;
        m.dataplane.wds_v6_connected = true;
        m.dataplane.wds_v4_usable = Some(true);
        m.dataplane.wds_v6_usable = Some(false);
        m.dataplane.wds_tx_drops = Some(12);
        m.dataplane.wds_rx_drops = Some(34);
        m.dataplane.wds_tx_overflows = Some(5);
        m.dataplane.wds_rx_overflows = Some(7);

        let t = render(&m);
        assert_eq!(line_value(&t, "cellcore_wan_family_usable{family=\"v4\"}").as_deref(), Some("1"));
        assert_eq!(line_value(&t, "cellcore_wan_family_usable{family=\"v6\"}").as_deref(), Some("0"));
        assert_eq!(line_value(&t, "cellcore_qmi_wds_pkt_drops_total{direction=\"tx\"}").as_deref(), Some("12"));
        assert_eq!(line_value(&t, "cellcore_qmi_wds_pkt_drops_total{direction=\"rx\"}").as_deref(), Some("34"));
        assert_eq!(line_value(&t, "cellcore_qmi_wds_pkt_overflows_total{direction=\"tx\"}").as_deref(), Some("5"));
        assert_eq!(line_value(&t, "cellcore_qmi_wds_pkt_overflows_total{direction=\"rx\"}").as_deref(), Some("7"));
    }

    #[test]
    fn v7_05_observed_counter_bps_metric_omits_missing_directions() {
        let mut m = sample_input();
        assert!(!render(&m).contains("cellcore_wan_observed_counter_bps"));

        m.observed_dl_bps = Some(250_000_000);
        m.observed_ul_bps = None;
        let dl_only = render(&m);
        assert_eq!(
            line_value(&dl_only, "cellcore_wan_observed_counter_bps{direction=\"dl\"}").as_deref(),
            Some("250000000")
        );
        assert!(!dl_only.contains("cellcore_wan_observed_counter_bps{direction=\"ul\"}"));

        m.observed_ul_bps = Some(40_000_000);
        let both = render(&m);
        assert_eq!(
            line_value(&both, "cellcore_wan_observed_counter_bps{direction=\"ul\"}").as_deref(),
            Some("40000000")
        );
    }
}
