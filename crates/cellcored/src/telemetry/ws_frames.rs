use std::time::{Duration, Instant};

use crate::{
    parsers::{MimoSignalData, ServingCellInfo},
    state::{
        AppState, DataUsageState, MemoryTelemetry, PingPoint, TrafficInterfaceStats,
        UptimeTelemetry, format_today_ymd,
    },
};

use super::*;

// ---------------------------------------------------------------------------
// WebSocket frames: serialised straight from borrowed data, once per frame
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
pub(super) struct RfSnapshotFrame<'a> {
    pub(super) channel: &'static str,
    pub(super) modem: &'a crate::state::ModemSnapshot,
}

#[derive(serde::Serialize)]
pub(super) struct AlignFrame<'a> {
    pub(super) channel: &'static str,
    pub(super) align: &'a crate::state::AntennaAlignState,
}

#[derive(serde::Serialize)]
pub(super) struct PingFrame<'a> {
    pub(super) channel: &'static str,
    pub(super) timestamp: &'a str,
    pub(super) host: &'a str,
    pub(super) latency: f64,
    pub(super) packet_loss: f64,
    pub(super) ok: bool,
}

#[derive(serde::Serialize)]
pub(super) struct UptimeFrame<'a> {
    pub(super) channel: &'static str,
    pub(super) uptime_seconds: u64,
    pub(super) uptime_formatted: &'a str,
    pub(super) is_connected: bool,
    pub(super) disconnect_count: u32,
    pub(super) timestamp: &'a str,
}

#[derive(serde::Serialize)]
pub(super) struct MemoryFrame<'a> {
    pub(super) channel: &'static str,
    pub(super) total: u64,
    pub(super) used: u64,
    pub(super) available: u64,
    pub(super) percent: f64,
    pub(super) timestamp: &'a str,
}

#[derive(serde::Serialize)]
pub(super) struct DeviceUptimeFrame<'a> {
    pub(super) channel: &'static str,
    pub(super) uptime_seconds: u64,
    pub(super) uptime_formatted: &'a str,
    pub(super) timestamp: &'a str,
}

#[derive(serde::Serialize, Default, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub(super) struct UsageSummary {
    pub(super) today_rx: u64,
    pub(super) today_tx: u64,
    pub(super) month_rx: u64,
    pub(super) month_tx: u64,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct NetworkMonitorFrame<'a> {
    pub(super) channel: &'static str,
    pub(super) interfaces: Vec<&'a TrafficInterfaceStats>,
    pub(super) usage_summary: UsageSummary,
}

/// The rows of the once-a-second `network-monitor` frame: the cellular
/// (`rmnet*`) and LAN (`eth*`) interfaces, which is all the live traffic view
/// picks from. Loopback, bridges, dummies and tunnels stay out of the frame;
/// the full table is in `/bootstrap`, the REST views and Prometheus.
pub(super) fn network_monitor_rows(ifaces: &[TrafficInterfaceStats]) -> Vec<&TrafficInterfaceStats> {
    ifaces
        .iter()
        .filter(|i| i.name.starts_with("rmnet") || i.name.starts_with("eth"))
        .collect()
}

pub(super) fn rf_snapshot_frame(modem: &crate::state::ModemSnapshot) -> RfSnapshotFrame<'_> {
    RfSnapshotFrame { channel: "rf_snapshot", modem }
}


/// Snapshot parts that only a full poll (every 30 s or more) changes. A
/// broadcast `rf_snapshot` leaves them out while they equal what was last
/// sent: every client got them in its initial frames (and from bootstrap) and
/// keeps the last value of a key a frame does not carry.
#[cfg(test)]
pub(super) const RF_SLOW_PARTS: [&str; 4] = ["identity", "thermals", "bearers", "timeAdvance"];
/// A complete frame goes out at least this often all the same.
pub(super) const RF_FULL_FRAME_EVERY: Duration = Duration::from_secs(30);

type SlowPartsFingerprint = (u64, usize);

static RF_SLOW_SENT: std::sync::Mutex<Option<(SlowPartsFingerprint, Instant)>> =
    std::sync::Mutex::new(None);

struct HashWriter {
    hasher: std::collections::hash_map::DefaultHasher,
    len: usize,
}

impl std::io::Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::hash::Hasher::write(&mut self.hasher, buf);
        self.len += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct SlowPartsRef<'a> {
    identity: &'a crate::state::ModemIdentity,
    thermals: &'a [crate::parsers::TempSensor],
    bearers: &'a [crate::parsers::WwanBearerInfo],
    time_advance: &'a crate::parsers::TimeAdvanceInfo,
}

fn slow_parts_fingerprint(modem: &crate::state::ModemSnapshot) -> Option<SlowPartsFingerprint> {
    let mut w = HashWriter {
        hasher: std::collections::hash_map::DefaultHasher::new(),
        len: 0,
    };
    let slow = SlowPartsRef {
        identity: &modem.identity,
        thermals: &modem.thermals,
        bearers: &modem.bearers,
        time_advance: &modem.time_advance,
    };
    serde_json::to_writer(&mut w, &slow).ok()?;
    Some((std::hash::Hasher::finish(&w.hasher), w.len))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BorrowedModemSnapshot<'a> {
    updated_at: u64,
    answering: Option<bool>,
    operator: &'a str,
    serving: Option<&'a ServingCellInfo>,
    carriers: &'a [crate::parsers::CarrierComponent],
    mimo: &'a MimoSignalData,
    #[serde(skip_serializing_if = "Option::is_none")]
    bearers: Option<&'a [crate::parsers::WwanBearerInfo]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    time_advance: Option<&'a crate::parsers::TimeAdvanceInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    thermals: Option<&'a [crate::parsers::TempSensor]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<&'a crate::state::ModemIdentity>,
    public_ip: Option<&'a str>,
}

#[derive(serde::Serialize)]
struct BroadcastRfSnapshotFrame<'a> {
    channel: &'static str,
    modem: BorrowedModemSnapshot<'a>,
}

pub(super) fn build_broadcast_rf_frame(
    modem: &crate::state::ModemSnapshot,
    last: &mut Option<(SlowPartsFingerprint, Instant)>,
    now: Instant,
) -> Option<axum::extract::ws::Utf8Bytes> {
    let fp = slow_parts_fingerprint(modem);
    let unchanged = fp.is_some_and(|cur| {
        last.as_ref().is_some_and(|&(sent, at)| {
            sent == cur && now.saturating_duration_since(at) < RF_FULL_FRAME_EVERY
        })
    });
    if !unchanged
        && let Some(cur) = fp
    {
        *last = Some((cur, now));
    }
    let frame = BroadcastRfSnapshotFrame {
        channel: "rf_snapshot",
        modem: BorrowedModemSnapshot {
            updated_at: modem.updated_at,
            answering: modem.answering,
            operator: &modem.operator,
            serving: modem.serving.as_ref(),
            carriers: &modem.carriers,
            mimo: &modem.mimo,
            bearers: (!unchanged).then_some(modem.bearers.as_slice()),
            time_advance: (!unchanged).then_some(&modem.time_advance),
            thermals: (!unchanged).then_some(modem.thermals.as_slice()),
            identity: (!unchanged).then_some(&modem.identity),
            public_ip: modem.public_ip.as_deref(),
        },
    };
    serde_json::to_string(&frame).ok().map(axum::extract::ws::Utf8Bytes::from)
}

pub(super) fn broadcast_rf_frame(
    modem: &crate::state::ModemSnapshot,
) -> Option<axum::extract::ws::Utf8Bytes> {
    let mut last = RF_SLOW_SENT.lock().unwrap_or_else(|e| e.into_inner());
    build_broadcast_rf_frame(modem, &mut last, Instant::now())
}

/// Heartbeat interval for diffed 2s system vitals WebSocket frames.
pub(super) const VITALS_WS_HEARTBEAT: Duration = Duration::from_secs(30);
const MEMORY_WS_DIFF_BYTES: u64 = 512 * 1024;
const MEMORY_WS_DIFF_PERCENT: f64 = 0.5;

/// Tracks the last-broadcast system vitals frames so the 2s vitals poller only
/// pushes `memory`, `device_uptime`, and `uptime` frames over WebSocket when
/// fields meaningfully change or the 30s heartbeat expires.
#[derive(Default)]
pub(super) struct VitalsBroadcastDiff {
    last_mem: Option<(u64, u64, f64, Instant)>,
    last_dev_up: Option<(u64, Instant)>,
    last_sess_up: Option<(Option<bool>, Option<u32>, u64, Instant)>,
}

impl VitalsBroadcastDiff {
    pub(super) fn should_broadcast_memory(&mut self, mem: &MemoryTelemetry, now: Instant) -> bool {
        let send = match self.last_mem {
            None => true,
            Some((total, used, pct, at)) => {
                total != mem.total
                    || used.abs_diff(mem.used) >= MEMORY_WS_DIFF_BYTES
                    || (pct - mem.percent).abs() >= MEMORY_WS_DIFF_PERCENT
                    || now.saturating_duration_since(at) >= VITALS_WS_HEARTBEAT
            }
        };
        if send {
            self.last_mem = Some((mem.total, mem.used, mem.percent, now));
        }
        send
    }

    pub(super) fn should_broadcast_device_uptime(
        &mut self,
        up: &UptimeTelemetry,
        now: Instant,
    ) -> bool {
        let send = match self.last_dev_up {
            None => true,
            Some((secs, at)) => {
                up.uptime_seconds < secs
                    || now.saturating_duration_since(at) >= VITALS_WS_HEARTBEAT
            }
        };
        if send {
            self.last_dev_up = Some((up.uptime_seconds, now));
        }
        send
    }

    pub(super) fn should_broadcast_session_uptime(
        &mut self,
        up: &UptimeTelemetry,
        now: Instant,
    ) -> bool {
        let send = match self.last_sess_up {
            None => true,
            Some((conn, discs, secs, at)) => {
                conn != up.is_connected
                    || discs != up.disconnect_count
                    || up.uptime_seconds < secs
                    || now.saturating_duration_since(at) >= VITALS_WS_HEARTBEAT
            }
        };
        if send {
            self.last_sess_up = Some((up.is_connected, up.disconnect_count, up.uptime_seconds, now));
        }
        send
    }
}

pub(super) fn align_frame(align: &crate::state::AntennaAlignState) -> AlignFrame<'_> {
    AlignFrame { channel: "antenna_align", align }
}

pub(super) fn ping_frame(p: &PingPoint) -> PingFrame<'_> {
    PingFrame {
        channel: "ping",
        timestamp: &p.timestamp,
        host: &p.host,
        latency: p.latency,
        packet_loss: p.packet_loss,
        ok: p.ok,
    }
}

pub(super) fn uptime_frame(sess: &UptimeTelemetry) -> UptimeFrame<'_> {
    UptimeFrame {
        channel: "uptime",
        uptime_seconds: sess.uptime_seconds,
        uptime_formatted: &sess.uptime_formatted,
        is_connected: sess.is_connected.unwrap_or(false),
        disconnect_count: sess.disconnect_count.unwrap_or_else(disconnect_count),
        timestamp: &sess.timestamp,
    }
}

pub(super) fn memory_frame(mem: &MemoryTelemetry) -> MemoryFrame<'_> {
    MemoryFrame {
        channel: "memory",
        total: mem.total,
        used: mem.used,
        available: mem.available,
        percent: mem.percent,
        timestamp: &mem.timestamp,
    }
}

pub(super) fn device_uptime_frame(up: &UptimeTelemetry) -> DeviceUptimeFrame<'_> {
    DeviceUptimeFrame {
        channel: "device_uptime",
        uptime_seconds: up.uptime_seconds,
        uptime_formatted: &up.uptime_formatted,
        timestamp: &up.timestamp,
    }
}

pub(super) fn usage_summary(u: &DataUsageState, today: &str, month: &str) -> UsageSummary {
    let d = u.daily.iter().find(|e| e.date == today);
    let m = u.monthly.iter().find(|e| e.month == month);
    UsageSummary {
        today_rx: d.map_or(0, |x| x.rx_bytes),
        today_tx: d.map_or(0, |x| x.tx_bytes),
        month_rx: m.map_or(0, |x| x.rx_bytes),
        month_tx: m.map_or(0, |x| x.tx_bytes),
    }
}

/// The frames a WebSocket client is sent the moment it subscribes, built
/// from cached state (no AT, no file reads): the page shows live values at
/// once instead of waiting for each channel's next tick. Also wakes the RF
/// loop so a fresh snapshot follows within one batch instead of up to 15 s.
pub async fn ws_initial_frames(state: &AppState) -> Vec<axum::extract::ws::Utf8Bytes> {
    state.wake_rf_loop();
    initial_frames(state).await
}

pub(super) async fn initial_frames(state: &AppState) -> Vec<axum::extract::ws::Utf8Bytes> {
    use crate::state::ws_frame;
    let mut out = Vec::with_capacity(7);
    {
        let m = state.modem.read().await;
        if m.updated_at != 0 {
            out.extend(ws_frame(&rf_snapshot_frame(&m)));
        }
    }
    {
        let tr = state.traffic.read().await;
        if !tr.interfaces.is_empty() {
            let (today, month, _) = format_today_ymd();
            let summary = usage_summary(&*state.data_usage.read().await, &today, &month);
            out.extend(ws_frame(&NetworkMonitorFrame {
                channel: "network-monitor",
                interfaces: network_monitor_rows(&tr.interfaces),
                usage_summary: summary,
            }));
        }
    }
    {
        let sess = state.session_uptime.read().await;
        if !sess.timestamp.is_empty() {
            out.extend(ws_frame(&uptime_frame(&sess)));
        }
    }
    {
        let mem = state.memory.read().await;
        if mem.total != 0 {
            out.extend(ws_frame(&memory_frame(&mem)));
        }
    }
    {
        let up = state.device_uptime.read().await;
        if !up.timestamp.is_empty() {
            out.extend(ws_frame(&device_uptime_frame(&up)));
        }
    }
    if let Some(p) = state.ping_realtime.read().await.back() {
        out.extend(ws_frame(&ping_frame(p)));
    }
    {
        let a = state.antenna_align.read().await;
        if a.active {
            out.extend(ws_frame(&align_frame(&a)));
        }
    }
    out
}

