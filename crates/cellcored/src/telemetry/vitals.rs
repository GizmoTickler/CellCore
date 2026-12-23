use std::{
    collections::HashMap,
    fs,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::{
    auth::now_secs,
    reconcile::current_usb_gadget_udc,
    state::{
        AppState, DailyUsageEntry, DataUsageState, MemoryTelemetry, MonthlyUsageEntry,
        TrafficDirectionStats, TrafficHistoryPoint, TrafficInterfaceStats, UptimeTelemetry,
        format_now_hms, format_today_ymd, load_json_or_default, save_json_compact_atomic,
        save_json_compact_tmpfs,
    },
    proc_exec::run_cmd,
};

use super::*;

/// Load whichever of `/tmp/cellcore/data_usage.json` and `/etc/cellcore/data_usage.json`
/// has the newer mtime and parses cleanly, avoiding stale tmpfs snapshots overriding newer flash state.
pub fn load_initial_data_usage() -> DataUsageState {
    let tmp_p = crate::paths::p(DATA_USAGE_TMP_PATH);
    let etc_p = crate::paths::p(DATA_USAGE_PATH);
    let read_pair = |path: &str| -> Option<(Option<SystemTime>, DataUsageState)> {
        let raw = fs::read_to_string(path).ok()?;
        let parsed = serde_json::from_str::<DataUsageState>(&raw).ok()?;
        let mtime = fs::metadata(path).ok().and_then(|m| m.modified().ok());
        Some((mtime, parsed))
    };
    match (read_pair(&tmp_p), read_pair(&etc_p)) {
        (Some((Some(tm), tv)), Some((Some(em), ev))) => {
            if em > tm {
                ev
            } else {
                tv
            }
        }
        (Some((_, tv)), Some((_, _))) => tv,
        (Some((_, tv)), None) => tv,
        (None, Some((_, ev))) => ev,
        (None, None) => load_json_or_default(DATA_USAGE_PATH),
    }
}


#[derive(Debug, Default)]
pub struct UsageFlushTracker {
    pub pending_pre_ntp_rx: u64,
    pub pending_pre_ntp_tx: u64,
    pub bytes_since_etc_flush: u64,
    pub pending_tmp_dirty: bool,
    pub last_tmp_flush: Option<Instant>,
    pub last_etc_flush: Option<Instant>,
    /// VLAN slices use the same plan: their counters at the last look.
    slice_counters: HashMap<String, (u64, u64)>,
}

impl UsageFlushTracker {
    /// Traffic of VLAN slices since the last look goes into the same total.
    fn count_slices(&mut self, ifaces: &[TrafficInterfaceStats], slices: &[String]) {
        self.slice_counters.retain(|name, _| slices.contains(name));
        for i in ifaces.iter().filter(|i| slices.contains(&i.name)) {
            let now = (i.rx.bytes_total, i.tx.bytes_total);
            if let Some(before) = self.slice_counters.insert(i.name.clone(), now) {
                // A counter that went back started again from zero.
                let since = |now: u64, before: u64| now.checked_sub(before).unwrap_or(now);
                self.pending_pre_ntp_rx = self.pending_pre_ntp_rx.saturating_add(since(now.0, before.0));
                self.pending_pre_ntp_tx = self.pending_pre_ntp_tx.saturating_add(since(now.1, before.1));
            }
        }
    }

    pub fn new_at_boot(now: Instant) -> Self {
        Self {
            last_tmp_flush: Some(now),
            last_etc_flush: Some(now),
            ..Default::default()
        }
    }
}

pub fn parse_eth_sysfs_speed(
    carrier_raw: Option<&str>,
    speed_raw: Option<&str>,
    duplex_raw: Option<&str>,
) -> (String, String) {
    let duplex = duplex_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string();
    if carrier_raw.is_some_and(|c| c.trim() == "0") {
        return ("down".into(), "down".into());
    }
    let Some(sp_str) = speed_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return ("down".into(), "down".into());
    };
    match sp_str.parse::<i64>() {
        Ok(sp) if sp > 0 => (format!("{sp}Mb/s"), duplex),
        _ => ("down".into(), "down".into()),
    }
}

/// One-`read` fetch of a small `/sys` or `/proc/sys` value (sandbox-mapped).
pub(super) fn read_scalar(path: &str) -> Option<String> {
    crate::parsers::read_sysfs_scalar(std::path::Path::new(&crate::paths::p(path)))
}

pub fn read_eth0_speed_and_duplex() -> (String, String) {
    let carrier = read_scalar("/sys/class/net/eth0/carrier");
    let speed = read_scalar("/sys/class/net/eth0/speed");
    let duplex = read_scalar("/sys/class/net/eth0/duplex");
    parse_eth_sysfs_speed(carrier.as_deref(), speed.as_deref(), duplex.as_deref())
}

pub fn is_eth0_degraded_auto(eth_link_speed_cfg: &str, actual_speed: &str, duplex: &str) -> bool {
    eth_link_speed_cfg.trim().eq_ignore_ascii_case("auto")
        && actual_speed != "down"
        && (actual_speed == "100Mb/s"
            || actual_speed == "10Mb/s"
            || duplex.trim().eq_ignore_ascii_case("half"))
}


pub(super) struct NetDevRow {
    name: String,
    rx_bytes: u64,
    rx_pkts: u64,
    rx_errors: u64,
    rx_drops: u64,
    tx_bytes: u64,
    tx_pkts: u64,
    tx_errors: u64,
    tx_drops: u64,
    oper: Option<String>,
}

/// Operstate files are re-read every this often without kernel link events.
pub(super) const OPERSTATE_POLL: Duration = Duration::from_secs(5);
/// ... and this often as a safety net while link events are delivered.
pub(super) const OPERSTATE_SAFETY_POLL: Duration = Duration::from_secs(60);

/// Whether the per-interface `operstate` files are read on this tick.
/// `since_last`: time since the last read (`None` = never). `nl_gen`: the
/// kernel event generation now (`None` = no event subscription).
/// `seen_gen`: the generation at the last read.
pub(crate) fn operstate_refresh_due(
    since_last: Option<Duration>,
    nl_gen: Option<u64>,
    seen_gen: Option<u64>,
) -> bool {
    let Some(since) = since_last else {
        return true;
    };
    match nl_gen {
        None => since >= OPERSTATE_POLL,
        Some(g) => seen_gen != Some(g) || since >= OPERSTATE_SAFETY_POLL,
    }
}

/// Zero-fork persistent reader for `/proc/net/snmp` (`Ip: ForwDatagrams`) and
/// `/proc/net/snmp6` (`Ip6OutForwDatagrams`) so transit/forwarded packet rates
/// exclude modem-local `INPUT`/`OUTPUT` sockets (built-in speedtests, embedded
/// Zero Trust/WireGuard tunnels, Web UI/SSH, and health probes) on any Linux
/// cellular modem (Quectel, Fibocom, etc.).
#[derive(Default)]
pub(super) struct SnmpForwardReader {
    v4_file: Option<(String, fs::File)>,
    v6_file: Option<(String, fs::File)>,
    buf: Vec<u8>,
    prev_fwd_pkts: Option<u64>,
}

impl SnmpForwardReader {
    fn read_slot<'a>(slot: &mut Option<(String, fs::File)>, buf: &'a mut Vec<u8>, rel: &str) -> Option<&'a str> {
        use std::os::unix::fs::FileExt;
        const MAX: usize = 64 * 1024;
        let path = crate::paths::p(rel);
        if slot.as_ref().is_none_or(|(p, _)| *p != path) {
            *slot = Some((path.clone(), fs::File::open(&path).ok()?));
        }
        if buf.len() < 4096 {
            buf.resize(4096, 0);
        }
        let mut len = 0usize;
        loop {
            if len == buf.len() {
                if len >= MAX {
                    break;
                }
                buf.resize((len * 2).min(MAX), 0);
            }
            let (_, file) = slot.as_ref()?;
            match file.read_at(&mut buf[len..], len as u64) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    *slot = None;
                    return None;
                }
            }
        }
        std::str::from_utf8(&buf[..len]).ok()
    }

    /// Sample cumulative IPv4 + IPv6 kernel-forwarded datagrams and return the
    /// delta since the previous tick (`None` on the initial baseline tick or
    /// when `/proc/net/snmp` is absent).
    pub(super) fn sample_delta(&mut self) -> Option<u64> {
        let v4 = Self::read_slot(&mut self.v4_file, &mut self.buf, "/proc/net/snmp")
            .and_then(parse_ipv4_forw_datagrams)?;
        let v6 = Self::read_slot(&mut self.v6_file, &mut self.buf, "/proc/net/snmp6")
            .and_then(parse_ipv6_forw_datagrams)
            .unwrap_or(0);
        let total = v4.wrapping_add(v6);
        let delta = self.prev_fwd_pkts.map(|prev| total.saturating_sub(prev));
        self.prev_fwd_pkts = Some(total);
        delta
    }
}

pub(super) fn parse_ipv4_forw_datagrams(snmp: &str) -> Option<u64> {
    let mut lines = snmp.lines();
    while let Some(hdr) = lines.next() {
        let Some(hdr_cols) = hdr.strip_prefix("Ip:") else {
            continue;
        };
        let col_idx = hdr_cols
            .split_whitespace()
            .position(|c| c == "ForwDatagrams")?;
        let val_line = lines.next()?;
        let val_cols = val_line.strip_prefix("Ip:")?;
        return val_cols.split_whitespace().nth(col_idx)?.parse::<u64>().ok();
    }
    None
}

pub(super) fn parse_ipv6_forw_datagrams(snmp6: &str) -> Option<u64> {
    for line in snmp6.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("Ip6OutForwDatagrams") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

/// True for cellular WAN bearer / QMAP interfaces across Quectel & Fibocom
/// SDX75/X72/X62/X65 Linux stacks (`rmnet*`, `wwan*`, `ccmni*`, `usb_rmnet*`).
pub(super) fn is_cellular_wan_iface(name: &str) -> bool {
    name.starts_with("rmnet")
        || name.starts_with("wwan")
        || name.starts_with("ccmni")
        || name.starts_with("usb_rmnet")
}

/// True for raw Qualcomm IPA / MHI QMAP multiplex parent buses (`rmnet_ipa*`,
/// `rmnet_mhi0`, `rmnet_usb0`) that carry IMS/SOS/QMI control frames alongside
/// child L3 PDN bearers (`rmnet_data*`, `rmnet_mhi0.*`).
pub(super) fn is_cellular_mux_parent(name: &str) -> bool {
    name.starts_with("rmnet_ipa") || name == "rmnet_mhi0" || name == "rmnet_usb0"
}

/// True for downstream host / LAN interfaces across RJ45 2.5G/10G sleds
/// (`eth*`, `br-lan`), USB 3.x enclosures (`usb*`, `ecm*`, `rndis*`, `ncm*`),
/// and PCIe MHI host boards (`mhi_swip*`, `pcie*`).
pub(super) fn is_downstream_host_iface(name: &str) -> bool {
    name == "br-lan"
        || name.starts_with("eth")
        || (name.starts_with("usb") && !name.starts_with("usb_rmnet"))
        || name.starts_with("ecm")
        || name.starts_with("rndis")
        || name.starts_with("ncm")
        || name.starts_with("mhi_swip")
        || name.starts_with("pcie")
}

/// Pure transit-rate estimator separating genuine downstream↔cellular forwarded
/// failover traffic from modem-local `INPUT`/`OUTPUT` traffic:
/// - In Linux software routing (`!hw_offload_active`), `/proc/net/snmp{,6}`
///   `ForwDatagrams` bounds transit packet count (`0` forwarded packets => `0`
///   transit bytes/bps, even during a 1+ Gbps local speedtest or tunnel burst).
/// - When hardware offload (`IPAv5` / `SFE`) bypasses Linux `ip_forward` (or
///   when `/proc/net/snmp` is unavailable), `min(wan, lan)` bounds transit by
///   conservation of flow across downstream host and cellular WAN ports.
pub(super) fn compute_transit_delta(
    wan_dbytes: u64,
    wan_dpkts: u64,
    lan_dbytes: u64,
    lan_dpkts: u64,
    sw_fwd_dpkts: Option<u64>,
    hw_offload_active: bool,
    elapsed_secs: f64,
) -> (u64, u64, u64) {
    let dt = elapsed_secs.max(0.2);
    let max_phys_bytes = wan_dbytes.min(lan_dbytes);
    let max_phys_pkts = wan_dpkts.min(lan_dpkts);
    if !hw_offload_active
        && let Some(fwd_pkts) = sw_fwd_dpkts
    {
        if fwd_pkts == 0 {
            return (0, 0, 0);
        }
        let eff_pkts = fwd_pkts.min(max_phys_pkts);
        let eff_bytes = max_phys_bytes;
        let bps = ((eff_bytes as f64 * 8.0) / dt) as u64;
        let pps = (eff_pkts as f64 / dt) as u64;
        return (bps, pps, eff_bytes);
    }
    let bps = ((max_phys_bytes as f64 * 8.0) / dt) as u64;
    let pps = (max_phys_pkts as f64 / dt) as u64;
    (bps, pps, max_phys_bytes)
}

/// `/proc/net/dev`, kept open and re-read from offset 0 on every tick. The
/// read is a memory copy out of the kernel (no I/O), so it runs on the async
/// worker: the once-a-second sample used to cost an open, a close and a
/// round trip through the blocking pool (two extra thread wakeups).
#[derive(Default)]
pub(super) struct NetDevReader {
    file: Option<(String, fs::File)>,
    buf: Vec<u8>,
    /// Last `operstate` read per interface (not re-read on every tick).
    operstate: HashMap<String, String>,
    /// Persistent `/proc/net/snmp{,6}` forwarded-datagram counter reader.
    snmp: SnmpForwardReader,
}

impl NetDevReader {
    pub(super) fn read(&mut self) -> Option<&str> {
        use std::os::unix::fs::FileExt;
        const MAX: usize = 256 * 1024;
        let path = crate::paths::p("/proc/net/dev");
        if self.file.as_ref().is_none_or(|(p, _)| *p != path) {
            self.file = Some((path.clone(), fs::File::open(&path).ok()?));
        }
        if self.buf.len() < 8192 {
            self.buf.resize(8192, 0);
        }
        let mut len = 0usize;
        loop {
            if len == self.buf.len() {
                if len >= MAX {
                    break;
                }
                self.buf.resize((len * 2).min(MAX), 0);
            }
            let (_, file) = self.file.as_ref()?;
            match file.read_at(&mut self.buf[len..], len as u64) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    // Reopen on the next tick.
                    self.file = None;
                    return None;
                }
            }
        }
        std::str::from_utf8(&self.buf[..len]).ok()
    }
}

pub(super) fn read_net_dev_samples(reader: &mut NetDevReader, read_operstate: bool) -> Option<Vec<NetDevRow>> {
    let proc_dev = reader.read()?;
    let mut rows = Vec::new();
    for line in proc_dev.lines().skip(2) {
        let Some((name_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name_raw.trim();
        if !(is_cellular_wan_iface(name) || is_downstream_host_iface(name)) {
            continue;
        }
        let mut cols = [0u64; 12];
        let mut n_cols = 0usize;
        for tok in rest.split_whitespace() {
            let Ok(v) = tok.parse::<u64>() else { continue };
            cols[n_cols] = v;
            n_cols += 1;
            if n_cols == cols.len() {
                break;
            }
        }
        if n_cols < 12 {
            continue;
        }
        let oper = if read_operstate {
            Some(
                read_scalar(&format!("/sys/class/net/{name}/operstate"))
                    .unwrap_or_else(|| "unknown".into())
                    .trim()
                    .to_string(),
            )
        } else {
            None
        };
        rows.push(NetDevRow {
            name: name.to_string(),
            rx_bytes: cols[0],
            rx_pkts: cols[1],
            rx_errors: cols[2],
            rx_drops: cols[3],
            tx_bytes: cols[8],
            tx_pkts: cols[9],
            tx_errors: cols[10],
            tx_drops: cols[11],
            oper,
        });
    }
    Some(rows)
}

pub(super) async fn poll_network_and_usage(
    state: &AppState,
    net_dev: &mut NetDevReader,
    prev: &mut HashMap<String, (u64, u64, u64, u64)>,
    refresh_operstate: bool,
    elapsed_secs: f64,
    tracker: &mut UsageFlushTracker,
    mono_now: Instant,
) {
    let read_oper = refresh_operstate || net_dev.operstate.is_empty();
    let Some(rows) = read_net_dev_samples(net_dev, read_oper) else {
        return;
    };
    let sw_fwd_dpkts = net_dev.snmp.sample_delta();
    let mut ifaces = Vec::with_capacity(rows.len());
    let mut deltas: Vec<(String, u64, u64)> = Vec::with_capacity(rows.len());
    for row in rows {
        let NetDevRow {
            name,
            rx_bytes,
            rx_pkts,
            rx_errors,
            rx_drops,
            tx_bytes,
            tx_pkts,
            tx_errors,
            tx_drops,
            oper,
        } = row;
        let oper_state = match oper {
            Some(s) => {
                net_dev.operstate.insert(name.clone(), s.clone());
                s
            }
            None => net_dev.operstate
                .get(&name)
                .cloned()
                .unwrap_or_else(|| "unknown".into()),
        };
        let (rx_bps, tx_bps, rx_pps, tx_pps, dbytes, dpkts) =
            if let Some(&(pr_b, pr_p, pt_b, pt_p)) = prev.get(&name) {
                let drx_b = rx_bytes.saturating_sub(pr_b);
                let dtx_b = tx_bytes.saturating_sub(pt_b);
                let drx_p = rx_pkts.saturating_sub(pr_p);
                let dtx_p = tx_pkts.saturating_sub(pt_p);
                (
                    ((drx_b as f64 * 8.0) / elapsed_secs) as u64,
                    ((dtx_b as f64 * 8.0) / elapsed_secs) as u64,
                    (drx_p as f64 / elapsed_secs) as u64,
                    (dtx_p as f64 / elapsed_secs) as u64,
                    drx_b.saturating_add(dtx_b),
                    drx_p.saturating_add(dtx_p),
                )
            } else {
                (0, 0, 0, 0, 0, 0)
            };
        prev.insert(name.clone(), (rx_bytes, rx_pkts, tx_bytes, tx_pkts));
        deltas.push((name.clone(), dbytes, dpkts));

        ifaces.push(TrafficInterfaceStats {
            name,
            state: oper_state,
            rx: TrafficDirectionStats {
                bytes_total: rx_bytes,
                bps: rx_bps,
                packets_per_sec: rx_pps,
                errors: rx_errors,
                drops: rx_drops,
            },
            tx: TrafficDirectionStats {
                bytes_total: tx_bytes,
                bps: tx_bps,
                packets_per_sec: tx_pps,
                errors: tx_errors,
                drops: tx_drops,
            },
        });
    }

    let slices = crate::dataplane::multipdn::active_rmnet_ifaces();
    let primary = pick_primary_rmnet(&ifaces, &slices);
    tracker.count_slices(&ifaces, &slices);
    let lan = ifaces
        .iter()
        .find(|i| i.name == "eth0")
        .or_else(|| ifaces.iter().find(|i| i.name.starts_with("eth")))
        .or_else(|| ifaces.iter().find(|i| is_downstream_host_iface(&i.name)));

    let primary_name = primary.map(|p| p.name.clone());
    let lan_name = lan.map(|l| l.name.clone());
    let rx_bps = primary.map(|p| p.rx.bps).unwrap_or(0);
    let tx_bps = primary.map(|p| p.tx.bps).unwrap_or(0);

    let dp_hw_offload = crate::dataplane::is_hw_offload_active();
    let l3_has_bytes = ifaces.iter().any(|i| {
        is_cellular_wan_iface(&i.name)
            && !is_cellular_mux_parent(&i.name)
            && (i.rx.bytes_total > 0 || i.tx.bytes_total > 0)
    });
    let mux_has_bytes = ifaces.iter().any(|i| {
        is_cellular_mux_parent(&i.name) && (i.rx.bytes_total > 0 || i.tx.bytes_total > 0)
    });
    let hw_offload_active = dp_hw_offload || (!l3_has_bytes && mux_has_bytes);

    let (wan_dbytes, wan_dpkts) = if hw_offload_active {
        deltas
            .iter()
            .filter(|(n, _, _)| is_cellular_wan_iface(n))
            .fold((0u64, 0u64), |(mb, mp), &(_, b, p)| (mb.max(b), mp.max(p)))
    } else if let Some(ref p_name) = primary_name {
        deltas
            .iter()
            .find(|(n, _, _)| n == p_name)
            .map(|&(_, b, p)| (b, p))
            .unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    let (lan_dbytes, lan_dpkts) = deltas
        .iter()
        .filter(|(n, _, _)| is_downstream_host_iface(n))
        .fold((0u64, 0u64), |(mb, mp), &(_, b, p)| (mb.max(b), mp.max(p)));
    let (transit_bps, transit_pps, transit_dbytes) = compute_transit_delta(
        wan_dbytes,
        wan_dpkts,
        lan_dbytes,
        lan_dpkts,
        sw_fwd_dpkts,
        hw_offload_active,
        elapsed_secs,
    );

    let wall_now = now_secs();
    let now_ms_val = wall_now * 1000;
    // One local-date computation per tick, shared by the usage accounting
    // and the frame's usage summary.
    let ymd = format_today_ymd();

    if let Some(p) = primary {
        update_persistent_usage_with_clock(
            state,
            &p.name,
            p.rx.bytes_total,
            p.tx.bytes_total,
            tracker,
            wall_now,
            ymd.clone(),
            mono_now,
        )
        .await;
    }

    // Serialised from the fresh rows before they move into the shared state:
    // no clone of the interface list, no intermediate JSON tree.
    let frame = if state.ws_tx.receiver_count() > 0 {
        let summary = usage_summary(&*state.data_usage.read().await, &ymd.0, &ymd.1);
        crate::state::ws_frame(&NetworkMonitorFrame {
            channel: "network-monitor",
            interfaces: network_monitor_rows(&ifaces),
            usage_summary: summary,
        })
    } else {
        None
    };
    let traffic_edge = {
        let mut tr = state.traffic.write().await;
        let was_active = tr.active_wan_bps() >= crate::state::RRC_ACTIVE_TRAFFIC_BPS_THRESHOLD;
        if let Some(p_name) = primary_name {
            tr.primary_iface = p_name;
        }
        if let Some(l_name) = lan_name {
            tr.lan_iface = l_name;
        }
        tr.transit_bps = transit_bps;
        tr.transit_pps = transit_pps;
        tr.transit_bytes_total = tr.transit_bytes_total.wrapping_add(transit_dbytes);
        tr.interfaces = ifaces;
        if tr.history.len() >= 90 {
            tr.history.pop_front();
        }
        tr.history.push_back(TrafficHistoryPoint {
            ts: now_ms_val,
            rx_bps,
            tx_bps,
        });
        let is_active = tr.active_wan_bps() >= crate::state::RRC_ACTIVE_TRAFFIC_BPS_THRESHOLD;
        was_active != is_active
    };

    if traffic_edge {
        crate::dataplane::notify_radio_poll();
        state.wake_rf_loop();
    }

    if let Some(frame) = frame {
        let _ = state.ws_tx.send(frame);
    }
}

/// The main connection's interface, which is none of those in `slices`.
pub(super) fn pick_primary_rmnet<'a>(ifaces: &'a [TrafficInterfaceStats], slices: &[String]) -> Option<&'a TrafficInterfaceStats> {
    fn pick_from_pool<'a>(pool: &[&'a TrafficInterfaceStats]) -> Option<&'a TrafficInterfaceStats> {
        pool.iter()
            .copied()
            .filter(|i| {
                !i.state.eq_ignore_ascii_case("down")
                    && (i.rx.bps > 0
                        || i.tx.bps > 0
                        || i.rx.bytes_total > 0
                        || i.tx.bytes_total > 0)
            })
            .max_by_key(|i| {
                (
                    u8::from(i.state.eq_ignore_ascii_case("up")),
                    u8::from(i.rx.bps > 0 || i.tx.bps > 0),
                    i.rx.bytes_total.saturating_add(i.tx.bytes_total),
                )
            })
            .or_else(|| pool.iter().copied().find(|i| i.state.eq_ignore_ascii_case("up")))
    }

    let wan_ifaces: Vec<&TrafficInterfaceStats> = ifaces
        .iter()
        .filter(|i| is_cellular_wan_iface(&i.name) && !slices.contains(&i.name))
        .collect();
    if wan_ifaces.is_empty() {
        return None;
    }
    // Prefer L3 PDN data bearers (`rmnet_data*`, `rmnet_mhi*.*`, `wwan*`, `ccmni*`)
    // over raw QMAP multiplex parent buses (`rmnet_ipa0`, `rmnet_mhi0`). Qualcomm's
    // `rmnet` kernel driver reports `operstate = "unknown"` even when active, so
    // an unadorned `max_by_key(rx.bytes_total)` fallback would otherwise select
    // `rmnet_ipa0` (which aggregates IMS/SOS/QMI control frames alongside data).
    let l3_bearers: Vec<&TrafficInterfaceStats> = wan_ifaces
        .iter()
        .copied()
        .filter(|i| !is_cellular_mux_parent(&i.name))
        .collect();
    pick_from_pool(&l3_bearers)
        .or_else(|| pick_from_pool(&wan_ifaces))
        .or_else(|| {
            l3_bearers
                .iter()
                .copied()
                .max_by_key(|i| i.rx.bytes_total.saturating_add(i.tx.bytes_total))
        })
        .or_else(|| {
            wan_ifaces
                .iter()
                .copied()
                .max_by_key(|i| i.rx.bytes_total.saturating_add(i.tx.bytes_total))
        })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn update_persistent_usage_with_clock(
    state: &AppState,
    iface: &str,
    raw_rx: u64,
    raw_tx: u64,
    tracker: &mut UsageFlushTracker,
    wall_now_secs: u64,
    ymd: (String, String, u8),
    mono_now: Instant,
) {
    let mut u = state.data_usage.write().await;

    let (delta_rx, delta_tx) = if u.last_iface != iface {
        u.last_iface = iface.to_string();
        u.last_raw_rx = raw_rx;
        u.last_raw_tx = raw_tx;
        (0, 0)
    } else {
        let drx = if raw_rx >= u.last_raw_rx {
            raw_rx - u.last_raw_rx
        } else {
            raw_rx
        };
        let dtx = if raw_tx >= u.last_raw_tx {
            raw_tx - u.last_raw_tx
        } else {
            raw_tx
        };
        u.last_raw_rx = raw_rx;
        u.last_raw_tx = raw_tx;
        (drx, dtx)
    };

    // Hold pre-NTP deltas in memory until wall clock >= 2025-01-01 so 1970-01-01 buckets never form.
    if wall_now_secs < crate::state::MIN_VALID_WALL_CLOCK_SECS {
        tracker.pending_pre_ntp_rx = tracker.pending_pre_ntp_rx.saturating_add(delta_rx);
        tracker.pending_pre_ntp_tx = tracker.pending_pre_ntp_tx.saturating_add(delta_tx);
        return;
    }

    let total_rx = delta_rx.saturating_add(std::mem::take(&mut tracker.pending_pre_ntp_rx));
    let total_tx = delta_tx.saturating_add(std::mem::take(&mut tracker.pending_pre_ntp_tx));
    let mut day_rolled_over = false;

    if total_rx > 0 || total_tx > 0 {
        let (today, month, _) = ymd;

        if let Some(entry) = u.daily.iter_mut().find(|d| d.date == today) {
            entry.rx_bytes = entry.rx_bytes.saturating_add(total_rx);
            entry.tx_bytes = entry.tx_bytes.saturating_add(total_tx);
        } else {
            u.daily.push(DailyUsageEntry {
                date: today,
                rx_bytes: total_rx,
                tx_bytes: total_tx,
            });
            if u.daily.len() > 90 {
                let drain_n = u.daily.len() - 90;
                u.daily.drain(0..drain_n);
            }
            day_rolled_over = true;
        }

        if let Some(entry) = u.monthly.iter_mut().find(|m| m.month == month) {
            entry.rx_bytes = entry.rx_bytes.saturating_add(total_rx);
            entry.tx_bytes = entry.tx_bytes.saturating_add(total_tx);
        } else {
            u.monthly.push(MonthlyUsageEntry {
                month,
                rx_bytes: total_rx,
                tx_bytes: total_tx,
            });
            if u.monthly.len() > 24 {
                let drain_n = u.monthly.len() - 24;
                u.monthly.drain(0..drain_n);
            }
        }

        tracker.bytes_since_etc_flush = tracker
            .bytes_since_etc_flush
            .saturating_add(total_rx)
            .saturating_add(total_tx);
        tracker.pending_tmp_dirty = true;
    }

    // Run flush checks even on zero-delta ticks so buffered bytes still flush at 6h / 5m boundaries,
    // while enforcing a >= 300s minimum debounce on the 50 MiB flash flush trigger.
    let etc_debounce_ok = tracker.last_etc_flush.is_none_or(|t| {
        mono_now.saturating_duration_since(t) >= Duration::from_secs(DATA_USAGE_ETC_MIN_DEBOUNCE_SECS)
    });
    let flush_etc = day_rolled_over
        || (tracker.bytes_since_etc_flush >= DATA_USAGE_ETC_FLUSH_BYTES && etc_debounce_ok)
        || (tracker.bytes_since_etc_flush > 0
            && tracker.last_etc_flush.is_none_or(|t| {
                mono_now.saturating_duration_since(t) >= Duration::from_secs(DATA_USAGE_ETC_FLUSH_SECS)
            }));
    let flush_tmp = flush_etc
        || (tracker.pending_tmp_dirty
            && tracker.last_tmp_flush.is_none_or(|t| {
                mono_now.saturating_duration_since(t)
                    >= Duration::from_secs(DATA_USAGE_SNAPSHOT_FLUSH_SECS)
            }));

    if !flush_tmp && !flush_etc {
        return;
    }

    let snap = u.clone();
    drop(u);

    let p_etc = crate::paths::p(DATA_USAGE_PATH);
    let p_tmp = crate::paths::p(DATA_USAGE_TMP_PATH);
    let res = tokio::task::spawn_blocking(move || {
        let tmp_ok = save_json_compact_tmpfs(&p_tmp, &snap, 0o600).is_ok();
        let etc_ok = if flush_etc {
            save_json_compact_atomic(&p_etc, &snap, 0o600).is_ok()
        } else {
            false
        };
        (tmp_ok, etc_ok)
    })
    .await;

    if let Ok((tmp_ok, etc_ok)) = res {
        if tmp_ok {
            tracker.last_tmp_flush = Some(mono_now);
            tracker.pending_tmp_dirty = false;
        }
        if flush_etc && etc_ok {
            tracker.last_etc_flush = Some(mono_now);
            tracker.bytes_since_etc_flush = 0;
        }
    }
}

pub async fn flush_persistent_state(state: &AppState) {
    let snap = state.data_usage.read().await.clone();
    let tokens = state.tokens.clone();
    let p1 = crate::paths::p(DATA_USAGE_PATH);
    let p2 = crate::paths::p(DATA_USAGE_TMP_PATH);
    // Event ring + observability counters + API token usage + data usage flash flush (SIGTERM / reboot).
    let _ = tokio::task::spawn_blocking(move || {
        let _ = save_json_compact_atomic(&p1, &snap, 0o600);
        let _ = save_json_compact_tmpfs(&p2, &snap, 0o600);
        tokens.flush_tokens_usage();
        crate::obs::flush_now(true);
    })
    .await;
}


/// How often the WAN session uptime is sampled.
pub(super) fn wan_uptime_check_period(watched: bool) -> Duration {
    if watched { Duration::from_secs(6) } else { Duration::from_secs(30) }
}

/// Longest a WAN uptime answer is reused while the kernel reports no
/// link/address/route change.
pub(super) const WAN_UPTIME_REUSE_MAX: Duration = Duration::from_secs(300);

/// Whether the cached WAN uptime answer can stand in for a new query.
/// A WAN session cannot start or end without the kernel adding or removing
/// an address or a route, so while the event subscription is live and its
/// generation has not moved, the last answer still holds (and an "up"
/// answer only needs its uptime advanced).
pub(crate) fn wan_uptime_reusable(
    age: Option<Duration>,
    nl_gen: Option<u64>,
    seen_gen: Option<u64>,
) -> bool {
    match (age, nl_gen) {
        (Some(age), Some(g)) => seen_gen == Some(g) && age < WAN_UPTIME_REUSE_MAX,
        _ => false,
    }
}

/// WAN session uptime, queried (`ubus` forks outside native mode) only when
/// the kernel reported a change since the last query.
#[derive(Default)]
pub(super) struct WanUptimeSampler {
    /// (when queried, event generation then, answer)
    last: Option<(Instant, Option<u64>, Option<UptimeTelemetry>)>,
}

impl WanUptimeSampler {
    pub(super) async fn sample(&mut self, now: Instant) -> Option<UptimeTelemetry> {
        let nl_gen = crate::netlink::event_monitor_active().then(crate::netlink::event_generation);
        if let Some((at, seen_gen, answer)) = &self.last {
            let age = now.saturating_duration_since(*at);
            if wan_uptime_reusable(Some(age), nl_gen, *seen_gen) {
                return answer.as_ref().map(|w| advance_uptime(w, age.as_secs()));
            }
        }
        let answer = query_wan_uptime_ubus().await;
        self.last = Some((now, nl_gen, answer.clone()));
        answer
    }
}

/// `w` as it reads `elapsed_secs` later.
pub(super) fn advance_uptime(w: &UptimeTelemetry, elapsed_secs: u64) -> UptimeTelemetry {
    let secs = w.uptime_seconds.saturating_add(elapsed_secs);
    UptimeTelemetry {
        uptime_seconds: secs,
        uptime_formatted: format_duration_hms(secs),
        is_connected: w.is_connected,
        disconnect_count: Some(disconnect_count()),
        timestamp: format_now_hms(),
    }
}

pub(super) async fn query_wan_uptime_ubus() -> Option<UptimeTelemetry> {
    if (!crate::dataplane::is_native_mode() || crate::dataplane::is_wds_connected())
        && let Ok(Some(_)) =
            tokio::task::spawn_blocking(crate::netlink::detect_active_rmnet_wan_live).await
    {
        let secs = crate::dataplane::native_wan_uptime_secs().unwrap_or(1);
        return Some(UptimeTelemetry {
            uptime_seconds: secs,
            uptime_formatted: format_duration_hms(secs),
            is_connected: Some(true),
            disconnect_count: Some(disconnect_count()),
            timestamp: format_now_hms(),
        });
    }
    if !crate::dataplane::is_native_mode() {
        for iface in ["network.interface.wan", "network.interface.wan_v6"] {
            if let Ok(out) = run_cmd("ubus", &["call", iface, "status"], Duration::from_secs(2)).await
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&out)
                && v.get("up").and_then(|x| x.as_bool()) == Some(true)
            {
                let secs = v.get("uptime").and_then(|x| x.as_u64()).unwrap_or(0);
                return Some(UptimeTelemetry {
                    uptime_seconds: secs,
                    uptime_formatted: format_duration_hms(secs),
                    is_connected: Some(true),
                    disconnect_count: Some(disconnect_count()),
                    timestamp: format_now_hms(),
                });
            }
        }
    }
    None
}

#[derive(Default, Clone)]
pub(super) struct SlowVitalsCache {
    conntrack_hashsize: u64,
    pcie_aspm: String,
    autosleep: String,
    usb_udc: String,
    usb_controller: String,
    usb_adb_present: bool,
    usrdata_total_bytes: u64,
    usrdata_used_bytes: u64,
    usrdata_avail_bytes: u64,
    mwan3_running: bool,
    /// Fixed until someone changes the sysctl: read with the slow tier.
    conntrack_max: u64,
    /// eth0 speed and duplex: read when the kernel reported a link change
    /// (and with the slow tier), not on every tick.
    eth_speed: String,
    eth_duplex: String,
    eth_link_read: bool,
    eth_link_gen: Option<u64>,
}

pub(super) struct FastVitalsRaw {
    mem: MemoryTelemetry,
    dev_up: UptimeTelemetry,
    conntrack_count: u64,
    eth_link: Option<(String, String)>,
    slow: Option<SlowVitalsCache>,
}

/// Slow-tier values the blocking read does not produce are carried over.
pub(super) fn merge_slow_vitals(cache: &mut SlowVitalsCache, fresh: SlowVitalsCache) {
    *cache = SlowVitalsCache {
        eth_speed: std::mem::take(&mut cache.eth_speed),
        eth_duplex: std::mem::take(&mut cache.eth_duplex),
        eth_link_read: cache.eth_link_read,
        eth_link_gen: cache.eth_link_gen,
        ..fresh
    };
}

pub(super) fn read_system_vitals_blocking(refresh_slow: bool, refresh_link: bool, native_mode: bool) -> FastVitalsRaw {
    let ts = format_now_hms();
    let mut mem = MemoryTelemetry::default();
    if let Some(meminfo) = crate::parsers::read_proc_once(&crate::paths::p("/proc/meminfo"), 4096) {
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            }
        }
        let used_kb = total_kb.saturating_sub(avail_kb);
        mem.total = total_kb * 1024;
        mem.available = avail_kb * 1024;
        mem.used = used_kb * 1024;
        mem.percent = if total_kb > 0 {
            ((used_kb as f64 / total_kb as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        mem.timestamp = ts.clone();
    }

    let dev_secs = read_scalar("/proc/uptime")
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0);
    let dev_up = UptimeTelemetry {
        uptime_seconds: dev_secs,
        uptime_formatted: format_duration_hms(dev_secs),
        is_connected: None,
        disconnect_count: None,
        timestamp: ts,
    };

    let conntrack_count = read_scalar("/proc/sys/net/netfilter/nf_conntrack_count")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let eth_link = refresh_link.then(read_eth0_speed_and_duplex);

    let slow = if refresh_slow {
        let conntrack_max = read_scalar("/proc/sys/net/netfilter/nf_conntrack_max")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let conntrack_hashsize = fs::read_to_string(crate::paths::p("/sys/module/nf_conntrack/parameters/hashsize"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let pcie_aspm = fs::read_to_string(crate::paths::p("/sys/module/pcie_aspm/parameters/policy"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let autosleep = fs::read_to_string(crate::paths::p("/sys/power/autosleep"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let (usb_udc, usb_controller, usb_adb_present) = current_usb_gadget_udc();
        let (usrdata_total_bytes, usrdata_used_bytes, usrdata_avail_bytes) =
            statvfs_bytes(&crate::paths::p("/usrdata"));
        let mwan3_running = if native_mode {
            false
        } else {
            is_mwan3track_running()
        };
        Some(SlowVitalsCache {
            conntrack_hashsize,
            pcie_aspm,
            autosleep,
            usb_udc,
            usb_controller,
            usb_adb_present,
            usrdata_total_bytes,
            usrdata_used_bytes,
            usrdata_avail_bytes,
            mwan3_running,
            conntrack_max,
            ..SlowVitalsCache::default()
        })
    } else {
        None
    };

    FastVitalsRaw {
        mem,
        dev_up,
        conntrack_count,
        eth_link,
        slow,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn poll_system_vitals(
    state: &AppState,
    boot_slot: &str,
    wan_up: Option<UptimeTelemetry>,
    refresh_slow: bool,
    slow_cache: &mut SlowVitalsCache,
    eth_degraded_since: &mut Option<Instant>,
    last_eth_reneg: &mut Option<Instant>,
    vitals_diff: &mut VitalsBroadcastDiff,
) {
    let native_mode = crate::dataplane::is_native_mode();
    let nl_gen = crate::netlink::event_monitor_active().then(crate::netlink::event_generation);
    let refresh_link = refresh_slow
        || !slow_cache.eth_link_read
        || nl_gen.is_none()
        || nl_gen != slow_cache.eth_link_gen;
    let raw = match crate::paths::spawn_blocking(move || {
        read_system_vitals_blocking(refresh_slow, refresh_link, native_mode)
    })
    .await
    {
        Ok(r) => r,
        Err(_) => return,
    };
    if let Some(slow) = raw.slow {
        merge_slow_vitals(slow_cache, slow);
    }
    if let Some((speed, duplex)) = raw.eth_link {
        slow_cache.eth_speed = speed;
        slow_cache.eth_duplex = duplex;
        slow_cache.eth_link_read = true;
        slow_cache.eth_link_gen = nl_gen;
    }

    let now_inst = Instant::now();
    if vitals_diff.should_broadcast_memory(&raw.mem, now_inst) {
        state.broadcast_frame(&memory_frame(&raw.mem));
    }
    *state.memory.write().await = raw.mem;

    if vitals_diff.should_broadcast_device_uptime(&raw.dev_up, now_inst) {
        state.broadcast_frame(&device_uptime_frame(&raw.dev_up));
    }
    *state.device_uptime.write().await = raw.dev_up;

    let sess = match wan_up {
        Some(w) => w,
        None => UptimeTelemetry::disconnected(disconnect_count(), format_now_hms()),
    };
    if vitals_diff.should_broadcast_session_uptime(&sess, now_inst) {
        state.broadcast_frame(&uptime_frame(&sess));
    }
    *state.session_uptime.write().await = sess;

    let (keep_alive_enabled, eth_link_speed_cfg) = {
        let s = state.settings.read().await;
        (s.keep_alive_enabled, s.eth_link_speed.clone())
    };

    if is_eth0_degraded_auto(&eth_link_speed_cfg, &slow_cache.eth_speed, &slow_cache.eth_duplex)
        && !crate::obs::failover::is_active()
    {
        let since = *eth_degraded_since.get_or_insert(now_inst);
        if now_inst.saturating_duration_since(since) >= Duration::from_secs(60)
            && last_eth_reneg.is_none_or(|t| {
                now_inst.saturating_duration_since(t) >= Duration::from_secs(3600)
            })
        {
            *last_eth_reneg = Some(now_inst);
            *eth_degraded_since = None;
            let partner_can_gig = run_cmd("ethtool", &["eth0"], Duration::from_secs(2))
                .await
                .is_ok_and(|out| partner_supports_gigabit(&out));
            if partner_can_gig {
                state.push_daemon_log(format!(
                    "eth0 negotiated degraded link ({} {}); link partner advertises >=1000Mb/s, running ethtool -r eth0",
                    slow_cache.eth_speed, slow_cache.eth_duplex
                ));
                let _ = run_cmd("ethtool", &["-r", "eth0"], Duration::from_secs(3)).await;
                // Re-read the link once the renegotiation has had its effect.
                slow_cache.eth_link_read = false;
            } else {
                state.push_daemon_log(format!(
                    "eth0 at {} {} but link partner does not advertise 1000/2500baseT; skipping ethtool -r",
                    slow_cache.eth_speed, slow_cache.eth_duplex
                ));
            }
        }
    } else {
        *eth_degraded_since = None;
    }

    let mut internals = state.internals.write().await;
    internals.conntrack_count = raw.conntrack_count;
    internals.conntrack_max = slow_cache.conntrack_max;
    internals.conntrack_hashsize = slow_cache.conntrack_hashsize;
    internals.pcie_aspm = slow_cache.pcie_aspm.clone();
    internals.autosleep = slow_cache.autosleep.clone();
    internals.boot_slot = boot_slot.to_string();
    internals.usrdata_total_bytes = slow_cache.usrdata_total_bytes;
    internals.usrdata_used_bytes = slow_cache.usrdata_used_bytes;
    internals.usrdata_avail_bytes = slow_cache.usrdata_avail_bytes;
    internals.usb_udc = slow_cache.usb_udc.clone();
    internals.usb_controller = slow_cache.usb_controller.clone();
    internals.usb_adb_present = slow_cache.usb_adb_present;
    internals.mwan3_running = slow_cache.mwan3_running;
    internals.keep_alive_enabled = keep_alive_enabled;
    internals.eth_speed = slow_cache.eth_speed.clone();
}

pub(super) fn statvfs_bytes(path: &str) -> (u64, u64, u64) {
    let Ok(c_path) = std::ffi::CString::new(path) else {
        return (0, 0, 0);
    };
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if rc != 0 {
        return (0, 0, 0);
    }
    let frsize = vfs.f_frsize as u64;
    let total = (vfs.f_blocks as u64).saturating_mul(frsize);
    let avail = (vfs.f_bavail as u64).saturating_mul(frsize);
    let free = (vfs.f_bfree as u64).saturating_mul(frsize);
    let used = total.saturating_sub(free);
    (total, used, avail)
}

pub fn partner_supports_gigabit(ethtool_out: &str) -> bool {
    crate::handlers::parse_partner_advertised_speeds(ethtool_out)
        .is_some_and(|speeds| speeds.iter().any(|s| s.parse::<u32>().is_ok_and(|v| v >= 1000)))
}

pub(super) fn is_mwan3track_running() -> bool {
    let var_run = crate::paths::p("/var/run");
    if let Ok(entries) = fs::read_dir(&var_run) {
        let mut saw_pidfile = false;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("mwan3track") && name.ends_with(".pid") {
                saw_pidfile = true;
                if let Ok(pid_raw) = fs::read_to_string(entry.path()) {
                    let pid = pid_raw.trim();
                    if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
                        let cmd_path = crate::paths::p(&format!("/proc/{pid}/cmdline"));
                        if let Ok(bytes) = fs::read(&cmd_path)
                            && String::from_utf8_lossy(&bytes).contains("mwan3track")
                        {
                            return true;
                        }
                    }
                }
            }
        }
        if saw_pidfile {
            return false;
        }
    }
    if !std::path::Path::new(&crate::paths::p("/etc/init.d/mwan3")).exists() {
        return false;
    }
    MWAN3TRACK_PROC
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .running("mwan3track", Instant::now())
}

pub(super) fn proc_cmdline_contains(pid: u32, needle: &str) -> bool {
    fs::read(crate::paths::p(&format!("/proc/{pid}/cmdline")))
        .is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains(needle))
}

/// PID of the first process whose command line contains `needle`
/// (reads every `/proc/<pid>/cmdline`).
pub(super) fn find_proc_pid(needle: &str) -> Option<u32> {
    find_proc_pid_where(needle, |_| true)
}

/// The same, looking only at the PIDs `wanted` accepts.
pub(super) fn find_proc_pid_where(needle: &str, wanted: impl Fn(u32) -> bool) -> Option<u32> {
    let entries = fs::read_dir(crate::paths::p("/proc")).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if wanted(pid) && proc_cmdline_contains(pid, needle) {
            return Some(pid);
        }
    }
    None
}

/// How often an absent process is looked for with a full `/proc` walk; in
/// between only the processes created since the last look are examined.
pub(super) const PROC_FULL_RESCAN: Duration = Duration::from_secs(300);
/// PIDs just below the last one examined that are looked at again: a
/// process seen between its `fork` and its `exec` had its parent's name.
pub(crate) const PROC_RECHECK_BELOW: u32 = 32;

/// The most recently allocated PID (fifth field of `/proc/loadavg`).
pub(crate) fn newest_pid() -> Option<u32> {
    let raw = crate::parsers::read_proc_once(&crate::paths::p("/proc/loadavg"), 128)?;
    raw.split_whitespace().nth(4)?.parse().ok()
}

/// Whether `pid` was allocated after `from` and up to `to`, PIDs being
/// handed out in increasing order and wrapping around.
pub(crate) fn pid_in_window(pid: u32, from: u32, to: u32) -> bool {
    if from <= to { pid > from && pid <= to } else { pid > from || pid <= to }
}

/// Looks for a process by command line. An absent process (an installed
/// but stopped cloudflared, say) used to cost a walk of every
/// `/proc/<pid>/cmdline` on each call, some 500 reads on the modem. PIDs are
/// allocated in order, so after one full walk only the PIDs handed out
/// since need a look; a full walk is repeated every `PROC_FULL_RESCAN`.
#[derive(Debug, Default)]
pub(crate) struct ProcWatch {
    pub(super) pid: Option<u32>,
    pub(super) scanned_to: Option<u32>,
    full_at: Option<Instant>,
}

impl ProcWatch {
    pub(crate) const fn new() -> Self {
        Self { pid: None, scanned_to: None, full_at: None }
    }

    pub(crate) fn running(&mut self, needle: &str, now: Instant) -> bool {
        if let Some(pid) = self.pid {
            if proc_cmdline_contains(pid, needle) {
                return true;
            }
            // Gone: another instance may have any PID.
            self.pid = None;
            self.full_at = None;
        }
        // Read before looking, so a process created meanwhile is examined
        // next time.
        let newest = newest_pid();
        let window = match (self.scanned_to, newest, self.full_at) {
            (Some(from), Some(to), Some(at)) if now.saturating_duration_since(at) < PROC_FULL_RESCAN => {
                Some((from, to))
            }
            _ => None,
        };
        self.pid = match window {
            Some((from, to)) if from == to => None,
            Some((from, to)) => {
                let from = from.saturating_sub(PROC_RECHECK_BELOW);
                find_proc_pid_where(needle, |pid| pid_in_window(pid, from, to))
            }
            None => {
                self.full_at = Some(now);
                find_proc_pid(needle)
            }
        };
        self.scanned_to = newest;
        self.pid.is_some()
    }
}

pub(super) static CLOUDFLARED_PROC: std::sync::Mutex<ProcWatch> = std::sync::Mutex::new(ProcWatch::new());
pub(super) static MWAN3TRACK_PROC: std::sync::Mutex<ProcWatch> = std::sync::Mutex::new(ProcWatch::new());

/// Parse `cloudflared_tunnel_ha_connections` from a Prometheus `/metrics` exposition body.
pub fn parse_cloudflared_metrics(body: &str) -> Option<u64> {
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("cloudflared_tunnel_ha_connections") else {
            continue;
        };
        if !rest.starts_with(' ') && !rest.starts_with('\t') && !rest.starts_with('{') {
            continue;
        }
        let val_str = trimmed.split_whitespace().last()?;
        if let Ok(v) = val_str.parse::<f64>()
            && v.is_finite()
            && v >= 0.0
        {
            return Some(v.round() as u64);
        }
    }
    None
}

pub(super) async fn scrape_local_cloudflared_metrics(addr: &str) -> Option<u64> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let req = format!(
        "GET /metrics HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: CellCore/1.6\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout_at(deadline, stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    while buf.len() < 128 * 1024 {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(&text);
    parse_cloudflared_metrics(body)
}

pub(super) async fn poll_cloudflared_metrics(state: &AppState) {
    let (present, running) = crate::paths::spawn_blocking(|| {
        let present = std::path::Path::new(&crate::paths::p("/usr/bin/cloudflared")).exists()
            || std::path::Path::new(&crate::paths::p("/usr/sbin/cloudflared")).exists();
        let running = present && {
            let mut watch = CLOUDFLARED_PROC.lock().unwrap_or_else(|e| e.into_inner());
            watch.running("cloudflared", Instant::now())
        };
        (present, running)
    })
    .await
    .unwrap_or((false, false));

    let ha_conns = if running {
        scrape_local_cloudflared_metrics(CLOUDFLARED_METRICS_ADDR).await
    } else {
        None
    };

    let mut internals = state.internals.write().await;
    internals.cloudflared_present = present;
    internals.cloudflared_running = running;
    internals.cloudflared_ha_connections = ha_conns.unwrap_or(0);
    internals.cloudflared_up = running && ha_conns.is_some_and(|c| c > 0);
}

pub fn format_duration_hms(secs: u64) -> String {
    let days = secs / 86_400;
    let hrs = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem_s = secs % 60;
    if days > 0 {
        format!("{days}d {hrs}h {mins}m")
    } else if hrs > 0 {
        format!("{hrs}h {mins}m {rem_s}s")
    } else if mins > 0 {
        format!("{mins}m {rem_s}s")
    } else {
        format!("{rem_s}s")
    }
}

/// Never look the public IP up more often than this, whatever changes.
pub(super) const PUBLIC_IP_MIN_SPACING_MS: u64 = 60_000;
/// Retry period after a failed lookup.
pub(super) const PUBLIC_IP_RETRY_MS: u64 = 5 * 60_000;
/// Refresh period while a viewer is attached / with nobody watching. The
/// lookup is a TLS request over the metered cellular link; it used to run
/// every 5 minutes regardless (288 a day).
pub(super) const PUBLIC_IP_REFRESH_WATCHED_MS: u64 = 30 * 60_000;
pub(super) const PUBLIC_IP_REFRESH_IDLE_MS: u64 = 6 * 3_600_000;

pub(super) static PUBLIC_IP_INFLIGHT: AtomicBool = AtomicBool::new(false);
/// `mono_ms()` of the last successful lookup; 0 = none yet.
pub(super) static PUBLIC_IP_LAST_OK_MS: AtomicU64 = AtomicU64::new(0);

/// When the public IP was last looked up, and for which attachment.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PublicIpPolicy {
    /// `mono_ms()` of the last attempt; 0 = never.
    pub last_attempt_ms: u64,
    /// Bearer addresses + PLMN the last attempt was made for.
    pub key: String,
}

/// What identifies the carrier-side address assignment: the bearer addresses
/// and the serving PLMN. Empty while there is no data bearer and no service
/// (a lookup could not succeed).
pub(crate) fn public_ip_key(modem: &crate::state::ModemSnapshot) -> String {
    let mut key = String::new();
    for b in &modem.bearers {
        for a in [b.ipv4.as_deref(), b.ipv6.as_deref()].into_iter().flatten() {
            if !a.is_empty() {
                key.push_str(a);
                key.push(',');
            }
        }
    }
    if let Some(s) = modem.serving.as_ref().filter(|s| !s.mcc.is_empty()) {
        key.push_str(&s.mcc);
        key.push('-');
        key.push_str(&s.mnc);
    }
    key
}

/// Whether to look the public IP up now: when the bearer address or PLMN
/// changed, to retry a failure, or when the last answer is older than the
/// refresh period (short with a viewer, long without). Never while the
/// modem carries failover traffic with nobody watching.
pub(crate) fn public_ip_refresh_due(
    policy: &PublicIpPolicy,
    now_ms: u64,
    last_ok_ms: u64,
    key: &str,
    watched: bool,
    failover_active: bool,
) -> bool {
    if key.is_empty() {
        return false;
    }
    let since_attempt = now_ms.saturating_sub(policy.last_attempt_ms);
    if policy.last_attempt_ms != 0 && since_attempt < PUBLIC_IP_MIN_SPACING_MS {
        return false;
    }
    if failover_active && !watched {
        return false;
    }
    if policy.last_attempt_ms == 0 || key != policy.key {
        return true;
    }
    if last_ok_ms < policy.last_attempt_ms {
        // The last attempt did not succeed.
        return since_attempt >= PUBLIC_IP_RETRY_MS;
    }
    let max_age = if watched { PUBLIC_IP_REFRESH_WATCHED_MS } else { PUBLIC_IP_REFRESH_IDLE_MS };
    now_ms.saturating_sub(last_ok_ms) >= max_age
}

/// Start a public-IP lookup in its own task when one is due (it can take
/// seconds and must not hold up the loop that calls this).
pub(super) async fn maybe_refresh_public_ip(state: &AppState, policy: &mut PublicIpPolicy, watched: bool) {
    let key = public_ip_key(&*state.modem.read().await);
    let now = mono_ms();
    if !public_ip_refresh_due(
        policy,
        now,
        PUBLIC_IP_LAST_OK_MS.load(Ordering::Acquire),
        &key,
        watched,
        crate::obs::failover::is_active(),
    ) {
        return;
    }
    if PUBLIC_IP_INFLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    policy.last_attempt_ms = now;
    policy.key = key;
    let st = state.clone();
    tokio::spawn(async move {
        if refresh_public_ip(&st).await {
            PUBLIC_IP_LAST_OK_MS.store(mono_ms(), Ordering::Release);
        }
        PUBLIC_IP_INFLIGHT.store(false, Ordering::Release);
    });
}

pub(super) async fn refresh_public_ip(state: &AppState) -> bool {
    // The public IP shown is the carrier's: bind to rmnet while WARP steers
    // modem traffic (no-op otherwise).
    let bind = crate::vpn::bypass_iface();
    let mut args: Vec<&str> = vec!["-4fsS", "--max-time", "4"];
    if let Some(dev) = bind.as_deref() {
        args.extend(["--interface", dev]);
    }
    args.push("https://api.ipify.org");
    let Ok(out) = run_cmd("curl", &args, Duration::from_secs(5)).await else {
        return false;
    };
    let ip: String = out
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == '.' || *c == ':')
        .collect();
    if ip.is_empty() {
        return false;
    }
    state.modem.write().await.public_ip = Some(ip);
    true
}

#[cfg(test)]
mod transit_tests {
    use super::*;
    use crate::state::TrafficDirectionStats;

    fn mk_iface(name: &str, state: &str, rx_bytes: u64, tx_bytes: u64, rx_bps: u64, tx_bps: u64) -> TrafficInterfaceStats {
        TrafficInterfaceStats {
            name: name.into(),
            state: state.into(),
            rx: TrafficDirectionStats {
                bytes_total: rx_bytes,
                bps: rx_bps,
                packets_per_sec: 0,
                errors: 0,
                drops: 0,
            },
            tx: TrafficDirectionStats {
                bytes_total: tx_bytes,
                bps: tx_bps,
                packets_per_sec: 0,
                errors: 0,
                drops: 0,
            },
        }
    }

    #[test]
    fn parses_linux_snmp_ipv4_and_ipv6_forw_datagrams() {
        let snmp = "\
Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes
Ip: 1 64 6520085 0 0 4074895 0 0 2445003 4963792 2 28
Icmp: InMsgs InErrors
Icmp: 10 0
";
        let snmp6 = "\
Ip6InReceives                   \t12040
Ip6InHdrErrors                  \t0
Ip6OutForwDatagrams             \t31415
Ip6InDelivers                   \t8899
";
        assert_eq!(parse_ipv4_forw_datagrams(snmp), Some(4_074_895));
        assert_eq!(parse_ipv6_forw_datagrams(snmp6), Some(31_415));
    }

    #[test]
    fn pick_primary_bearer_prefers_l3_data_over_qmap_mux_parent_across_quectel_and_fibocom() {
        // Real SDX75 Quectel RM551E-GL case: both rmnet_ipa0 and rmnet_data1 report
        // operstate="unknown", and rmnet_ipa0 has higher raw aggregate bytes.
        let quectel = vec![
            mk_iface("rmnet_ipa0", "unknown", 3_358_857_121, 2_055_137_034, 60_000, 40_000),
            mk_iface("rmnet_data15", "unknown", 0, 0, 0, 0),
            mk_iface("rmnet_data1", "unknown", 1_705_519_928, 300_695_690, 8_000, 12_000),
        ];
        assert_eq!(pick_primary_rmnet(&quectel, &[]).unwrap().name, "rmnet_data1");

        // A busier VLAN slice is not the main connection, but uses the same plan.
        let slices = vec!["rmnet_data2".to_string()];
        let mut with_slice = quectel.clone();
        with_slice.push(mk_iface("rmnet_data2", "unknown", 9_000_000_000, 100, 90_000, 0));
        assert_eq!(pick_primary_rmnet(&with_slice, &slices).unwrap().name, "rmnet_data1");
        let mut t = UsageFlushTracker::default();
        t.count_slices(&with_slice, &slices);
        assert_eq!((t.pending_pre_ntp_rx, t.pending_pre_ntp_tx), (0, 0), "what came before is not known to be new");
        with_slice.last_mut().unwrap().rx.bytes_total += 500;
        t.count_slices(&with_slice, &slices);
        assert_eq!((t.pending_pre_ntp_rx, t.pending_pre_ntp_tx), (500, 0));

        // Pure hardware-offloaded raw IP fallback when all rmnet_data* stay 0.
        let ipa_only = vec![
            mk_iface("rmnet_ipa0", "unknown", 500_000_000, 100_000_000, 1_000_000, 500_000),
            mk_iface("rmnet_data0", "unknown", 0, 0, 0, 0),
        ];
        assert_eq!(pick_primary_rmnet(&ipa_only, &[]).unwrap().name, "rmnet_ipa0");

        // Fibocom FM190W / MBIM / MediaTek wwan0 + usb0/ecm0/mhi_swip0 support.
        let fibocom = vec![mk_iface("wwan0", "unknown", 90_000_000, 20_000_000, 500_000, 100_000)];
        assert_eq!(pick_primary_rmnet(&fibocom, &[]).unwrap().name, "wwan0");
        assert!(is_downstream_host_iface("eth0"));
        assert!(is_downstream_host_iface("br-lan"));
        assert!(is_downstream_host_iface("usb0"));
        assert!(is_downstream_host_iface("ecm0"));
        assert!(is_downstream_host_iface("rndis0"));
        assert!(is_downstream_host_iface("mhi_swip0"));
        assert!(!is_downstream_host_iface("usb_rmnet0"));
        assert!(is_cellular_wan_iface("usb_rmnet0"));
    }

    #[test]
    fn transit_delta_rejects_local_speedtest_and_tunnels_while_preserving_gro_and_hw_offload() {
        // 1) 1.07 Gbps modem-local speedtest + embedded tunnel (0 forwarded pkts):
        assert_eq!(
            compute_transit_delta(135_000_000, 95_000, 25_000, 35, Some(0), false, 1.0),
            (0, 0, 0)
        );

        // 2) 1.07 Gbps modem-local speedtest + tunnel (55 pps) + LAN Web UI (25 KB/s, 35 pps)
        //    while upstream router sends 9 pps standby probes:
        let (bps, pps, bytes) =
            compute_transit_delta(135_000_000, 95_055, 25_000, 44, Some(9), false, 1.0);
        assert_eq!(pps, 9, "must report only the 9 forwarded packets/s, not 95k speedtest or 55 tunnel pps");
        assert_eq!(bps, 200_000, "bounded by 25 KB/s LAN traffic << 2 Mbps failover baseline");
        assert_eq!(bytes, 25_000);

        // 3) Real light failover (90 pps, 250 kbps forwarded across host <-> cellular):
        let (bps, pps, bytes) =
            compute_transit_delta(31_250, 140, 31_250, 95, Some(90), false, 1.0);
        assert_eq!(bps, 250_000);
        assert_eq!(pps, 90);
        assert_eq!(bytes, 31_250);

        // 4) Real heavy GRO failover (400 Mbps where GRO coalesced to 200 super-skbs):
        let (bps, pps, bytes) =
            compute_transit_delta(50_000_000, 35_000, 50_000_000, 35_000, Some(200), false, 1.0);
        assert_eq!(bps, 400_000_000, "GRO super-packets must never clip forwarded byte throughput");
        assert_eq!(pps, 200);
        assert_eq!(bytes, 50_000_000);

        // 5) Hardware offload active (IPAv5 / SFE bypasses ip_forward -> sw_fwd_dpkts = 0):
        //    Local speedtest still has near-zero LAN bytes, while real offloaded failover has high LAN+WAN.
        let (st_bps, st_pps, _) =
            compute_transit_delta(135_000_000, 95_000, 730, 9, Some(0), true, 1.0);
        assert_eq!(st_bps, 5_840);
        assert_eq!(st_pps, 9);

        let (fo_bps, fo_pps, fo_bytes) =
            compute_transit_delta(100_000_000, 70_000, 100_000_000, 70_000, Some(0), true, 1.0);
        assert_eq!(fo_bps, 800_000_000);
        assert_eq!(fo_pps, 70_000);
        assert_eq!(fo_bytes, 100_000_000);
    }
}

