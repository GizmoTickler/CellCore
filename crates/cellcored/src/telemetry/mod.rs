mod alignment;
mod band_escape;
mod cell_lock;
mod linkwatch;
mod poller;
mod vitals;
mod ws_frames;

#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, VecDeque},
    fs,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tokio::{
    net::TcpStream,
    sync::{Mutex, mpsc},
};

use crate::{
    auth::now_secs,
    parsers::{parse_carrier_aggregation, parse_mimo_signal, parse_serving_cell},
    smd::Priority,
    state::{
        AppState, PingPoint, UptimeTelemetry, format_now_hms, format_today_ymd, mono_ms,
    },
    proc_exec::run_cmd,
};

#[allow(unused_imports)]
pub use band_escape::{
    BandEscape, BandEscapeAction, BandLockEscapeTracker, evaluate_band_escape, is_restrictive_band_or_mode,
    widened_for_failover,
};
#[allow(unused_imports)]
pub use cell_lock::{
    CellLockTarget, is_modem_registered, is_within_cell_lock_schedule,
    load_initial_cell_lock_bypass_with_arfcn, serving_matches_cell_lock, target_cell_lock_params,
    target_cell_lock_pcis,
};
#[cfg(test)]
pub use cell_lock::load_initial_cell_lock_bypass;
pub(crate) use cell_lock::reload_cell_lock_bypass_from_disk;
#[allow(unused_imports)]
pub use linkwatch::{
    bind_socket_to_cellular_wan_with, decide_sim_slot_presence, icmp_checksum, icmp_ping_once,
    linkwatch_probe_targets, parse_ping_rtt, parse_qsimstat_inserted, parse_quimslot_reply,
    ping_argv,
};
#[allow(unused_imports)]
pub use poller::{ATFWD_SLOW_POLL_SECS, refresh_modem_snapshot, reset_compound_rf_cache};
#[allow(unused_imports)]
pub use vitals::{
    UsageFlushTracker, flush_persistent_state, format_duration_hms, is_eth0_degraded_auto,
    load_initial_data_usage, parse_cloudflared_metrics, parse_eth_sysfs_speed,
    partner_supports_gigabit, read_eth0_speed_and_duplex,
};
pub use ws_frames::ws_initial_frames;

#[allow(unused_imports)]
pub(crate) use cell_lock::{
    CellLockDeadmanTracker, bypass_cell_lock_temporarily, clear_cell_lock_bypass_state,
    restore_cell_lock_from_settings, tick_cell_lock_deadman,
};
#[allow(unused_imports)]
pub(crate) use band_escape::tick_band_lock_escape;
#[allow(unused_imports)]
pub(crate) use linkwatch::{
    LinkWatchWriterSlot, OwnLink, ProbePolicySnapshot, ProbeStreakTracker, current_own_link,
    ensure_cfun_one_with_retries, is_sim_slot_present, linkwatch_sleep, pick_family,
    trigger_quecwatch_recovery, trigger_quecwatch_recovery_for_policy,
};
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use poller::{
    build_telemetry_commands, build_telemetry_commands_with_opts,
    build_telemetry_commands_with_qmap,
};
#[allow(unused_imports)]
pub(crate) use poller::{
    OneLineOutcome, RfRefreshOutcome, RfTier, ThermalPlan, apply_indication_to_modem,
    at_error_means_silent,
    build_fast_tier_commands, build_telemetry_commands_full, classify_one_line_reply,
    fast_compound_allowed, has_serving_cell, modem_answered, next_rf_tier, parse_identity_value,
    qeng_reports_cell, query_vendor_hal_ca, refresh_modem_snapshot_tiered, rf_refresh_is_recent,
    serves_nr,
    should_poll_atfwd, split_fast_compound, stabilize_idle_mimo_chains, static_identity_due,
    store_phone_number, strip_signal_queries, thermal_plan,
};
#[allow(unused_imports)]
pub(crate) use vitals::{
    PROC_RECHECK_BELOW, ProcWatch, PublicIpPolicy, newest_pid, operstate_refresh_due,
    pid_in_window, public_ip_key, public_ip_refresh_due, update_persistent_usage_with_clock,
    wan_uptime_reusable,
};

#[allow(unused_imports)]
use alignment::{
    ALIGN_BEAM_ID_UNSUPPORTED, ALIGN_IDLE_RECHECK, ALIGN_KEEP_AWAKE_HOST,
    ALIGN_KEEP_AWAKE_INFLIGHT, ALIGN_KEEP_AWAKE_INTERVAL_MS, ALIGN_KEEP_AWAKE_MAX_BODY,
    ALIGN_KEEP_AWAKE_MS, ALIGN_KEEP_AWAKE_PATH, ALIGN_KEEP_AWAKE_PORT, ALIGN_KEEP_AWAKE_SEQ,
    ALIGN_SECONDARY_HOLD_MS, align_serving_beam_id, connect_keepalive_stream,
    http_keepalive_dl_burst, http_keepalive_request, poll_antenna_alignment,
};
#[allow(unused_imports)]
use cell_lock::{RecoveryGuard, STARTUP_LOCK_CHECK_ATTEMPTS, push_alert};
#[allow(unused_imports)]
use linkwatch::{
    LINKWATCH_IDLE_SLEEP, LINKWATCH_WATCHED_SLEEP, bind_socket_to_cellular_wan,
    detect_cached_cellular_wan_iface, invalidate_cached_wan_iface,
    ping_subprocess_fallback, tick_preferred_sim_failback,
};
#[cfg(test)]
use linkwatch::try_verified_sim_switch;
#[allow(unused_imports)]
use poller::{
    CMD_CFUN, CMD_CGCONTRDP, CMD_FAST_COMPOUND, CMD_FAST_NOSIG, CMD_MIMO_INFO, CMD_QCAINFO,
    CMD_QENG_SERVING, CMD_QUIMSLOT, CMD_RF_COMPOUND, CMD_TA_LTE, CMD_TA_NR,
    COMPOUND_RF_UNSUPPORTED, RF_MIN_SPACING_MS, RF_PERIOD_IDLE, RF_PERIOD_SPEEDTEST,
    RF_PERIOD_WATCHED, RF_SLOW_TIER_IDLE, RF_SLOW_TIER_WATCHED, SLOW_TIER_KEYS,
    STATIC_IDENTITY_RETRY_MS, THERMAL_SAMPLE_PERIOD_IDLE_MS, THERMAL_SAMPLE_PERIOD_MS,
    canonical_telemetry_key, record_signal_history_point, separate_fast_tier_commands,
};
#[allow(unused_imports)]
use vitals::{
    NetDevReader, OPERSTATE_POLL, OPERSTATE_SAFETY_POLL, PROC_FULL_RESCAN,
    PUBLIC_IP_MIN_SPACING_MS, PUBLIC_IP_REFRESH_IDLE_MS, PUBLIC_IP_REFRESH_WATCHED_MS,
    PUBLIC_IP_RETRY_MS, SlowVitalsCache, WAN_UPTIME_REUSE_MAX, WanUptimeSampler, find_proc_pid,
    maybe_refresh_public_ip, pick_primary_rmnet, poll_cloudflared_metrics, poll_network_and_usage,
    poll_system_vitals, read_net_dev_samples, scrape_local_cloudflared_metrics,
    wan_uptime_check_period,
};
#[allow(unused_imports)]
use ws_frames::{
    AlignFrame, DeviceUptimeFrame, MemoryFrame, NetworkMonitorFrame, PingFrame,
    RF_FULL_FRAME_EVERY, RfSnapshotFrame, UptimeFrame, UsageSummary, VITALS_WS_HEARTBEAT,
    VitalsBroadcastDiff, align_frame, broadcast_rf_frame, build_broadcast_rf_frame,
    device_uptime_frame, initial_frames, memory_frame, network_monitor_rows, ping_frame,
    rf_snapshot_frame, uptime_frame, usage_summary,
};
#[cfg(test)]
#[allow(unused_imports)]
use ws_frames::RF_SLOW_PARTS;

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_else(|_| now_secs() * 1000)
}


// ---------------------------------------------------------------------------
// Start timing and the in-daemon benchmark (`cellctl metrics --at`, `cellctl bench`)
// ---------------------------------------------------------------------------

static FIRST_SNAPSHOT_MS: AtomicU64 = AtomicU64::new(0);
static FIRST_SNAPSHOT_AT_COMMANDS: AtomicU64 = AtomicU64::new(0);

/// (ms from process start to the first complete modem snapshot, AT commands
/// sent by then); zeros until it exists.
pub fn first_snapshot_timing() -> (u64, u64) {
    (
        FIRST_SNAPSHOT_MS.load(Ordering::Relaxed),
        FIRST_SNAPSHOT_AT_COMMANDS.load(Ordering::Relaxed),
    )
}

/// Age of this process in ms, from the kernel's own start time for it
/// (`/proc/self/stat` field 22, boot-time clock ticks), so it includes
/// everything before `main` and the boot reconcile.
pub fn process_age_ms() -> Option<u64> {
    let stat = fs::read_to_string("/proc/self/stat").ok()?;
    let start_ticks = parse_stat_start_ticks(&stat)?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hz = if hz > 0 { hz as u64 } else { 100 };
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid timespec for the call to fill in.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return None;
    }
    let now_ms = (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000;
    Some(now_ms.saturating_sub(start_ticks * 1000 / hz))
}

/// Field 22 (`starttime`) of `/proc/<pid>/stat`; the command name in field
/// 2 may itself contain spaces and parentheses.
pub(crate) fn parse_stat_start_ticks(stat: &str) -> Option<u64> {
    let after_comm = &stat[stat.rfind(')')? + 1..];
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

const BENCH_MAX_ITERS: u32 = 5000;

/// A registered NR5G-SA attachment with carrier aggregation, as the
/// production unit reports it: the benchmark's "busy" snapshot (a staging
/// unit without service has an almost empty one).
const BENCH_QENG: &str = "+QENG: \"servingcell\",\"NOCONN\",\"NR5G-SA\",\"TDD\",310,260,10250D138,589,B0FB00,521310,41,14,-95,-10,14,1,42";
const BENCH_QCAINFO: &str = "+QCAINFO: \"PCC\",521310,11,\"NR5G BAND 41\",589\r\n+QCAINFO: \"SCC\",396970,3,\"NR5G BAND 25\",1,112,0,-,-\r\n+QCAINFO: \"SCC\",501390,12,\"NR5G BAND 41\",1,589,0,-,-\r\n+QCAINFO: \"SCC\",126270,3,\"NR5G BAND 71\",1,330,0,-,-";
const BENCH_SIGNAL: &str = "+QRSRP: -95,-96,-97,-98,NR5G\r\n+QRSRQ: -10,-11,-10,-11,NR5G\r\n+QSINR: 18,16,19,21,NR5G";

fn bench_line(out: &mut String, name: &str, iters: u32, elapsed: Duration, bytes: usize) {
    use std::fmt::Write;
    let ns = elapsed.as_nanos() / u128::from(iters.max(1));
    let _ = writeln!(out, "{name} iters={iters} us_per_iter={}.{:03} bytes={bytes}", ns / 1000, ns % 1000);
}

/// Time the paths that turn cached state into bytes for a client, inside the
/// running daemon and on its own data. No AT command, no device file and no
/// broadcast: it only reads `AppState` and does not count as a viewer.
pub async fn bench_serialisation(state: &AppState, iters: u32) -> String {
    use crate::state::ws_frame;
    let iters = iters.clamp(1, BENCH_MAX_ITERS);
    let mut out = String::with_capacity(1024);

    // rf_snapshot frame from the live snapshot, as a broadcast serialises it.
    let live = state.modem.read().await.clone();
    let t = Instant::now();
    let mut bytes = 0;
    for _ in 0..iters {
        bytes = ws_frame(&rf_snapshot_frame(&live)).map_or(0, |f| f.len());
    }
    bench_line(&mut out, "rf_snapshot_frame_live", iters, t.elapsed(), bytes);

    // The same with a registered 4-carrier attachment: parse, then serialise.
    let t = Instant::now();
    let mut busy = live.clone();
    for _ in 0..iters {
        let carriers = parse_carrier_aggregation(BENCH_QCAINFO);
        busy.serving = parse_serving_cell(BENCH_QENG, &carriers);
        busy.carriers = carriers;
        busy.mimo = parse_mimo_signal(BENCH_SIGNAL, BENCH_SIGNAL, BENCH_SIGNAL);
    }
    bench_line(&mut out, "fast_tier_parse_4cc", iters, t.elapsed(), BENCH_QENG.len() + BENCH_QCAINFO.len() + BENCH_SIGNAL.len());
    let t = Instant::now();
    for _ in 0..iters {
        bytes = ws_frame(&rf_snapshot_frame(&busy)).map_or(0, |f| f.len());
    }
    bench_line(&mut out, "rf_snapshot_frame_4cc", iters, t.elapsed(), bytes);

    // What every tick used to pay as well: a clone of the snapshot.
    let t = Instant::now();
    for _ in 0..iters {
        bytes = std::hint::black_box(busy.clone()).raw_commands.len();
    }
    bench_line(&mut out, "modem_snapshot_clone", iters, t.elapsed(), bytes);

    // network-monitor frame from the live interface table.
    {
        let tr = state.traffic.read().await;
        let (today, month, _) = format_today_ymd();
        let summary = usage_summary(&*state.data_usage.read().await, &today, &month);
        let t = Instant::now();
        for _ in 0..iters {
            bytes = ws_frame(&NetworkMonitorFrame {
                channel: "network-monitor",
                interfaces: network_monitor_rows(&tr.interfaces),
                usage_summary: summary,
            })
            .map_or(0, |f| f.len());
        }
        bench_line(&mut out, "network_monitor_frame", iters, t.elapsed(), bytes);
    }

    // The burst a new WebSocket subscriber gets (the code the socket runs),
    // minus the RF-loop wake.
    let t = Instant::now();
    for _ in 0..iters {
        bytes = initial_frames(state).await.iter().map(|f| f.len()).sum();
    }
    bench_line(&mut out, "ws_initial_frames", iters, t.elapsed(), bytes);

    // `cellctl status` reply body.
    let t = Instant::now();
    for _ in 0..iters {
        bytes = crate::ipc::quectel_status_json(state).await.len();
    }
    bench_line(&mut out, "ipc_status_json", iters, t.elapsed(), bytes);

    // Prometheus exposition (gather + render), not counted as a scrape.
    let m_iters = iters.min(200);
    let t = Instant::now();
    for _ in 0..m_iters {
        bytes = crate::obs::metrics::render(&crate::obs::metrics::gather_as(state, false).await).len();
    }
    bench_line(&mut out, "metrics_render", m_iters, t.elapsed(), bytes);

    // The state objects `/bootstrap` serialises (modem, signal histories,
    // traffic, data usage, ping ring), built and written the same way.
    let b_iters = iters.min(500);
    let t = Instant::now();
    for _ in 0..b_iters {
        let modem = state.modem.read().await.clone();
        let rsrp: Vec<_> = state.rsrp_hist.read().await.iter().cloned().collect();
        let sinr: Vec<_> = state.sinr_hist.read().await.iter().cloned().collect();
        let rsrq: Vec<_> = state.rsrq_hist.read().await.iter().cloned().collect();
        let traffic = {
            let tr = state.traffic.read().await;
            serde_json::json!({
                "primaryIface": tr.primary_iface,
                "lanIface": tr.lan_iface,
                "interfaces": tr.interfaces,
                "history": tr.history.iter().cloned().collect::<Vec<_>>(),
            })
        };
        let usage = state.data_usage.read().await.clone();
        let ping: Vec<_> = state.ping_realtime.read().await.iter().cloned().collect();
        let v = serde_json::json!({
            "modem": modem,
            "history": { "rsrp": rsrp, "sinr": sinr, "rsrq": rsrq },
            "traffic": traffic,
            "dataUsage": usage,
            "pingRealtime": ping,
        });
        bytes = serde_json::to_vec(&v).map_or(0, |b| b.len());
    }
    bench_line(&mut out, "bootstrap_core_state", b_iters, t.elapsed(), bytes);
    out
}


pub const DATA_USAGE_PATH: &str = "/etc/cellcore/data_usage.json";
pub const DATA_USAGE_TMP_PATH: &str = "/tmp/cellcore/data_usage.json";
pub const DATA_USAGE_SNAPSHOT_FLUSH_SECS: u64 = 300;
pub const DATA_USAGE_ETC_FLUSH_SECS: u64 = 6 * 3600;
pub const DATA_USAGE_ETC_FLUSH_BYTES: u64 = 512 * 1024 * 1024;
pub const DATA_USAGE_ETC_MIN_DEBOUNCE_SECS: u64 = 3600;
pub const CELL_LOCK_BYPASS_TMP_PATH: &str = "/tmp/cellcore/cell_lock_bypassed.json";

pub const LIVENESS_WATCHDOG_CHECK_SECS: u64 = 30;
pub const LIVENESS_WATCHDOG_TIMEOUT_MS: u64 = 180_000;
pub const QSCAN_WATCHDOG_GRACE_MS: u64 = 200_000;
/// Extra slack beyond an in-flight console AT command's timeout for resync/RF batch completion.
pub const CONSOLE_AT_WATCHDOG_OVERHEAD_MS: u64 = 20_000;
/// Hard ceiling on watchdog grace granted to an in-flight console AT command so a wedged daemon still aborts.
pub const CONSOLE_AT_WATCHDOG_MAX_GRACE_MS: u64 = 90_000;
pub const RSS_WARN_BYTES: u64 = 80 * 1024 * 1024;
pub const FD_WARN_COUNT: u64 = 256;
pub const LINKWATCH_COOLDOWN_SECS: u64 = 900;
pub const SIM_ATTACH_SETTLE_MS: u64 = 45_000;
pub const CLOUDFLARED_METRICS_ADDR: &str = "127.0.0.1:20241";


pub fn parse_proc_statm_rss_bytes(statm: &str, page_size: u64) -> Option<u64> {
    let resident_pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    Some(resident_pages.saturating_mul(page_size))
}

fn sample_self_rss_and_fds() -> (u64, u64) {
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_bytes = if page_size > 0 { page_size as u64 } else { 4096 };
    let rss = fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| parse_proc_statm_rss_bytes(&s, page_bytes))
        .unwrap_or(0);
    let fds = fs::read_dir("/proc/self/fd")
        .map(|it| it.count() as u64)
        .unwrap_or(0);
    (rss, fds)
}

/// Pure watchdog RF grace predicate: grants bounded grace while an active
/// `AT+QSCAN` (`<= QSCAN_WATCHDOG_GRACE_MS`) or a tracked console AT command
/// (`<= (timeout + overhead).min(CONSOLE_AT_WATCHDOG_MAX_GRACE_MS)`) is in flight.
pub fn watchdog_rf_in_grace(
    now_ms: u64,
    qscan_started_ms: u64,
    console_at_started_ms: u64,
    console_at_timeout_ms: u64,
) -> bool {
    let in_qscan =
        qscan_started_ms > 0 && now_ms.saturating_sub(qscan_started_ms) <= QSCAN_WATCHDOG_GRACE_MS;
    let in_console_at = if console_at_started_ms > 0 {
        let budget = console_at_timeout_ms
            .saturating_add(CONSOLE_AT_WATCHDOG_OVERHEAD_MS)
            .min(CONSOLE_AT_WATCHDOG_MAX_GRACE_MS);
        now_ms.saturating_sub(console_at_started_ms) <= budget
    } else {
        false
    };
    in_qscan || in_console_at
}

/// Spawn a dedicated lightweight OS thread (`cellcore-wdt`) outside the Tokio runtime
/// that checks independent monotonic heartbeats (`rf`, `net`, `linkwatch`, `http`)
/// every 30s, samples RSS/FD counts, and aborts if any loop stalls >180s
/// (with bounded grace on `rf` while `AT+QSCAN` or a tracked console AT command runs).
pub fn spawn_liveness_watchdog(state: &AppState) {
    let init = mono_ms();
    state.hb_rf_ms.store(init, Ordering::Release);
    state.hb_net_ms.store(init, Ordering::Release);
    state.hb_linkwatch_ms.store(init, Ordering::Release);
    state.hb_http_ms.store(init, Ordering::Release);
    let (rss0, fds0) = sample_self_rss_and_fds();
    state.process_rss_bytes.store(rss0, Ordering::Relaxed);
    state.process_open_fds.store(fds0, Ordering::Relaxed);

    let st = state.clone();
    let _ = std::thread::Builder::new()
        .name("cellcore-wdt".into())
        .spawn(move || {
            let mut last_rss_warn_ms: u64 = 0;
            let mut last_fd_warn_ms: u64 = 0;
            loop {
                std::thread::sleep(Duration::from_secs(LIVENESS_WATCHDOG_CHECK_SECS));
                let now = mono_ms();

                let (rss, fds) = sample_self_rss_and_fds();
                st.process_rss_bytes.store(rss, Ordering::Relaxed);
                st.process_open_fds.store(fds, Ordering::Relaxed);
                if rss > RSS_WARN_BYTES && now.saturating_sub(last_rss_warn_ms) >= 300_000 {
                    last_rss_warn_ms = now;
                    let msg = format!(
                        "cellcore-wdt: high RSS {:.1} MiB (> {} MiB threshold)",
                        rss as f64 / (1024.0 * 1024.0),
                        RSS_WARN_BYTES / (1024 * 1024)
                    );
                    eprintln!("{msg}");
                    st.push_daemon_log(msg);
                }
                if fds > FD_WARN_COUNT && now.saturating_sub(last_fd_warn_ms) >= 300_000 {
                    last_fd_warn_ms = now;
                    let msg = format!(
                        "cellcore-wdt: high open FD count {fds} (> {FD_WARN_COUNT} threshold)"
                    );
                    eprintln!("{msg}");
                    st.push_daemon_log(msg);
                }

                let qscan_start = st.qscan_started_ms.load(Ordering::Acquire);
                let (console_at_start, console_at_timeout) = st.console_at_window();
                let rf_in_grace = watchdog_rf_in_grace(
                    now,
                    qscan_start,
                    console_at_start,
                    console_at_timeout,
                );

                let checks: [(&str, &Arc<AtomicU64>, bool); 4] = [
                    ("rf", &st.hb_rf_ms, rf_in_grace),
                    ("net", &st.hb_net_ms, false),
                    ("linkwatch", &st.hb_linkwatch_ms, false),
                    ("http", &st.hb_http_ms, false),
                ];
                for (name, hb, grace) in checks {
                    if grace {
                        continue;
                    }
                    let last = hb.load(Ordering::Acquire);
                    if last > 0 && now.saturating_sub(last) > LIVENESS_WATCHDOG_TIMEOUT_MS {
                        eprintln!(
                            "cellcore-wdt: {name} loop stalled for {} ms (> {} ms); aborting for procd respawn",
                            now.saturating_sub(last),
                            LIVENESS_WATCHDOG_TIMEOUT_MS
                        );
                        std::process::abort();
                    }
                }
            }
        });
}


/// The RF task: tiered modem snapshot polling, cell-lock dead-man, band-lock
/// escape and the 60 s signal history. Sleeps `RF_PERIOD_*` between ticks and
/// is woken early through `rf_refresh_rx` when a viewer attaches.
async fn rf_loop(st_rf: AppState, mut rf_refresh_rx: mpsc::Receiver<()>) {
    let mut init_urcs = true;
    let mut last_history: Option<Instant> = None;
    let mut deadman = CellLockDeadmanTracker::default();
    let mut band_escape = BandLockEscapeTracker::load();
    let mut last_full: Option<Instant> = None;
    let mut force_full = true;
    loop {
        st_rf.hb_rf_ms.store(mono_ms(), Ordering::Release);
        let watched = st_rf.ws_tx.receiver_count() > 0;
        let tick_started = Instant::now();
        let tier = next_rf_tier(init_urcs, force_full, last_full, tick_started, watched);
        // An interactive refresh that completed a moment ago already
        // produced (and broadcast) this snapshot: do not repeat the batch.
        let just_refreshed = !init_urcs
            && rf_refresh_is_recent(
                st_rf.rf_last_refresh_ms.load(Ordering::Acquire),
                mono_ms(),
            );
        if !just_refreshed {
            let outcome =
                refresh_modem_snapshot_tiered(&st_rf, Priority::Telemetry, init_urcs, tier).await;
            match outcome.tier {
                Some(RfTier::Full) => {
                    last_full = Some(tick_started);
                    force_full = false;
                }
                // Serving cell / carrier set changed: the cached
                // slow-tier fields describe the previous attachment.
                Some(RfTier::Fast) => force_full = outcome.radio_changed,
                None => {}
            }
        }
        st_rf.hb_rf_ms.store(mono_ms(), Ordering::Release);
        init_urcs = false;

        let now_inst = Instant::now();
        tick_cell_lock_deadman(
            &st_rf,
            &mut deadman,
            now_inst,
            Duration::from_secs(25),
        )
        .await;
        tick_band_lock_escape(&st_rf, &mut band_escape, now_inst).await;

        if last_history.is_none_or(|t| now_inst.saturating_duration_since(t) >= Duration::from_secs(60)) {
            last_history = Some(now_inst);
            record_signal_history_point(&st_rf).await;
        }

        let st_running = st_rf.speedtest_live.read().await.running;
        let wait_dur = if st_running {
            RF_PERIOD_SPEEDTEST
        } else if force_full || st_rf.ws_tx.receiver_count() > 0 {
            // A pending full poll (radio change) follows at the minimum spacing.
            RF_PERIOD_WATCHED
        } else {
            RF_PERIOD_IDLE
        };
        let woken = tokio::select! {
            _ = tokio::time::sleep(wait_dur) => false,
            Some(()) = rf_refresh_rx.recv() => {
                while rf_refresh_rx.try_recv().is_ok() {}
                true
            }
        };
        if woken {
            // A viewer just attached: give it a complete, fresh snapshot,
            // but keep the minimum spacing so reconnects cannot stack batches.
            force_full = true;
            let since = mono_ms()
                .saturating_sub(st_rf.rf_last_refresh_ms.load(Ordering::Acquire));
            if since < RF_MIN_SPACING_MS {
                tokio::time::sleep(Duration::from_millis(RF_MIN_SPACING_MS - since)).await;
            }
        }
    }
}

pub fn spawn_background_tasks(state: AppState, rf_refresh_rx: mpsc::Receiver<()>) {
    // 1. RF snapshot, identity poller & cell-lock dead-man's-switch (monotonic Instant timers)
    tokio::spawn(rf_loop(state.clone(), rf_refresh_rx));

    // 2. High-rate Antenna Alignment poller (400 ms only while active & WS client present)
    let st_align = state.clone();
    tokio::spawn(async move {
        let keep_awake_conn: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
        loop {
            let (active, expired, ws_count, keep_awake) = {
                let a = st_align.antenna_align.read().await;
                (
                    a.active,
                    now_secs() >= a.expires_at,
                    st_align.ws_tx.receiver_count(),
                    a.keep_awake,
                )
            };
            if active {
                if expired || ws_count == 0 {
                    ALIGN_KEEP_AWAKE_MS.store(0, Ordering::Relaxed);
                    if let Ok(mut guard) = keep_awake_conn.try_lock() {
                        *guard = None;
                    }
                    let mut a = st_align.antenna_align.write().await;
                    a.active = false;
                    a.keep_awake = false;
                    st_align.broadcast_frame(&align_frame(&a));
                    drop(a);
                } else {
                    if keep_awake {
                        let now_millis = mono_ms();
                        let last = ALIGN_KEEP_AWAKE_MS.load(Ordering::Relaxed);
                        if now_millis.saturating_sub(last) >= ALIGN_KEEP_AWAKE_INTERVAL_MS
                            && ALIGN_KEEP_AWAKE_INFLIGHT
                                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                                .is_ok()
                        {
                            ALIGN_KEEP_AWAKE_MS.store(now_millis, Ordering::Relaxed);
                            let fallback_host = {
                                let s = st_align.settings.read().await;
                                if s.ping_host.trim().is_empty() {
                                    "1.1.1.1".to_string()
                                } else {
                                    s.ping_host.clone()
                                }
                            };
                            let seq = (ALIGN_KEEP_AWAKE_SEQ
                                .fetch_add(1, Ordering::Relaxed) as u16)
                                .max(1);
                            let conn = keep_awake_conn.clone();
                            let st_burst = st_align.clone();
                            tokio::spawn(async move {
                                struct InflightGuard;
                                impl Drop for InflightGuard {
                                    fn drop(&mut self) {
                                        ALIGN_KEEP_AWAKE_INFLIGHT.store(false, Ordering::Release);
                                    }
                                }
                                let _guard = InflightGuard;
                                let mut slot = conn.lock().await;
                                let res = http_keepalive_dl_burst(
                                    &mut slot,
                                    ALIGN_KEEP_AWAKE_HOST,
                                    ALIGN_KEEP_AWAKE_PORT,
                                    ALIGN_KEEP_AWAKE_PATH,
                                    Duration::from_millis(2500),
                                )
                                .await;
                                let still_awake = {
                                    let a = st_burst.antenna_align.read().await;
                                    a.active && a.keep_awake
                                };
                                if !still_awake {
                                    *slot = None;
                                }
                                drop(slot);
                                if res.is_err() && still_awake {
                                    let _ = icmp_ping_once(&fallback_host, seq).await;
                                }
                            });
                        }
                    } else {
                        ALIGN_KEEP_AWAKE_MS.store(0, Ordering::Relaxed);
                        if let Ok(mut guard) = keep_awake_conn.try_lock() {
                            *guard = None;
                        }
                    }
                    poll_antenna_alignment(&st_align).await;
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(400)) => {}
                        _ = st_align.align_notify.notified() => {}
                    }
                    continue;
                }
            } else {
                ALIGN_KEEP_AWAKE_MS.store(0, Ordering::Relaxed);
                if let Ok(mut guard) = keep_awake_conn.try_lock() {
                    *guard = None;
                }
            }
            // Alignment is off. Both ways of switching it on (REST and the
            // WebSocket `set_fast_rf` action) signal `align_notify`, so the
            // task sleeps until then instead of looking twice a second.
            tokio::select! {
                _ = tokio::time::sleep(ALIGN_IDLE_RECHECK) => {}
                _ = st_align.align_notify.notified() => {}
            }
        }
    });

    // 3. 1s /proc/net/dev + persistent data usage + 2s/10s fast vitals + 30s slow vitals + eth0 auto-heal
    let st_net = state.clone();
    tokio::spawn(async move {
        let mut prev_samples: HashMap<String, (u64, u64, u64, u64)> = HashMap::new();
        let mut last_operstate_refresh: Option<Instant> = None;
        let mut operstate_gen: Option<u64> = None;
        let mut net_dev = NetDevReader::default();
        let mut wan_uptime = WanUptimeSampler::default();
        let mut prev_inst = Instant::now();
        let mut usage_tracker = UsageFlushTracker::new_at_boot(prev_inst);
        let mut last_vitals: Option<Instant> = None;
        let mut last_slow_vitals: Option<Instant> = None;
        let mut slow_vitals_cache = SlowVitalsCache::default();
        let mut vitals_diff = VitalsBroadcastDiff::default();
        let mut last_wan_check: Option<Instant> = None;
        let mut cached_slot = String::from("_a");
        let mut boot_slot_loaded = false;
        let mut cached_wan_up: Option<UptimeTelemetry> = None;
        let mut eth_degraded_since: Option<Instant> = None;
        let mut last_eth_reneg: Option<Instant> = None;

        loop {
            let idle_sleep = if st_net.ws_tx.receiver_count() > 0
                || crate::obs::metrics::scraped_within(METRICS_WATCH_WINDOW_MS)
                || crate::speedtest::is_self_traffic_active()
                || crate::obs::failover::is_active()
                || st_net.has_live_wan_traffic().await
            {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(5)
            };
            tokio::time::sleep(idle_sleep).await;
            st_net.hb_net_ms.store(mono_ms(), Ordering::Release);
            let now_inst = Instant::now();
            let elapsed_secs = now_inst.duration_since(prev_inst).as_secs_f64().max(0.2);
            prev_inst = now_inst;

            // An operstate change is a link event: with the kernel event
            // subscription running, the sysfs files are read when one
            // arrived (and once a minute), not every five seconds.
            let nl_gen = crate::netlink::event_monitor_active().then(crate::netlink::event_generation);
            let refresh_operstate = operstate_refresh_due(
                last_operstate_refresh.map(|t| now_inst.saturating_duration_since(t)),
                nl_gen,
                operstate_gen,
            );
            if refresh_operstate {
                last_operstate_refresh = Some(now_inst);
                operstate_gen = nl_gen;
            }
            poll_network_and_usage(
                &st_net,
                &mut net_dev,
                &mut prev_samples,
                refresh_operstate,
                elapsed_secs,
                &mut usage_tracker,
                now_inst,
            )
            .await;

            let vitals_period = if st_net.ws_tx.receiver_count() > 0 {
                Duration::from_secs(2)
            } else {
                Duration::from_secs(10)
            };
            if last_vitals.is_none_or(|t| now_inst.saturating_duration_since(t) >= vitals_period) {
                last_vitals = Some(now_inst);
                let refresh_slow = last_slow_vitals
                    .is_none_or(|t| now_inst.saturating_duration_since(t) >= Duration::from_secs(30));
                if refresh_slow {
                    last_slow_vitals = Some(now_inst);
                }
                if !boot_slot_loaded {
                    boot_slot_loaded = true;
                    if let Ok(slot) = run_cmd("abctl", &["--boot_slot"], Duration::from_secs(2)).await {
                        let trimmed = slot.trim().to_string();
                        if !trimmed.is_empty() {
                            cached_slot = trimmed;
                        }
                    }
                }
                // Each check forks `ubus` once or twice (non-native mode): keep the
                // 6 s cadence for a viewer (a WebSocket client, or a scraper
                // reading `cellcore_wan_up` and the session uptime), back off
                // when nobody is watching.
                let wan_check_period = wan_uptime_check_period(
                    st_net.ws_tx.receiver_count() > 0
                        || crate::obs::metrics::scraped_within(METRICS_WATCH_WINDOW_MS),
                );
                if last_wan_check.is_none_or(|t| now_inst.saturating_duration_since(t) >= wan_check_period) {
                    last_wan_check = Some(now_inst);
                    cached_wan_up = wan_uptime.sample(now_inst).await;
                    if let Ok(mut d) = DISCONNECTS.lock() {
                        let n = d.observe(cached_wan_up.as_ref().map(|w| w.uptime_seconds));
                        if let Some(w) = cached_wan_up.as_mut() {
                            w.disconnect_count = Some(n);
                        }
                    }
                }
                poll_system_vitals(
                    &st_net,
                    &cached_slot,
                    cached_wan_up.clone(),
                    refresh_slow,
                    &mut slow_vitals_cache,
                    &mut eth_degraded_since,
                    &mut last_eth_reneg,
                    &mut vitals_diff,
                )
                .await;
            }
        }
    });

    // 4. Native ICMP Latency + CA Keep-Alive + 5-Stage LinkWatch recovery + Preferred SIM failback
    let st_icmp = state.clone();
    tokio::spawn(async move {
        let mut seq = 1u16;
        let mut hourly_acc: Vec<PingPoint> = Vec::new();
        let mut twelve_acc: Vec<PingPoint> = Vec::new();
        let mut daily_acc: Vec<PingPoint> = Vec::new();
        let mut last_hour_flush = Instant::now();
        let mut last_twelve_flush = Instant::now();
        let mut last_daily_flush = Instant::now();
        let mut qw_streaks = ProbeStreakTracker::default();
        let mut last_qw_probe: Option<Instant> = None;
        let mut last_ping: Option<Instant> = None;
        let mut was_qw_enabled = false;
        let mut sim_failback = linkwatch::Failback::default();

        loop {
            st_icmp.hb_linkwatch_ms.store(mono_ms(), Ordering::Release);
            let now_inst = Instant::now();
            let (
                ping_enabled,
                ping_period,
                preferred_sim_slot,
                sim_failback_mins,
                qw_enabled,
                qw_interval_sec,
            ) = {
                let s = st_icmp.settings.read().await;
                let period = if s.keep_alive_enabled {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(s.ping_interval_sec.clamp(2, 60))
                };
                (
                    s.ping_enabled,
                    period,
                    s.preferred_sim_slot,
                    s.sim_failback_mins,
                    s.quecwatch_enabled,
                    s.quecwatch_interval_sec,
                )
            };
            if ping_enabled
                && last_ping.is_none_or(|t| now_inst.saturating_duration_since(t) >= ping_period)
            {
                last_ping = Some(now_inst);
                seq = seq.wrapping_add(1).max(1);
                let mut host = st_icmp.settings.read().await.ping_host.clone();
                if host.trim().parse::<std::net::Ipv4Addr>().is_ok()
                    && current_own_link(&st_icmp).await == OwnLink::Ipv6Only
                    && let Some(v6) = linkwatch_probe_targets("", true).into_iter().next()
                {
                    host = v6;
                }
                let res = icmp_ping_once(&host, seq).await;
                let ts_ms = now_secs() * 1000;
                let pt = match res {
                    Ok(rtt) => PingPoint {
                        timestamp: format_now_hms(),
                        ts: ts_ms,
                        host: host.clone(),
                        latency: (rtt * 100.0).round() / 100.0,
                        packet_loss: 0.0,
                        ok: true,
                    },
                    Err(_) => PingPoint {
                        timestamp: format_now_hms(),
                        ts: ts_ms,
                        host: host.clone(),
                        latency: 0.0,
                        packet_loss: 100.0,
                        ok: false,
                    },
                };

                {
                    let mut rt = st_icmp.ping_realtime.write().await;
                    if rt.len() >= 180 {
                        rt.pop_front();
                    }
                    rt.push_back(pt.clone());
                }
                st_icmp.broadcast_frame(&ping_frame(&pt));

                hourly_acc.push(pt.clone());
                twelve_acc.push(pt.clone());
                daily_acc.push(pt);

                let flush_now = Instant::now();
                if flush_now.saturating_duration_since(last_hour_flush) >= Duration::from_secs(30) {
                    last_hour_flush = flush_now;
                    push_bucket(&st_icmp.ping_hourly, &mut hourly_acc, 120).await;
                }
                if flush_now.saturating_duration_since(last_twelve_flush) >= Duration::from_secs(300) {
                    last_twelve_flush = flush_now;
                    push_bucket(&st_icmp.ping_twelvehour, &mut twelve_acc, 144).await;
                }
                if flush_now.saturating_duration_since(last_daily_flush) >= Duration::from_secs(600) {
                    last_daily_flush = flush_now;
                    push_bucket(&st_icmp.ping_daily, &mut daily_acc, 144).await;
                }
            }

            // Preferred SIM failback (monotonic timer, skipped during active failover)
            // Part of SIM failover: without it, only the owner changes the SIM.
            let sim_failover_on = qw_enabled && st_icmp.settings.read().await.quecwatch_auto_sim_failover;
            tick_preferred_sim_failback(
                &st_icmp,
                if sim_failover_on { preferred_sim_slot } else { 0 },
                sim_failback_mins,
                &mut sim_failback,
                Instant::now(),
            )
            .await;

            // LinkWatch monitoring cycle (monotonic Instant timers + 45s SIM settle + 900s cooldown)
            let now_wall = now_secs();
            let now_inst = Instant::now();
            if !qw_enabled {
                was_qw_enabled = false;
                qw_streaks.reset_all();
                last_qw_probe = None;
            } else {
                if !was_qw_enabled {
                    was_qw_enabled = true;
                    qw_streaks.reset_all();
                    last_qw_probe = None;
                }
                let sim_sw_ms = st_icmp.sim_switched_at_ms.load(Ordering::Acquire);
                let in_sim_settle =
                    sim_sw_ms > 0 && mono_ms().saturating_sub(sim_sw_ms) < SIM_ATTACH_SETTLE_MS;
                let probe_interval = Duration::from_secs(qw_interval_sec.max(15));
                let due = !in_sim_settle
                    && last_qw_probe.is_none_or(|t| now_inst.saturating_duration_since(t) >= probe_interval);
                let own = if due { current_own_link(&st_icmp).await } else { OwnLink::Any };
                if due && own == OwnLink::Nothing {
                    // Pings could only fail, and the recovery steps would restart a healthy modem.
                    last_qw_probe = Some(now_inst);
                    if let Some(measured) = ProbePolicySnapshot::try_capture(&st_icmp, own) {
                        qw_streaks.get_mut(&measured.key).fail_streak = 0;
                    }
                    let mut qw = st_icmp.quecwatch.write().await;
                    qw.status = "idle".into();
                    qw.message = "Not checked: in passthrough on an IPv4-only link the gateway has no address of its own".into();
                    qw.timestamp = now_wall;
                } else if due {
                    last_qw_probe = Some(now_inst);
                    let measured_opt = ProbePolicySnapshot::try_capture(&st_icmp, own);
                    let targets = measured_opt
                        .as_ref()
                        .map(|m| m.resolved_targets.clone())
                        .unwrap_or_else(|| {
                            linkwatch_probe_targets(
                                &st_icmp.settings.try_read().map(|s| s.quecwatch_target.clone()).unwrap_or_default(),
                                own == OwnLink::Ipv6Only,
                            )
                        });
                    if let Some(measured) = measured_opt {
                        let mut res: Result<(String, f64), String> = Err("No LinkWatch targets".into());
                        for tgt in &targets {
                            seq = seq.wrapping_add(1).max(1);
                            match icmp_ping_once(tgt, seq).await {
                                Ok(rtt) => {
                                    res = Ok((tgt.clone(), rtt));
                                    break;
                                }
                                Err(e) => {
                                    res = Err(format!("{tgt}: {e}"));
                                }
                            }
                        }
                        // Recheck SIM, target, enablement, interval, latency settings,
                        // IP family scope, and recovery policy immediately at publication.
                        let own_after = current_own_link(&st_icmp).await;
                        let published_policy = ProbePolicySnapshot::try_capture(&st_icmp, own_after);
                        if let Some(ref cur_policy) = published_policy
                            && cur_policy.key == measured.key
                            && cur_policy.key.policy.qw_enabled
                        {
                            let scoped = qw_streaks.get_mut(&measured.key);
                            match res {
                                Ok((hit_target, rtt)) => {
                                    scoped.fail_streak = 0;
                                    scoped.retries = 0;
                                    scoped.cooldown_tries = 0;
                                    scoped.last_cooldown_try = None;
                                    let rtt_u64 = rtt.round() as u64;
                                    if cur_policy.key.policy.qw_high_latency
                                        && rtt_u64 > cur_policy.key.policy.qw_latency_ceiling
                                    {
                                        scoped.high_lat_streak += 1;
                                    } else {
                                        scoped.high_lat_streak = 0;
                                    }
                                    let high_lat = scoped.high_lat_streak > 0;
                                    let mut qw = st_icmp.quecwatch.write().await;
                                    qw.status = if high_lat { "degraded".into() } else { "healthy".into() };
                                    qw.message = format!("ICMP reachability OK via {hit_target} ({rtt_u64} ms)");
                                    qw.current_latency = rtt_u64;
                                    qw.retry = 0;
                                    qw.timestamp = now_wall;
                                }
                                Err(err) => {
                                    scoped.fail_streak += 1;
                                    let max_retries = cur_policy.key.policy.qw_max_retries;
                                    let threshold = cur_policy.key.policy.qw_failures;
                                    let fail_streak = scoped.fail_streak;
                                    let retries = scoped.retries;
                                    let mut qw = st_icmp.quecwatch.write().await;
                                    qw.current_latency = 0;
                                    qw.timestamp = now_wall;
                                    if retries >= max_retries {
                                        qw.status = "cooldown".into();
                                        let anchor = *scoped.last_cooldown_try.get_or_insert(now_inst);
                                        if now_inst.saturating_duration_since(anchor)
                                            >= Duration::from_secs(LINKWATCH_COOLDOWN_SECS)
                                        {
                                            scoped.last_cooldown_try = Some(now_inst);
                                            scoped.cooldown_tries = scoped.cooldown_tries.saturating_add(1);
                                            let cd_attempt = retries.saturating_add(scoped.cooldown_tries);
                                            qw.message = format!(
                                                "Cooldown recovery retry (every 15m after {} retries): {err}",
                                                max_retries
                                            );
                                            drop(qw);
                                            let rec_cfg = st_icmp.settings.read().await.clone();
                                            if !trigger_quecwatch_recovery_for_policy(
                                                &st_icmp,
                                                &rec_cfg,
                                                cd_attempt,
                                                &measured,
                                            )
                                            .await
                                            {
                                                qw_streaks.get_mut(&measured.key).cooldown_tries -= 1;
                                            }
                                            qw_streaks.get_mut(&measured.key).fail_streak = 0;
                                        } else {
                                            let rem = LINKWATCH_COOLDOWN_SECS.saturating_sub(
                                                now_inst.saturating_duration_since(anchor).as_secs(),
                                            );
                                            qw.message = format!("Max retries reached; next cooldown retry in {rem}s ({err})");
                                        }
                                    } else {
                                        qw.status = "failing".into();
                                        qw.message = format!("Probe failed ({fail_streak}/{}): {err}", threshold);
                                        if fail_streak >= threshold {
                                            scoped.retries += 1;
                                            let cur_retry = scoped.retries;
                                            qw.retry = cur_retry;
                                            qw.status = "recovering".into();
                                            qw.message = format!("Triggering recovery attempt {cur_retry}/{}", max_retries);
                                            drop(qw);
                                            let rec_cfg = st_icmp.settings.read().await.clone();
                                            if !trigger_quecwatch_recovery_for_policy(
                                                &st_icmp,
                                                &rec_cfg,
                                                cur_retry,
                                                &measured,
                                            )
                                            .await
                                            {
                                                let sc = qw_streaks.get_mut(&measured.key);
                                                sc.retries = sc.retries.saturating_sub(1);
                                                let mut qw = st_icmp.quecwatch.write().await;
                                                qw.retry = sc.retries;
                                                qw.status = "failing".into();
                                                qw.message = "Recovery deferred: carrying failover traffic or policy changed".into();
                                            } else if cur_retry >= max_retries {
                                                qw_streaks.get_mut(&measured.key).last_cooldown_try = Some(Instant::now());
                                            }
                                            qw_streaks.get_mut(&measured.key).fail_streak = 0;
                                        }
                                    }
                                }
                            }
                        } else {
                            st_icmp.push_daemon_log(
                                "LinkWatch: discarded stale probe result after policy/SIM/IP-scope change or lock contention without resetting retry budget",
                            );
                        }
                    } else {
                        st_icmp.push_daemon_log(
                            "LinkWatch: skipped probe publication on lock contention without resetting retry budget",
                        );
                    }
                }
            }

            let now = Instant::now();
            let ping_due = (ping_enabled).then(|| {
                last_ping.map_or(Duration::ZERO, |t| ping_period.saturating_sub(now.saturating_duration_since(t)))
            });
            let probe_due = qw_enabled.then(|| {
                last_qw_probe.map_or(Duration::ZERO, |t| {
                    Duration::from_secs(qw_interval_sec.max(15)).saturating_sub(now.saturating_duration_since(t))
                })
            });
            tokio::time::sleep(linkwatch_sleep(ping_due, probe_due, st_icmp.ws_tx.receiver_count() > 0)).await;
        }
    });

    // 5. Profile drift check + TLS cert info + public IP + SDX75 PHY & QMI DSP
    //    telemetry + cloudflared scrape (Instant timers). Schedules are NOT
    //    here: every item below can block on the modem or the network.
    let st_prof = state.clone();
    tokio::spawn(async move {
        let mut last_cert: Option<Instant> = None;
        let mut last_drift: Option<Instant> = None;
        let mut last_phy: Option<Instant> = None;
        let mut last_cloudflared: Option<Instant> = None;
        let mut last_ota_check: Option<Instant> = None;
        let boot_inst = Instant::now();
        let mut prev_has_cell = false;
        let mut public_ip = PublicIpPolicy::default();
        crate::radio_tuning::enable_phy_telemetry_counters(&st_prof).await;
        loop {
            let now_inst = Instant::now();
            let due = |last: Option<Instant>, period: Duration| {
                last.is_none_or(|t| now_inst.saturating_duration_since(t) >= period)
            };
            // Separate interactive viewers (WebSocket clients) from Prometheus/IPC
            // scrapers: a scraper alone must NOT keep proprietary AT PHY polling active
            // when native AF_QIPCRTR QMI telemetry is already fresh.
            let ws_clients = st_prof.ws_tx.receiver_count() > 0;
            let scraped = crate::obs::metrics::scraped_within(METRICS_WATCH_WINDOW_MS);
            let dash_period = dashboard_poll_period(ws_clients || scraped);

            if due(last_cert, Duration::from_secs(300)) {
                last_cert = Some(now_inst);
                let cert = crate::acme::inspect_active_cert().await;
                *st_prof.tls_cert_info.write().await = cert;
            }
            if due(last_drift, Duration::from_secs(60)) {
                last_drift = Some(now_inst);
                crate::profiles::tick_profile_drift(&st_prof).await;
            }
            maybe_refresh_public_ip(&st_prof, &mut public_ip, ws_clients).await;
            // A cell that appears is measured at once, not when the slow
            // no-cell period next comes round.
            let has_cell = has_serving_cell(st_prof.modem.read().await.serving.as_ref());
            if has_cell && !prev_has_cell {
                last_phy = None;
            }
            prev_has_cell = has_cell;
            let due = |last: Option<Instant>, period: Duration| {
                last.is_none_or(|t| now_inst.saturating_duration_since(t) >= period)
            };
            if due(last_phy, phy_poll_period(ws_clients, has_cell)) {
                last_phy = Some(now_inst);
                let dp_snap = crate::dataplane::current_snapshot().await;
                let qrtr_fresh = poller::qrtr_snapshot_is_fresh(&dp_snap);
                if has_cell && poller::should_poll_proprietary_phy(ws_clients, qrtr_fresh) {
                    let _ = crate::radio_tuning::poll_phy_telemetry(&st_prof).await;
                }
                let dsp = crate::qmi::dsp::probe_dsp_telemetry().await;
                *st_prof.dsp_telemetry.write().await = dsp;
                st_prof
                    .dsp_telemetry_updated_ms
                    .store(mono_ms(), Ordering::Release);
                crate::dataplane::phy_capacity::notify_phy_capacity_changed();
            }
            if due(last_cloudflared, dash_period) {
                last_cloudflared = Some(now_inst);
                poll_cloudflared_metrics(&st_prof).await;
            }
            // Background OTA feed freshness check: run once after a 60 s boot settle
            // if no check record exists on tmpfs yet, then every 6 hours so units never
            // sit in "unknown" OTA state after reboot.
            let ota_due = match last_ota_check {
                None => {
                    now_inst.saturating_duration_since(boot_inst) >= Duration::from_secs(60)
                        && !std::path::Path::new(&crate::paths::p(crate::ota::CHECK_STATE_PATH)).exists()
                }
                Some(t) => now_inst.saturating_duration_since(t) >= Duration::from_secs(6 * 3600),
            };
            if ota_due && !crate::ota::upgrade_running() {
                last_ota_check = Some(now_inst);
                let _ = crate::ota::check_feed().await;
                crate::obs::events::announce_update().await;
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });

    // 6. Scheduled reboot, in a task of its own that never touches the modem:
    //    a slow or dead AT channel, a held radio lock, a hanging curl or a
    //    long PHY batch must never delay (or skip) the reboot that is often
    //    the recovery for exactly that state.
    let st_sched = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SCHEDULE_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            crate::profiles::tick_scheduled_reboot(&st_sched).await;
        }
    });

    // 7. Scheduled cell lock. It waits for the radio lock and sends AT
    //    commands, so it has its own task too: it can block for as long as
    //    the modem takes without holding up the reboot check or task 5.
    let st_lock_sched = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CELL_LOCK_SCHEDULE_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            crate::profiles::tick_cell_lock_schedule(&st_lock_sched).await;
        }
    });
}


/// Scheduled-reboot evaluation period (three checks per wall-clock minute).
const SCHEDULE_TICK: Duration = Duration::from_secs(20);
/// Scheduled cell-lock evaluation (and retry) period.
const CELL_LOCK_SCHEDULE_TICK: Duration = Duration::from_secs(60);
/// A metrics scrape this recent counts as someone watching the dashboards.
const METRICS_WATCH_WINDOW_MS: u64 = 5 * 60 * 1000;

/// Idle period of the dashboard pollers. It has to stay inside the age at
/// which a metrics scrape discards PHY/DSP data
/// (`obs::metrics::PHY_DSP_STALE_MS`), so the first scrape after a gap, or a
/// scraper slower than the watch window, still gets data; the thermal, SAR
/// and null-cipher detectors run off these polls as well.
const DASHBOARD_POLL_IDLE: Duration = Duration::from_secs(60);

/// PHY counters describe a served cell. With none, and nobody watching,
/// the eleven-command batch runs this often instead of once a minute.
const PHY_POLL_NO_CELL: Duration = Duration::from_secs(300);

pub(crate) fn phy_poll_period(watched: bool, has_cell: bool) -> Duration {
    if watched || has_cell { dashboard_poll_period(watched) } else { PHY_POLL_NO_CELL }
}

/// Period of the pollers that only feed dashboards and Prometheus (PHY
/// counters, QMI DSP probe, cloudflared scrape).
fn dashboard_poll_period(watched: bool) -> Duration {
    if watched { Duration::from_secs(30) } else { DASHBOARD_POLL_IDLE }
}

async fn push_bucket(
    dest: &tokio::sync::RwLock<VecDeque<PingPoint>>,
    acc: &mut Vec<PingPoint>,
    cap: usize,
) {
    if acc.is_empty() {
        return;
    }
    let ok_vals: Vec<f64> = acc.iter().filter(|p| p.ok).map(|p| p.latency).collect();
    let loss = (acc.iter().filter(|p| !p.ok).count() as f64 / acc.len() as f64) * 100.0;
    let avg = if ok_vals.is_empty() {
        0.0
    } else {
        (ok_vals.iter().sum::<f64>() / ok_vals.len() as f64 * 100.0).round() / 100.0
    };
    let last = acc.last().unwrap();
    let agg = PingPoint {
        timestamp: last.timestamp.clone(),
        ts: last.ts,
        host: last.host.clone(),
        latency: avg,
        packet_loss: (loss * 10.0).round() / 10.0,
        ok: !ok_vals.is_empty(),
    };
    acc.clear();
    let mut ring = dest.write().await;
    if ring.len() >= cap {
        ring.pop_front();
    }
    ring.push_back(agg);
}


/// Counts WAN session drops: an up -> down transition, or the session
/// uptime going backwards (a reconnect between two polls).
#[derive(Debug, Default)]
pub struct DisconnectTracker {
    last_uptime: Option<u64>,
    seen_up: bool,
    pub count: u32,
}

impl DisconnectTracker {
    pub fn observe(&mut self, uptime: Option<u64>) -> u32 {
        match (self.last_uptime, uptime) {
            (Some(_), None) => self.count += 1,
            (Some(prev), Some(cur)) if cur < prev => self.count += 1,
            _ => {}
        }
        if uptime.is_some() {
            self.seen_up = true;
        }
        self.last_uptime = uptime;
        self.count
    }
}

static DISCONNECTS: std::sync::Mutex<DisconnectTracker> = std::sync::Mutex::new(DisconnectTracker {
    last_uptime: None,
    seen_up: false,
    count: 0,
});

pub fn disconnect_count() -> u32 {
    DISCONNECTS.lock().map(|d| d.count).unwrap_or(0)
}

