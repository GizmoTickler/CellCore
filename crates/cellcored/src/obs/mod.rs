//! Observability for the backup-WAN modem: Prometheus metrics, an event log,
//! failover awareness, billing-cycle usage and notifications.
//!
//! Ground rules:
//! - Everything here works from state the daemon already caches. Nothing in
//!   this module sends AT commands, except the opt-in SMS forwarder
//!   ([`notify::sms_forward_tick`]), which the UI labels as adding light AT
//!   traffic.
//! - Nothing here changes the radio or the link. Failover awareness only
//!   *defers* daemon-initiated disruptive work; Route10's recovery commands
//!   always run.
//! - State lives in one process-wide [`Obs`] (not in `AppState`) so this
//!   feature does not touch the shared state struct. Locks are std mutexes,
//!   never held across an `.await`.
//! - Flash writes are bounded: the event ring and counters are flushed hourly
//!   and on SIGTERM / reboot through the crash-safe [`atomic_write`] helper.
//!
//! [`atomic_write`]: crate::state::atomic_write

pub mod config;
pub mod events;
pub mod failover;
pub mod metrics;
pub mod notify;
pub mod perf;
pub mod usage_cycle;

mod api;

use std::{
    collections::VecDeque,
    sync::{
        LazyLock, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};

use crate::{
    auth::now_secs,
    state::{
        AppState, ETC_QM_DIR, load_json_or_default, mono_ms, save_json_atomic,
        save_json_atomic_async, save_json_compact_atomic, save_json_compact_tmpfs,
    },
};

pub use api::{exported_config, metrics_routes, restore_from_backup, restored_config, routes};
pub use events::{EventKind, Severity, emit};
pub use notify::mail_account_set;

/// Whether an alert of this kind is sent anywhere.
pub fn alert_goes_out(kind: EventKind) -> bool {
    let c = lock(&obs().config);
    c.notify.enabled && c.notify.kind_enabled(kind)
}

pub const OBS_STATE_PATH: &str = "/etc/cellcore/obs_state.json";
pub const OBS_CONFIG_PATH: &str = "/etc/cellcore/observability.json";
pub const EVENTS_PATH: &str = "/etc/cellcore/events.json";
/// Live runtime event ring on tmpfs (zero UBIFS NAND wear); flushed to
/// `EVENTS_PATH` on clean shutdown, OTA upgrade, or rate-limited Critical events.
pub const EVENTS_TMP_PATH: &str = "/tmp/cellcore/events.json";
/// Rate-limit Critical event UBIFS flushes to at most once per 60 seconds.
pub const EVENTS_CRITICAL_FLASH_MIN_INTERVAL_SECS: u64 = 60;
/// Periodic flush check interval (monotonic).
pub const FLUSH_INTERVAL_SECS: u64 = 3600;
/// Coalesce routine `obs_state.json` flash writes to 6 hours
/// (cutting UBIFS NAND wear ~10x while keeping immediate/hourly flushes for `state_dirty`,
/// plus clean shutdown).
pub const OBS_PERIODIC_FLUSH_SECS: u64 = 6 * 3600;
/// Gate periodic `obs_state.json` flash writes on >= 512 MiB delta or >= 24h (eliminating standby NAND wear).
pub const OBS_FLUSH_MIN_BYTES: u64 = 512 * 1024 * 1024;
pub const OBS_FLUSH_MAX_INTERVAL_SECS: u64 = 24 * 3600;

/// Poison-tolerant lock: a panic is an abort in release builds, so a
/// poisoned mutex can only be seen in tests; never propagate it.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Counters and memos that survive restarts (`obs_state.json`, 0600).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct PersistedObs {
    pub lifetime_rx: u64,
    pub lifetime_tx: u64,
    /// Lifetime counters were seeded from the monthly history once.
    pub lifetime_seeded: bool,
    pub usage: usage_cycle::UsageMemo,
    pub failover_episodes: u64,
    pub episode: Option<failover::Episode>,
    pub last_ota_started_at: u64,
    pub last_version: String,
    /// The newest version already announced.
    pub announced_update: String,
    /// Set on a clean SIGTERM; cleared at start. Absent at start = the last
    /// run ended without a clean shutdown (crash, power loss, hard reset).
    pub clean_shutdown: bool,
    /// Why the next start happens, recorded right before a requested reboot.
    pub pending_boot_reason: Option<String>,
    pub deferred_reboot_at: Option<u64>,
    pub sms_seen: VecDeque<String>,
    pub sms_seen_initialized: bool,
    #[serde(default)]
    pub sms_seen_sim: bool,
}

pub struct Obs {
    pub persisted: Mutex<PersistedObs>,
    pub state_dirty: AtomicBool,
    last_flushed: Mutex<Option<PersistedObs>>,
    last_state_flush_mono_ms: AtomicU64,
    last_events_flush_mono_ms: AtomicU64,
    last_events_critical_flush_mono_ms: AtomicU64,
    pub config: Mutex<config::ObsConfig>,
    pub events: Mutex<events::EventStore>,
    pub detector: Mutex<events::SnapshotDetector>,
    pub failover: Mutex<failover::FailoverRuntime>,
    pub notify: Mutex<notify::NotifyRuntime>,
    ws: OnceLock<broadcast::Sender<axum::extract::ws::Utf8Bytes>>,
    notify_tx: OnceLock<mpsc::Sender<events::Event>>,
}

static OBS: LazyLock<Obs> = LazyLock::new(|| Obs {
    persisted: Mutex::new(PersistedObs::default()),
    state_dirty: AtomicBool::new(false),
    last_flushed: Mutex::new(None),
    last_state_flush_mono_ms: AtomicU64::new(0),
    last_events_flush_mono_ms: AtomicU64::new(0),
    last_events_critical_flush_mono_ms: AtomicU64::new(0),
    config: Mutex::new(config::ObsConfig::default()),
    events: Mutex::new(events::EventStore::default()),
    detector: Mutex::new(events::SnapshotDetector::default()),
    failover: Mutex::new(failover::FailoverRuntime::default()),
    notify: Mutex::new(notify::NotifyRuntime::default()),
    ws: OnceLock::new(),
    notify_tx: OnceLock::new(),
});

pub fn obs() -> &'static Obs {
    &OBS
}

impl Obs {
    pub fn mark_state_dirty(&self) {
        self.state_dirty.store(true, Ordering::Relaxed);
    }

    pub fn take_state_dirty(&self) -> bool {
        self.state_dirty.swap(false, Ordering::Relaxed)
    }

    pub fn has_ws_clients(&self) -> bool {
        self.ws.get().is_some_and(|tx| tx.receiver_count() > 0)
    }

    fn broadcast(&self, value: &serde_json::Value) {
        if let Some(tx) = self.ws.get()
            && tx.receiver_count() > 0
            && let Ok(text) = serde_json::to_string(value)
        {
            let _ = tx.send(axum::extract::ws::Utf8Bytes::from(text));
        }
    }
}

/// Why this start happened, from what the previous run left behind.
pub fn boot_reason(prev: &PersistedObs, device_uptime_secs: u64, first_run: bool) -> String {
    if let Some(r) = prev.pending_boot_reason.as_deref().filter(|r| !r.is_empty()) {
        return r.to_string();
    }
    if first_run {
        return "first start".into();
    }
    let system_boot = device_uptime_secs < 300;
    match (system_boot, prev.clean_shutdown) {
        (true, true) => "system boot after a clean shutdown".into(),
        (true, false) => "system boot without a clean shutdown (power loss or hard reset)".into(),
        (false, true) => "daemon restart".into(),
        (false, false) => "daemon restart after a crash".into(),
    }
}

/// Load the event ring from volatile `/tmp/cellcore/events.json` if present
/// (e.g. daemon restart without reboot), else fall back to UBIFS `/etc/cellcore/events.json`.
pub fn load_events_tiered() -> events::StoredEvents {
    if std::path::Path::new(&crate::paths::p(EVENTS_TMP_PATH)).exists() {
        load_json_or_default(EVENTS_TMP_PATH)
    } else {
        load_json_or_default(EVENTS_PATH)
    }
}

/// Load persisted state, record the daemon start, spawn the background
/// tasks. Called once from `main` after `AppState` exists.
pub fn start(state: &AppState) {
    let _ = std::fs::create_dir_all(crate::paths::p(ETC_QM_DIR));
    let first_run = !std::path::Path::new(&crate::paths::p(OBS_STATE_PATH)).exists();
    let mut prev: PersistedObs = load_json_or_default(OBS_STATE_PATH);
    let disk_baseline = (!first_run).then(|| prev.clone());
    *lock(&OBS.config) = load_json_or_default(OBS_CONFIG_PATH);
    {
        let stored = load_events_tiered();
        lock(&OBS.events).restore(stored);
    }
    let _ = OBS.ws.set(state.ws_tx.clone());
    let (ntx, nrx) = mpsc::channel(notify::QUEUE_CAP);
    let _ = OBS.notify_tx.set(ntx);

    let reason = boot_reason(&prev, crate::ipc::read_proc_uptime_secs(), first_run);
    let version_change = (!prev.last_version.is_empty() && prev.last_version != state.version)
        .then(|| prev.last_version.clone());
    prev.pending_boot_reason = None;
    prev.clean_shutdown = false;
    prev.last_version = state.version.clone();
    if let Some(ep) = prev.episode.as_ref() {
        // A restart in the middle of an episode: keep counting from here.
        lock(&OBS.failover).resume(ep.clone());
    }
    // A scheduled reboot deferred by a previous run: dropped if the device
    // has rebooted since, otherwise kept with the age it already has.
    failover::reconcile_deferral_at_start(
        &mut prev,
        &mut lock(&OBS.failover),
        crate::auth::now_secs(),
        crate::ipc::read_proc_uptime_secs(),
    );
    let dirty_at_start = disk_baseline.as_ref() != Some(&prev);
    *lock(&OBS.last_flushed) = disk_baseline;
    *lock(&OBS.persisted) = prev;
    OBS.state_dirty.store(dirty_at_start, Ordering::Relaxed);
    let now_m = mono_ms();
    OBS.last_state_flush_mono_ms.store(now_m, Ordering::Release);
    OBS.last_events_flush_mono_ms.store(now_m, Ordering::Release);

    emit(
        EventKind::DaemonStart,
        Severity::Info,
        format!("cellcored {} started", state.version),
        serde_json::json!({ "reason": reason, "version": state.version }),
    );
    if let Some(from) = version_change {
        emit(
            EventKind::OtaInstall,
            Severity::Info,
            format!("Updated {from} → {}", state.version),
            serde_json::json!({ "from": from, "to": state.version, "state": "succeeded" }),
        );
    }

    tokio::spawn(notify::run_notifier(nrx));
    tokio::spawn(run_obs_loop(state.clone()));
}

fn flush_events_to_tmp_blocking() {
    let snapshot = lock(&OBS.events).take_tmp_snapshot();
    if let Some(stored) = snapshot {
        let _ = save_json_compact_tmpfs(EVENTS_TMP_PATH, &stored, 0o600);
    }
}

fn flush_events_to_flash_blocking(force: bool) -> Result<(), String> {
    let snapshot = lock(&OBS.events).take_critical_flash_snapshot(force);
    let Some(stored) = snapshot else {
        return Ok(());
    };
    let _ = save_json_compact_tmpfs(EVENTS_TMP_PATH, &stored, 0o600);
    save_json_compact_atomic(EVENTS_PATH, &stored, 0o600)?;
    OBS.last_events_flush_mono_ms
        .store(mono_ms(), Ordering::Release);
    Ok(())
}

/// Flush the live event ring to UBIFS `/etc/cellcore/events.json` strictly
/// inside `paths::spawn_blocking` (clean shutdown, OTA upgrade, or tests).
#[allow(dead_code)]
pub async fn flush_events_to_flash() -> Result<(), String> {
    crate::paths::spawn_blocking(|| flush_events_to_flash_blocking(true))
        .await
        .map_err(|e| format!("flush_events_to_flash task failed: {e}"))?
}

/// Schedule a rate-limited UBIFS event flush on `Severity::Critical` or OTA events
/// without ever running synchronous UBIFS `fsync` on an async Tokio worker thread.
pub(crate) fn schedule_critical_events_flash(force: bool) {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    if !force {
        let now_m = mono_ms().max(1);
        let prev = OBS.last_events_critical_flush_mono_ms.load(Ordering::Acquire);
        if prev != 0 && now_m.saturating_sub(prev) < EVENTS_CRITICAL_FLASH_MIN_INTERVAL_SECS * 1000 {
            return;
        }
        if OBS
            .last_events_critical_flush_mono_ms
            .compare_exchange(prev, now_m, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
    }
    std::mem::drop(crate::paths::spawn_blocking(move || {
        let _ = flush_events_to_flash_blocking(force);
    }));
}

/// Immediate flush to flash (SIGTERM / reboot / tests).
/// Skips NAND writes for `/etc/cellcore/obs_state.json` when unchanged (`!state_dirty`).
pub fn flush_now(clean_shutdown: bool) {
    flush_impl(true, clean_shutdown, mono_ms());
}

/// Periodic flush:
/// - `events.json`: live updates go to `/tmp/cellcore/events.json` (tmpfs, zero NAND wear);
///   UBIFS `/etc/cellcore/events.json` is written only on clean shutdown, OTA upgrade, or
///   rate-limited `Severity::Critical` transitions.
/// - `obs_state.json`: flushes immediately/hourly when `state_dirty` (failover episode, OTA,
///   cycle rollover, boot_reason, shutdown), otherwise coalesced to every 6 h when `>= 512 MiB`
///   delta (or `>= 24 h` elapsed), eliminating routine UBIFS NAND wear.
pub fn flush_periodic() {
    flush_impl(false, false, mono_ms());
}

fn flush_impl(force: bool, clean_shutdown: bool, now_mono_ms: u64) {
    if force || clean_shutdown {
        let snapshot = lock(&OBS.events).take_flush_snapshot(true, true);
        if let Some(stored) = snapshot {
            let _ = save_json_compact_tmpfs(EVENTS_TMP_PATH, &stored, 0o600);
            if save_json_compact_atomic(EVENTS_PATH, &stored, 0o600).is_ok() {
                OBS.last_events_flush_mono_ms
                    .store(now_mono_ms, Ordering::Release);
            }
        }
    } else {
        flush_events_to_tmp_blocking();
    }
    let maybe_state = {
        let mut p = lock(&OBS.persisted);
        if clean_shutdown && !p.clean_shutdown {
            p.clean_shutdown = true;
            OBS.mark_state_dirty();
        }
        let cur_ep = lock(&OBS.failover).episode.clone();
        if p.episode != cur_ep {
            p.episode = cur_ep;
            OBS.mark_state_dirty();
        }
        let mut last = lock(&OBS.last_flushed);
        let changed = last.as_ref() != Some(&*p);
        let flagged = OBS.state_dirty.load(Ordering::Relaxed);
        if !changed && !flagged {
            None
        } else {
            let byte_delta = match last.as_ref() {
                Some(prev) => p
                    .lifetime_rx
                    .saturating_add(p.lifetime_tx)
                    .saturating_sub(prev.lifetime_rx.saturating_add(prev.lifetime_tx)),
                None => OBS_FLUSH_MIN_BYTES,
            };
            let last_ms = OBS.last_state_flush_mono_ms.load(Ordering::Acquire);
            let elapsed_secs = if last_ms == 0 {
                OBS_FLUSH_MAX_INTERVAL_SECS
            } else {
                now_mono_ms.saturating_sub(last_ms) / 1000
            };
            let should_write = force
                || clean_shutdown
                || flagged
                || (elapsed_secs >= OBS_PERIODIC_FLUSH_SECS && byte_delta >= OBS_FLUSH_MIN_BYTES)
                || elapsed_secs >= OBS_FLUSH_MAX_INTERVAL_SECS;
            if should_write {
                OBS.take_state_dirty();
                let cloned = p.clone();
                *last = Some(cloned.clone());
                Some(cloned)
            } else {
                None
            }
        }
    };
    if let Some(p) = maybe_state
        && save_json_compact_atomic(OBS_STATE_PATH, &p, 0o600).is_ok()
    {
        OBS.last_state_flush_mono_ms
            .store(now_mono_ms, Ordering::Release);
    }
}

/// Record why the coming reboot happens; the reboot paths flush right after
/// (`telemetry::flush_persistent_state`), and the next start reports it.
pub fn set_boot_reason(reason: &str) {
    lock(&OBS.persisted).pending_boot_reason = Some(reason.to_string());
    OBS.mark_state_dirty();
}

#[allow(dead_code)]
pub fn save_config() -> Result<(), String> {
    let cfg = lock(&OBS.config).clone();
    save_json_atomic(OBS_CONFIG_PATH, &cfg, 0o600)
}

pub async fn save_config_async() -> Result<(), String> {
    let cfg = lock(&OBS.config).clone();
    save_json_atomic_async(OBS_CONFIG_PATH, cfg, 0o600).await
}

async fn run_obs_loop(state: AppState) {
    let mut last_flush_ms = mono_ms();
    let mut last_broadcast_ms = last_flush_ms;
    let mut last_usage_ms = last_flush_ms;
    let mut last_minute_ms = last_flush_ms;
    let mut last_sms_ms = 0u64;
    let mut usage_probe = usage_cycle::DeltaProbe::default();
    let mut prev_transit_total: Option<u64> = None;
    let mut last_transit_bps: u64 = 0;
    loop {
        let sleep_dur = if state.ws_tx.receiver_count() > 0
            || failover::is_active()
            || crate::speedtest::is_self_traffic_active()
            || last_transit_bps > 0
        {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(5)
        };
        tokio::time::sleep(sleep_dur).await;
        let now = now_secs();
        let now_m = mono_ms();

        // Carrier WAN byte deltas (SIM billing) + forwarded transit failover state machine
        let (iface, rx, tx, transit_bps, transit_pps, transit_total) = {
            let tr = state.traffic.read().await;
            let p = tr.interfaces.iter().find(|i| i.name == tr.primary_iface);
            let (name, rx_b, tx_b) = match p {
                Some(p) => (p.name.clone(), p.rx.bytes_total, p.tx.bytes_total),
                None => (String::new(), 0, 0),
            };
            (name, rx_b, tx_b, tr.transit_bps, tr.transit_pps, tr.transit_bytes_total)
        };
        last_transit_bps = transit_bps;
        let (drx, dtx) = if iface.is_empty() { (0, 0) } else { usage_probe.observe(&iface, rx, tx) };
        let d_transit = prev_transit_total
            .map(|prev| transit_total.wrapping_sub(prev))
            .unwrap_or(0);
        prev_transit_total = Some(transit_total);
        let st_active = crate::speedtest::is_self_traffic_active();
        failover::on_tick_with_activity(now, transit_bps, transit_pps, d_transit, st_active);
        usage_cycle::on_bytes(drx, dtx, failover::is_active() || st_active);

        if now_m.saturating_sub(last_broadcast_ms) >= 15_000 {
            last_broadcast_ms = now_m;
            failover::broadcast_status();
        }
        if now_m.saturating_sub(last_usage_ms) >= 30_000 {
            last_usage_ms = now_m;
            let (today, secs) = usage_cycle::local_now();
            let (cycle, used, quota_bytes, monthly_seed) = {
                let u = state.data_usage.read().await;
                let cycle = usage_cycle::cycle_bounds(today, u.billing_cycle_day);
                let (rx, tx) = usage_cycle::sum_days(&u.daily, cycle.start, today);
                let need_seed = !lock(&OBS.persisted).lifetime_seeded;
                let seed = need_seed.then(|| {
                    (
                        u.monthly.iter().map(|m| m.rx_bytes).sum(),
                        u.monthly.iter().map(|m| m.tx_bytes).sum(),
                    )
                });
                (cycle, rx.saturating_add(tx), u.quota_bytes, seed)
            };
            usage_cycle::check_alerts_scalars(today, secs, cycle, used, quota_bytes, monthly_seed, now);

            let sms_interval_secs = {
                let cfg = lock(&OBS.config);
                cfg.notify
                    .sms_forward
                    .enabled
                    .then_some(cfg.notify.sms_forward.interval_secs)
            };
            if let Some(interval_secs) = sms_interval_secs
                && (last_sms_ms == 0
                    || now_m.saturating_sub(last_sms_ms)
                        >= interval_secs.max(notify::SMS_MIN_INTERVAL_SECS) * 1000)
            {
                last_sms_ms = now_m;
                notify::sms_forward_tick(&state).await;
            }
            std::mem::drop(crate::paths::spawn_blocking(flush_events_to_tmp_blocking));
        }
        if now_m.saturating_sub(last_minute_ms) >= 60_000 {
            last_minute_ms = now_m;
            failover::check_deferred_reboot(&state, now).await;
            events::check_ota_status();
        }
        if now_m.saturating_sub(last_flush_ms) >= FLUSH_INTERVAL_SECS * 1000 {
            last_flush_ms = now_m;
            std::mem::drop(crate::paths::spawn_blocking(flush_periodic));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_reasons() {
        let mut p = PersistedObs::default();
        assert_eq!(boot_reason(&p, 50, true), "first start");
        assert!(boot_reason(&p, 50, false).contains("without a clean shutdown"));
        assert_eq!(boot_reason(&p, 5000, false), "daemon restart after a crash");
        p.clean_shutdown = true;
        assert_eq!(boot_reason(&p, 5000, false), "daemon restart");
        assert!(boot_reason(&p, 20, false).contains("after a clean shutdown"));
        p.pending_boot_reason = Some("reboot requested via IPC".into());
        assert_eq!(boot_reason(&p, 20, false), "reboot requested via IPC");
    }

    #[test]
    fn persisted_state_tolerates_old_files() {
        let p: PersistedObs = serde_json::from_str(r#"{"lifetimeRx":5}"#).unwrap();
        assert_eq!(p.lifetime_rx, 5);
        assert!(!p.clean_shutdown);
        assert!(p.episode.is_none());
    }

    static OBS_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn flush_now_skips_nand_write_when_state_not_dirty() {
        let _guard = OBS_TEST_LOCK.lock().await;
        let env = crate::paths::TestSandbox::new("obs-dirty-flush");
        env.write("/etc/cellcore/.keep", "");
        let state_file = env.root.join("etc/cellcore/obs_state.json");

        {
            let mut p = lock(&OBS.persisted);
            *p = PersistedObs::default();
            p.lifetime_rx = 42;
            *lock(&OBS.last_flushed) = None;
            OBS.mark_state_dirty();
        }
        flush_now(false);
        assert!(state_file.exists(), "first dirty flush must write obs_state.json");

        // Remove file without mutating state: an idle hourly flush must NOT rewrite NAND.
        std::fs::remove_file(&state_file).unwrap();
        flush_now(false);
        assert!(!state_file.exists(), "unchanged state must not write obs_state.json");

        // Marking state dirty via set_boot_reason writes again.
        set_boot_reason("manual reboot");
        flush_now(false);
        assert!(state_file.exists(), "dirty state must write obs_state.json");
    }

    #[test]
    fn events_info_waits_6h_while_warning_flushes_on_periodic_tick() {
        let mut store = events::EventStore::default();
        store.push(
            EventKind::CaChange,
            Severity::Info,
            "CA changed".into(),
            serde_json::json!({}),
            100,
        );
        // Routine Info event does NOT flush before 6h window.
        assert!(store.take_flush_snapshot(false, false).is_none());
        // After 6h window (`allow_info_flush = true`), it flushes.
        assert!(store.take_flush_snapshot(false, true).is_some());
        assert!(store.take_flush_snapshot(false, true).is_none());

        // Warning/Critical event flushes immediately on periodic tick even before 6h.
        store.push(
            EventKind::ThermalThrottle,
            Severity::Warning,
            "Thermal throttle".into(),
            serde_json::json!({}),
            200,
        );
        assert!(store.take_flush_snapshot(false, false).is_some());
    }

    #[test]
    fn tiered_events_prefers_tmpfs_and_falls_back_to_flash() {
        let env = crate::paths::TestSandbox::new("obs-tiered-load");
        let flash = events::StoredEvents {
            next_id: 2,
            events: vec![events::Event {
                id: 1,
                ts: 100,
                kind: EventKind::DaemonStart,
                severity: Severity::Info,
                title: "from flash".into(),
                detail: serde_json::json!({}),
            }],
        };
        env.write(EVENTS_PATH, serde_json::to_vec(&flash).unwrap());
        let loaded = load_events_tiered();
        assert_eq!(loaded.events.len(), 1);
        assert_eq!(loaded.events[0].title, "from flash");

        let tmp = events::StoredEvents {
            next_id: 3,
            events: vec![events::Event {
                id: 2,
                ts: 200,
                kind: EventKind::Handover,
                severity: Severity::Info,
                title: "from tmpfs".into(),
                detail: serde_json::json!({}),
            }],
        };
        env.write(EVENTS_TMP_PATH, serde_json::to_vec(&tmp).unwrap());
        let loaded = load_events_tiered();
        assert_eq!(loaded.events.len(), 1);
        assert_eq!(loaded.events[0].title, "from tmpfs");
    }

    #[tokio::test]
    async fn periodic_writes_tmpfs_only_and_flush_events_to_flash_persists_ubifs() {
        let _guard = OBS_TEST_LOCK.lock().await;
        let env = crate::paths::TestSandbox::new("obs-tiered-flush");
        let sbx_env = env.env();
        let tmp_file = env.root.join("tmp/cellcore/events.json");
        let flash_file = env.root.join("etc/cellcore/events.json");

        crate::paths::TEST_ENV
            .scope(sbx_env, async {
                {
                    let mut ev = lock(&OBS.events);
                    *ev = events::EventStore::default();
                    ev.push(
                        EventKind::CaChange,
                        Severity::Info,
                        "routine ca".into(),
                        serde_json::json!({}),
                        300,
                    );
                }
                crate::paths::spawn_blocking(flush_periodic).await.unwrap();
                assert!(tmp_file.exists(), "periodic flush must update tmpfs events.json");
                assert!(!flash_file.exists(), "periodic flush must not touch UBIFS events.json");

                // Re-mark dirty in case a parallel test's critical emit flushed the global OBS singleton.
                {
                    let mut ev = lock(&OBS.events);
                    ev.push(
                        EventKind::CaChange,
                        Severity::Info,
                        "routine ca flush".into(),
                        serde_json::json!({}),
                        301,
                    );
                }
                flush_events_to_flash().await.unwrap();
                assert!(flash_file.exists(), "explicit flash flush must write UBIFS events.json");
            })
            .await;
    }
}
