use std::{
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    parsers::{ServingCellInfo, clean_at_lines, parse_neighbor_cells, parse_ssb_beam_id},
    smd::Priority,
    state::{
        AlertLogEntry, AppState, CellLockBypassReason, format_now_hms, save_json_compact_tmpfs,
    },
};

use super::*;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct PersistedCellLockBypass {
    bypassed: bool,
    reason: u8,
    ts: u64,
    #[serde(default)]
    nr_arfcn: Vec<String>,
}

static BYPASSED_NR_ARFCN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn set_bypassed_nr_arfcn(list: Vec<String>) {
    *BYPASSED_NR_ARFCN.lock().unwrap_or_else(|e| e.into_inner()) = list;
}

fn get_bypassed_nr_arfcn() -> Vec<String> {
    BYPASSED_NR_ARFCN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Active `nr_arfcn` frequency lock list, checking any temporarily bypassed
/// snapshot first so dead-man's-switch re-probing remembers `nr_arfcn`-only locks.
async fn effective_nr_arfcn_lock(state: &AppState) -> Vec<String> {
    let bypassed = get_bypassed_nr_arfcn();
    if !bypassed.is_empty() {
        return bypassed;
    }
    crate::radio_tuning::cached_nr_arfcn_lock(state).await
}

/// Extract numeric NR-ARFCN values from canonical `"<arfcn>:<scs>"` or `"<arfcn>"` entries.
pub(crate) fn parse_nr_arfcn_numbers(entries: &[String]) -> Vec<i64> {
    entries
        .iter()
        .filter_map(|s| s.split(':').next()?.trim().parse::<i64>().ok())
        .filter(|&v| v > 0)
        .collect()
}

/// True when the modem is registered on a cell whose primary or NSA NR5G ARFCN matches `nr_arfcn`.
pub(crate) fn serving_matches_nr_arfcn(serving: &ServingCellInfo, nr_arfcn: &[String]) -> bool {
    if !is_modem_registered(Some(serving)) || nr_arfcn.is_empty() {
        return false;
    }
    let targets = parse_nr_arfcn_numbers(nr_arfcn);
    serving.arfcn.is_some_and(|a| targets.contains(&a))
        || serving.nsa_nr5g_arfcn.is_some_and(|a| targets.contains(&a))
}

/// Load persisted cell-lock bypass state from tmpfs (`/tmp/cellcore/cell_lock_bypassed.json`).
pub fn load_initial_cell_lock_bypass() -> (bool, CellLockBypassReason) {
    let p = crate::paths::p(CELL_LOCK_BYPASS_TMP_PATH);
    if let Ok(raw) = fs::read_to_string(&p)
        && let Ok(rec) = serde_json::from_str::<PersistedCellLockBypass>(&raw)
        && rec.bypassed
    {
        if !rec.nr_arfcn.is_empty() {
            set_bypassed_nr_arfcn(rec.nr_arfcn);
        }
        return (true, CellLockBypassReason::from_u8(rec.reason));
    }
    (false, CellLockBypassReason::None)
}

pub(super) fn persist_cell_lock_bypass_state(bypassed: bool, reason: CellLockBypassReason) {
    if bypassed {
        let rec = PersistedCellLockBypass {
            bypassed: true,
            reason: reason.to_u8(),
            ts: now_secs(),
            nr_arfcn: get_bypassed_nr_arfcn(),
        };
        let _ = save_json_compact_tmpfs(CELL_LOCK_BYPASS_TMP_PATH, &rec, 0o600);
    } else {
        set_bypassed_nr_arfcn(Vec::new());
        let _ = fs::remove_file(crate::paths::p(CELL_LOCK_BYPASS_TMP_PATH));
    }
}

pub(crate) fn clear_cell_lock_bypass_state(state: &AppState) {
    state.cell_lock_bypassed.store(false, Ordering::Release);
    state
        .cell_lock_bypass_reason
        .store(CellLockBypassReason::None.to_u8(), Ordering::Release);
    persist_cell_lock_bypass_state(false, CellLockBypassReason::None);
}

/// Record that a saved lock is missing on the modem: the same state as a
/// temporary bypass (nothing to clear on the modem, it is already unlocked),
/// so the dead-man's re-probe restores it once the target cell is visible.
pub(super) async fn mark_cell_lock_lost(state: &AppState) {
    state.cell_lock_bypassed.store(true, Ordering::Release);
    state
        .cell_lock_bypass_reason
        .store(CellLockBypassReason::Lost.to_u8(), Ordering::Release);
    persist_cell_lock_bypass_state(true, CellLockBypassReason::Lost);
    let msg = "The modem no longer holds the saved cell lock (cleared while the daemon was not running); it will be restored once the target cell is visible";
    state.push_daemon_log(msg);
    push_alert(state, "cell_lock_deadman", msg).await;
    crate::obs::emit(
        crate::obs::EventKind::CellLockBypassed,
        crate::obs::Severity::Warning,
        "Saved cell lock missing on the modem",
        serde_json::json!({ "bypassed": true, "reason": msg, "kind": CellLockBypassReason::Lost.as_str() }),
    );
}

pub(super) struct RecoveryGuard(Arc<AtomicBool>);

impl RecoveryGuard {
    pub(super) fn acquire(flag: &Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self(Arc::clone(flag))
    }
}

impl Drop for RecoveryGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}


#[derive(Debug, Default)]
pub(crate) struct CellLockDeadmanTracker {
    pub unregistered_since: Option<Instant>,
    pub bypassed_since: Option<Instant>,
    pub last_reprobe: Option<Instant>,
    pub reprobe_stage: u8,
    pub trial_relock_inflight: Arc<AtomicBool>,
    /// Whether the modem was checked for the saved lock since the daemon
    /// started (see [`check_saved_cell_lock_present`]).
    pub startup_checked: bool,
    pub startup_attempts: u8,
    /// Re-probe on the next tick instead of after the backoff.
    pub reprobe_now: bool,
}

impl CellLockDeadmanTracker {
    /// Back to the idle state; the once-per-start lock check stays done.
    pub(super) fn reset(&mut self) {
        let startup_checked = self.startup_checked;
        *self = Self::default();
        self.startup_checked = startup_checked;
    }
}

/// How many ticks the startup check may find the modem unreadable before
/// it gives up (it never guesses).
pub(super) const STARTUP_LOCK_CHECK_ATTEMPTS: u8 = 10;

/// Whether the modem still holds every saved persistent cell lock.
/// `Some(false)`: a saved persistent lock reads as unlocked. `None`: the
/// modem did not give a readable answer (not answering yet, an error such as
/// `+CME ERROR: 906`, or no `+QNWLOCK:` line), so nothing is concluded.
pub(super) async fn check_saved_cell_lock_present(state: &AppState, cfg: &crate::state::DaemonSettings) -> Option<bool> {
    if state.modem.read().await.answering != Some(true) {
        return None;
    }
    let mut keys = Vec::new();
    if !cfg.cell_lock_nr5g.is_empty() && cfg.cell_lock_nr5g_persist {
        keys.push("common/5g");
    }
    if !cfg.cell_lock_lte.is_empty() && cfg.cell_lock_lte_persist {
        keys.push("common/4g");
    }
    for key in keys {
        let r = state
            .smd
            .exec(format!("AT+QNWLOCK=\"{key}\""), Priority::Background, Duration::from_secs(5))
            .await
            .ok()
            .filter(|r| r.ok)?;
        let has_line = r.body.lines().any(|l| {
            l.trim().get(..9).is_some_and(|p| p.eq_ignore_ascii_case("+QNWLOCK:")) && l.contains(key)
        });
        if !has_line {
            return None;
        }
        if crate::handlers::qnwlock_is_unlocked(&r.body, key) {
            return Some(false);
        }
    }
    Some(true)
}

impl CellLockDeadmanTracker {
    pub fn reprobe_backoff(stage: u8) -> Duration {
        match stage {
            0 => Duration::from_secs(15 * 60),
            1 => Duration::from_secs(30 * 60),
            _ => Duration::from_secs(60 * 60),
        }
    }
}

pub fn is_modem_registered(serving: Option<&ServingCellInfo>) -> bool {
    let Some(s) = serving else {
        return false;
    };
    let st = s.state.trim().to_ascii_uppercase();
    !st.is_empty()
        && !matches!(st.as_str(), "SEARCH" | "LIMSRV" | "DISCONNECTED" | "UNKNOWN")
        && !s.rat.trim().is_empty()
}

pub type CellLockTarget = (i32, Option<i64>);

pub fn target_cell_lock_params(
    cfg: &crate::state::DaemonSettings,
) -> (Option<CellLockTarget>, Option<CellLockTarget>) {
    let nr_parts: Vec<&str> = cfg
        .cell_lock_nr5g
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let nr = nr_parts.first().and_then(|s| s.parse::<i32>().ok()).map(|pci| {
        let arfcn = nr_parts.get(1).and_then(|s| s.parse::<i64>().ok());
        (pci, arfcn)
    });
    let lte_parts: Vec<&str> = cfg
        .cell_lock_lte
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let lte = if lte_parts.len() >= 3 {
        lte_parts[2].parse::<i32>().ok().map(|pci| {
            let earfcn = lte_parts[1].parse::<i64>().ok();
            (pci, earfcn)
        })
    } else {
        lte_parts
            .first()
            .and_then(|s| s.parse::<i32>().ok())
            .map(|pci| (pci, None))
    };
    (nr, lte)
}

pub fn target_cell_lock_pcis(cfg: &crate::state::DaemonSettings) -> (Option<i32>, Option<i32>) {
    let (nr, lte) = target_cell_lock_params(cfg);
    (nr.map(|(p, _)| p), lte.map(|(p, _)| p))
}

pub fn serving_matches_cell_lock(
    serving: &ServingCellInfo,
    cfg: &crate::state::DaemonSettings,
    require_arfcn: bool,
) -> bool {
    if !is_modem_registered(Some(serving)) {
        return false;
    }
    let Some(got_pci) = serving.pci else {
        return false;
    };
    let (nr, lte) = target_cell_lock_params(cfg);
    let matches_pair = |target: Option<(i32, Option<i64>)>| -> bool {
        let Some((want_pci, want_arfcn)) = target else {
            return false;
        };
        if got_pci != want_pci {
            return false;
        }
        match (want_arfcn, serving.arfcn) {
            (Some(wa), Some(ga)) => wa == ga,
            (Some(_), None) => !require_arfcn,
            (None, _) => true,
        }
    };
    matches_pair(nr) || matches_pair(lte)
}

pub fn is_within_cell_lock_schedule(cfg: &crate::state::DaemonSettings, now_min: u16) -> bool {
    if !cfg.cell_lock_sched_enabled {
        return true;
    }
    match (
        crate::profiles::parse_hhmm(&cfg.cell_lock_start_time),
        crate::profiles::parse_hhmm(&cfg.cell_lock_end_time),
    ) {
        (Some(start), Some(end)) => {
            if start <= end {
                now_min >= start && now_min < end
            } else {
                now_min >= start || now_min < end
            }
        }
        _ => false,
    }
}

pub(super) async fn sim_ready_for_deadman(state: &AppState) -> bool {
    match state
        .smd
        .exec("AT+CPIN?", Priority::Background, Duration::from_secs(3))
        .await
    {
        Ok(r) if !r.ok => false,
        Ok(r) => {
            let up = r.body.to_ascii_uppercase();
            if up.contains("+CPIN:") {
                up.contains("READY")
            } else {
                true
            }
        }
        Err(_) => false,
    }
}

pub(super) async fn push_alert(state: &AppState, kind: &str, message: impl Into<String>) {
    let msg = message.into();
    let mut alerts = state.alerts.write().await;
    if alerts.len() >= 20 {
        alerts.pop_back();
    }
    alerts.push_front(AlertLogEntry {
        r#type: kind.into(),
        message: msg,
        timestamp: format_now_hms(),
    });
}

pub(crate) async fn bypass_cell_lock_temporarily(
    state: &AppState,
    reason: &str,
    bypass_kind: CellLockBypassReason,
) -> bool {
    let _rec_guard = RecoveryGuard::acquire(&state.recovery_in_progress);
    let (has_nr, has_lte) = {
        let cfg = state.settings.read().await;
        (!cfg.cell_lock_nr5g.is_empty(), !cfg.cell_lock_lte.is_empty())
    };
    let mut nr_arfcn = effective_nr_arfcn_lock(state).await;
    if nr_arfcn.is_empty()
        && let Some(live) = crate::radio_tuning::read_live_nr_arfcn_lock(state).await
    {
        nr_arfcn = live;
    }
    let has_nr_arfcn = !nr_arfcn.is_empty();
    let _guard = crate::radio::lock_bounded(state, Duration::from_secs(6)).await;
    let _inv = crate::handlers::ReadCacheInvalidateGuard(state);
    let cmds = vec![
        ("AT+QNWLOCK=\"common/5g\",0".into(), Duration::from_secs(5)),
        ("AT+QNWLOCK=\"common/4g\",0".into(), Duration::from_secs(5)),
        ("AT+QNWCFG=\"nr5g_earfcn_lock\",0".into(), Duration::from_secs(4)),
        ("AT+QNWLOCK=\"save_ctrl\",0,0".into(), Duration::from_secs(4)),
    ];
    let verified_ok = match state.smd.exec_batch(cmds, Priority::Emergency).await {
        Ok(res) => {
            let nr_ok = res.first().and_then(|r| r.as_ref().ok()).is_some_and(|r| r.ok);
            let lte_ok = res.get(1).and_then(|r| r.as_ref().ok()).is_some_and(|r| r.ok);
            let earfcn_ok = res.get(2).and_then(|r| r.as_ref().ok()).is_some_and(|r| r.ok);
            match (has_nr, has_lte, has_nr_arfcn) {
                (true, true, _) => nr_ok && lte_ok,
                (true, false, _) => nr_ok,
                (false, true, _) => lte_ok,
                (false, false, true) => earfcn_ok,
                (false, false, false) => nr_ok || lte_ok || earfcn_ok,
            }
        }
        Err(_) => false,
    };
    if !verified_ok {
        state.push_daemon_log(format!(
            "Cell-lock bypass AT clear failed ({reason}); leaving bypass state unchanged"
        ));
        return false;
    }
    if has_nr_arfcn {
        set_bypassed_nr_arfcn(nr_arfcn);
        crate::radio_tuning::set_cached_nr_arfcn_lock(Vec::new());
    }
    state.cell_lock_bypassed.store(true, Ordering::Release);
    state
        .cell_lock_bypass_reason
        .store(bypass_kind.to_u8(), Ordering::Release);
    persist_cell_lock_bypass_state(true, bypass_kind);
    state.push_daemon_log(reason);
    push_alert(state, "cell_lock_deadman", reason).await;
    crate::obs::emit(
        crate::obs::EventKind::CellLockBypassed,
        crate::obs::Severity::Warning,
        "Cell lock temporarily bypassed (dead-man's-switch)",
        serde_json::json!({ "bypassed": true, "reason": reason }),
    );
    true
}

pub(crate) async fn restore_cell_lock_from_settings(
    state: &AppState,
    cfg: &crate::state::DaemonSettings,
) {
    let _rec_guard = RecoveryGuard::acquire(&state.recovery_in_progress);
    let _inv = crate::handlers::ReadCacheInvalidateGuard(state);
    if !cfg.cell_lock_nr5g.is_empty() {
        let cmd = format!("AT+QNWLOCK=\"common/5g\",{}", cfg.cell_lock_nr5g);
        let _ = state.smd.exec(cmd, Priority::Background, Duration::from_secs(6)).await;
    }
    if !cfg.cell_lock_lte.is_empty() {
        let cmd = format!("AT+QNWLOCK=\"common/4g\",{}", cfg.cell_lock_lte);
        let _ = state.smd.exec(cmd, Priority::Background, Duration::from_secs(6)).await;
    }
    let nr_arfcn = effective_nr_arfcn_lock(state).await;
    if !nr_arfcn.is_empty() {
        let _ = crate::radio_tuning::write_nr_arfcn_lock(state, &nr_arfcn, Priority::Background).await;
    }
    let save_cmd = format!(
        "AT+QNWLOCK=\"save_ctrl\",{},{}",
        if cfg.cell_lock_lte_persist { 1 } else { 0 },
        if cfg.cell_lock_nr5g_persist { 1 } else { 0 }
    );
    let _ = state
        .smd
        .exec(save_cmd, Priority::Background, Duration::from_secs(5))
        .await;
    clear_cell_lock_bypass_state(state);
    let msg = "Cell-lock dead-man's-switch restored configured cell lock after target cell re-appeared";
    state.push_daemon_log(msg);
    push_alert(state, "cell_lock_deadman", msg).await;
    crate::obs::emit(
        crate::obs::EventKind::CellLockBypassed,
        crate::obs::Severity::Info,
        "Configured cell lock restored",
        serde_json::json!({ "bypassed": false, "reason": msg }),
    );
}

pub(super) async fn run_trial_cell_lock_restore(
    state: AppState,
    cfg: crate::state::DaemonSettings,
    trial_attach_wait: Duration,
) -> bool {
    let _rec_guard = RecoveryGuard::acquire(&state.recovery_in_progress);
    let nr_arfcn = effective_nr_arfcn_lock(&state).await;
    {
        let _guard = crate::radio::lock_bounded(&state, Duration::from_secs(6)).await;
        // Once here (the attach wait below can take 25 s) and once at the end.
        let _inv = crate::handlers::ReadCacheInvalidateGuard(&state);
        if !cfg.cell_lock_nr5g.is_empty() {
            let _ = state
                .smd
                .exec(
                    format!("AT+QNWLOCK=\"common/5g\",{}", cfg.cell_lock_nr5g),
                    Priority::Background,
                    Duration::from_secs(6),
                )
                .await;
        }
        if !cfg.cell_lock_lte.is_empty() {
            let _ = state
                .smd
                .exec(
                    format!("AT+QNWLOCK=\"common/4g\",{}", cfg.cell_lock_lte),
                    Priority::Background,
                    Duration::from_secs(6),
                )
                .await;
        }
        if !nr_arfcn.is_empty() {
            let _ = crate::radio_tuning::write_nr_arfcn_lock(&state, &nr_arfcn, Priority::Background).await;
        }
    }
    if !trial_attach_wait.is_zero() {
        tokio::time::sleep(trial_attach_wait).await;
    }
    let matched = state
        .smd
        .exec("AT+QENG=\"servingcell\"", Priority::Background, Duration::from_secs(4))
        .await
        .ok()
        .and_then(|r| parse_serving_cell(&r.body, &[]))
        .is_some_and(|s| {
            serving_matches_cell_lock(&s, &cfg, true)
                || (cfg.cell_lock_nr5g.is_empty()
                    && cfg.cell_lock_lte.is_empty()
                    && serving_matches_nr_arfcn(&s, &nr_arfcn))
        });
    let _guard = crate::radio::lock_bounded(&state, Duration::from_secs(6)).await;
    let _inv = crate::handlers::ReadCacheInvalidateGuard(&state);
    if matched {
        let save_cmd = format!(
            "AT+QNWLOCK=\"save_ctrl\",{},{}",
            if cfg.cell_lock_lte_persist { 1 } else { 0 },
            if cfg.cell_lock_nr5g_persist { 1 } else { 0 }
        );
        let _ = state
            .smd
            .exec(save_cmd, Priority::Background, Duration::from_secs(5))
            .await;
        clear_cell_lock_bypass_state(&state);
        let msg = "Cell-lock 60m trial re-probe attached to target PCI/ARFCN; restored cell lock";
        state.push_daemon_log(msg);
        push_alert(&state, "cell_lock_deadman", msg).await;
        crate::obs::emit(
            crate::obs::EventKind::CellLockBypassed,
            crate::obs::Severity::Info,
            "Configured cell lock restored",
            serde_json::json!({ "bypassed": false, "reason": msg }),
        );
        true
    } else {
        let clear_cmds = vec![
            ("AT+QNWLOCK=\"common/5g\",0".into(), Duration::from_secs(5)),
            ("AT+QNWLOCK=\"common/4g\",0".into(), Duration::from_secs(5)),
            ("AT+QNWCFG=\"nr5g_earfcn_lock\",0".into(), Duration::from_secs(4)),
            ("AT+QNWLOCK=\"save_ctrl\",0,0".into(), Duration::from_secs(4)),
        ];
        let _ = state.smd.exec_batch(clear_cmds, Priority::Emergency).await;
        state.push_daemon_log(
            "Cell-lock 60m trial re-probe did not attach to target PCI/ARFCN; keeping bypass active",
        );
        false
    }
}

pub(super) fn ssb_response_matches_pci(body: &str, want_pci: i32) -> bool {
    for line in clean_at_lines(body) {
        if !line.to_ascii_lowercase().contains("ssb_beam_id") {
            continue;
        }
        for tok in line.split([',', ':', '"', ' ']) {
            if tok.trim().parse::<i32>().ok() == Some(want_pci) {
                return true;
            }
        }
    }
    false
}

pub(crate) async fn tick_cell_lock_deadman(
    state: &AppState,
    tracker: &mut CellLockDeadmanTracker,
    now: Instant,
    trial_attach_wait: Duration,
) {
    let cfg = state.settings.read().await.clone();
    let nr_arfcn = effective_nr_arfcn_lock(state).await;
    let has_lock = crate::radio_tuning::has_cell_locks(&cfg, &nr_arfcn);
    if !has_lock {
        tracker.reset();
        if state.cell_lock_bypassed.load(Ordering::Acquire) {
            clear_cell_lock_bypass_state(state);
        }
        return;
    }

    let (cfun, serving) = {
        let m = state.modem.read().await;
        (m.identity.cfun, m.serving.clone())
    };

    // Once after the daemon starts: a saved persistent lock the modem no
    // longer holds is treated as bypassed, so the re-probe below puts it
    // back. A bypass record lives in tmpfs, so a reboot during a bypass used
    // to leave the lock off for good (seen on the production modem, 3.0.1).
    // A lock schedule decides on its own when the lock is on.
    if !tracker.startup_checked {
        if state.cell_lock_bypassed.load(Ordering::Acquire) || cfg.cell_lock_sched_enabled {
            tracker.startup_checked = true;
        } else {
            match check_saved_cell_lock_present(state, &cfg).await {
                Some(true) => tracker.startup_checked = true,
                Some(false) => {
                    tracker.startup_checked = true;
                    mark_cell_lock_lost(state).await;
                    tracker.unregistered_since = None;
                    tracker.bypassed_since = Some(now);
                    tracker.last_reprobe = None;
                    tracker.reprobe_stage = 0;
                    tracker.reprobe_now = true;
                    return;
                }
                None => {
                    tracker.startup_attempts = tracker.startup_attempts.saturating_add(1);
                    if tracker.startup_attempts >= STARTUP_LOCK_CHECK_ATTEMPTS {
                        tracker.startup_checked = true;
                    }
                }
            }
        }
    }

    if !state.cell_lock_bypassed.load(Ordering::Acquire) {
        tracker.bypassed_since = None;
        tracker.last_reprobe = None;
        tracker.reprobe_stage = 0;
        if !cfg.cell_lock_deadman_enabled || cfun != 1 || is_modem_registered(serving.as_ref()) {
            tracker.unregistered_since = None;
            return;
        }
        if cfg.cell_lock_sched_enabled {
            let now_min = (crate::obs::usage_cycle::local_now().1 / 60) as u16;
            if !is_within_cell_lock_schedule(&cfg, now_min) {
                tracker.unregistered_since = None;
                return;
            }
        }
        let since = *tracker.unregistered_since.get_or_insert(now);
        if now.saturating_duration_since(since)
            >= Duration::from_secs(cfg.cell_lock_deadman_secs.max(1))
        {
            if !sim_ready_for_deadman(state).await {
                tracker.unregistered_since = None;
                state.push_daemon_log(
                    "Cell-lock dead-man's-switch skipped: SIM absent or PIN-locked",
                );
                return;
            }
            if bypass_cell_lock_temporarily(
                state,
                "Cell-lock dead-man's-switch temporarily cleared live lock after prolonged loss of registration",
                CellLockBypassReason::Deadman,
            )
            .await
            {
                tracker.unregistered_since = None;
                tracker.bypassed_since = Some(now);
                tracker.last_reprobe = Some(now);
                tracker.reprobe_stage = 0;
            }
        }
        return;
    }

    // Currently bypassed:
    tracker.unregistered_since = None;
    let bypass_reason =
        CellLockBypassReason::from_u8(state.cell_lock_bypass_reason.load(Ordering::Acquire));
    if !cfg.cell_lock_deadman_enabled {
        // Never undo an active LinkWatch Stage 3 bypass just because deadman is disabled.
        if bypass_reason == CellLockBypassReason::LinkWatch {
            return;
        }
        let _guard = crate::radio::lock_bounded(state, Duration::from_secs(6)).await;
        restore_cell_lock_from_settings(state, &cfg).await;
        tracker.reset();
        return;
    }
    if crate::obs::failover::is_active() || tracker.trial_relock_inflight.load(Ordering::Acquire) {
        return;
    }

    let wait_dur = CellLockDeadmanTracker::reprobe_backoff(tracker.reprobe_stage);
    let anchor = tracker
        .last_reprobe
        .unwrap_or_else(|| *tracker.bypassed_since.get_or_insert(now));
    if !tracker.reprobe_now && now.saturating_duration_since(anchor) < wait_dur {
        return;
    }
    tracker.reprobe_now = false;
    tracker.last_reprobe = Some(now);

    let (want_nr_pci, want_lte_pci) = target_cell_lock_pcis(&cfg);
    let want_arfcns = parse_nr_arfcn_numbers(&nr_arfcn);
    let mut visible = serving.as_ref().is_some_and(|s| {
        serving_matches_cell_lock(s, &cfg, false) || serving_matches_nr_arfcn(s, &nr_arfcn)
    });

    if !visible {
        let mut probe_cmds = vec![("AT+QENG=\"neighbourcell\"".into(), Duration::from_secs(5))];
        if want_nr_pci.is_some() {
            probe_cmds.push(("AT+QNWCFG=\"ssb_beam_id\"".into(), Duration::from_secs(3)));
        }
        if let Ok(res) = state.smd.exec_batch(probe_cmds, Priority::Background).await {
            if let Some(Ok(nb)) = res.first() {
                let cells = parse_neighbor_cells(&nb.body);
                visible = cells.iter().any(|c| {
                    (c.pci.is_some() && (c.pci == want_nr_pci || c.pci == want_lte_pci))
                        || (!want_arfcns.is_empty()
                            && c.arfcn.is_some_and(|a| want_arfcns.contains(&a)))
                });
            }
            if !visible
                && let Some(np) = want_nr_pci
                && let Some(Ok(ssb)) = res.get(1)
                && ssb.ok
            {
                visible = ssb_response_matches_pci(&ssb.body, np)
                    || (parse_ssb_beam_id(&ssb.body).is_some()
                        && serving.as_ref().and_then(|s| s.pci) == Some(np));
            }
        }
    }

    if visible {
        let _guard = crate::radio::lock_bounded(state, Duration::from_secs(6)).await;
        restore_cell_lock_from_settings(state, &cfg).await;
        tracker.reset();
        return;
    }

    // On the 60m backoff stage, run the 25s trial re-lock in a spawned task so the RF loop never stalls.
    if tracker.reprobe_stage >= 2 {
        if trial_attach_wait.is_zero() {
            if run_trial_cell_lock_restore(state.clone(), cfg, Duration::ZERO).await {
                tracker.reset();
                return;
            }
        } else if tracker
            .trial_relock_inflight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let flag = Arc::clone(&tracker.trial_relock_inflight);
            let st_clone = state.clone();
            tokio::spawn(async move {
                struct InflightDrop(Arc<AtomicBool>);
                impl Drop for InflightDrop {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _drop_guard = InflightDrop(flag);
                let _ = run_trial_cell_lock_restore(st_clone, cfg, trial_attach_wait).await;
            });
        }
    }

    tracker.reprobe_stage = (tracker.reprobe_stage + 1).min(2);
}

pub const BAND_ESCAPE_UNREG_SECS: u64 = 45;
pub const BAND_ESCAPE_RESTORE_HEALTHY_SECS: u64 = 60;

#[derive(Debug, Default)]
pub struct BandLockEscapeTracker {
    pub unregistered_since: Option<Instant>,
    pub saved_mode_pref: Option<String>,
    pub saved_nr_arfcn: Vec<String>,
    pub healthy_standby_since: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BandEscapeAction {
    None,
    ProbeAndEscape,
    Restore,
}

/// True when the active radio configuration restricts fallback connectivity
/// during failover: `mode_pref == "NR5G"` only, or an NR5G band lock that
/// excludes low-band `n71`.
pub fn is_restrictive_band_or_mode(mode_pref: &str, nr5g_bands: &[String]) -> bool {
    let mode_upper = mode_pref.trim().to_ascii_uppercase();
    let nr_only = mode_upper == "NR5G";
    let missing_n71 = !nr5g_bands.is_empty() && !nr5g_bands.iter().any(|b| b.trim() == "71");
    nr_only || missing_n71
}

/// Pure failover-aware band-lock escape state machine.
pub fn evaluate_band_escape(
    tracker: &mut BandLockEscapeTracker,
    failover_active: bool,
    cfun: i32,
    registered: bool,
    now: Instant,
) -> BandEscapeAction {
    if tracker.saved_mode_pref.is_none() {
        tracker.healthy_standby_since = None;
        if !failover_active || cfun != 1 || registered {
            tracker.unregistered_since = None;
            return BandEscapeAction::None;
        }
        let since = *tracker.unregistered_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= Duration::from_secs(BAND_ESCAPE_UNREG_SECS) {
            BandEscapeAction::ProbeAndEscape
        } else {
            BandEscapeAction::None
        }
    } else {
        tracker.unregistered_since = None;
        if failover_active || cfun != 1 || !registered {
            tracker.healthy_standby_since = None;
            return BandEscapeAction::None;
        }
        let since = *tracker.healthy_standby_since.get_or_insert(now);
        if now.saturating_duration_since(since)
            >= Duration::from_secs(BAND_ESCAPE_RESTORE_HEALTHY_SECS)
        {
            BandEscapeAction::Restore
        } else {
            BandEscapeAction::None
        }
    }
}

pub(crate) async fn tick_band_lock_escape(
    state: &AppState,
    tracker: &mut BandLockEscapeTracker,
    now: Instant,
) {
    let (cfun, serving) = {
        let m = state.modem.read().await;
        (m.identity.cfun, m.serving.clone())
    };
    let action = evaluate_band_escape(
        tracker,
        crate::obs::failover::is_active(),
        cfun,
        is_modem_registered(serving.as_ref()),
        now,
    );
    match action {
        BandEscapeAction::None => {}
        BandEscapeAction::ProbeAndEscape => {
            if !sim_ready_for_deadman(state).await {
                tracker.unregistered_since = Some(now);
                return;
            }
            let _guard = crate::radio::lock_bounded(state, Duration::from_secs(6)).await;
            let cmds = vec![
                ("AT+QNWPREFCFG=\"mode_pref\"".into(), Duration::from_secs(4)),
                ("AT+QNWPREFCFG=\"nr5g_band\"".into(), Duration::from_secs(4)),
                ("AT+QNWCFG=\"nr5g_earfcn_lock\"".into(), Duration::from_secs(4)),
            ];
            let Ok(res) = state.smd.exec_batch(cmds, Priority::Emergency).await else {
                tracker.unregistered_since = Some(now);
                return;
            };
            let mode_body = res
                .first()
                .and_then(|r| r.as_ref().ok())
                .map(|r| r.body.as_str())
                .unwrap_or("");
            let nr_body = res
                .get(1)
                .and_then(|r| r.as_ref().ok())
                .map(|r| r.body.as_str())
                .unwrap_or("");
            let earfcn_body = res
                .get(2)
                .and_then(|r| r.as_ref().ok())
                .map(|r| r.body.as_str())
                .unwrap_or("");
            let mode_pref = crate::handlers::parse_mode_pref(mode_body)
                .unwrap_or_else(|| "AUTO".into());
            let nr5g_bands = crate::parsers::parse_qnw_band_list(nr_body, "nr5g_band");
            let saved_earfcn = crate::radio_tuning::parse_arfcn_list(earfcn_body, "nr5g_earfcn_lock");
            if !is_restrictive_band_or_mode(&mode_pref, &nr5g_bands) && saved_earfcn.is_empty() {
                tracker.unregistered_since = Some(now);
                return;
            }
            let _inv = crate::handlers::ReadCacheInvalidateGuard(state);
            if !saved_earfcn.is_empty() {
                let _ = crate::radio_tuning::write_nr_arfcn_lock(state, &[], Priority::Emergency).await;
            }
            let widened = if mode_pref.eq_ignore_ascii_case("AUTO") {
                true
            } else {
                state
                    .smd
                    .exec(
                        "AT+QNWPREFCFG=\"mode_pref\",AUTO",
                        Priority::Emergency,
                        Duration::from_secs(6),
                    )
                    .await
                    .is_ok_and(|r| r.ok)
            };
            if widened {
                tracker.saved_mode_pref = Some(mode_pref.clone());
                tracker.saved_nr_arfcn = saved_earfcn;
                tracker.unregistered_since = None;
                tracker.healthy_standby_since = None;
                crate::handlers::forget_radio_mode(state);
                let msg = format!(
                    "Failover band-lock escape hatch widened mode_pref from {mode_pref} to AUTO after {}s unregistered",
                    BAND_ESCAPE_UNREG_SECS
                );
                state.push_daemon_log(&msg);
                push_alert(state, "band_escape", &msg).await;
                crate::obs::emit(
                    crate::obs::EventKind::BandChange,
                    crate::obs::Severity::Warning,
                    "Failover band-lock escape hatch widened mode_pref to AUTO",
                    serde_json::json!({
                        "escaped": true,
                        "previousModePref": mode_pref,
                        "newModePref": "AUTO",
                        "nr5gBands": nr5g_bands,
                    }),
                );
            } else {
                tracker.unregistered_since = Some(now);
            }
        }
        BandEscapeAction::Restore => {
            let Some(saved) = tracker.saved_mode_pref.clone() else {
                return;
            };
            let _guard = crate::radio::lock_bounded(state, Duration::from_secs(6)).await;
            let restored = if saved.eq_ignore_ascii_case("AUTO") {
                true
            } else {
                state
                    .smd
                    .exec(
                        format!("AT+QNWPREFCFG=\"mode_pref\",{saved}"),
                        Priority::Background,
                        Duration::from_secs(6),
                    )
                    .await
                    .is_ok_and(|r| r.ok)
            };
            if restored {
                let arfcn_to_restore = std::mem::take(&mut tracker.saved_nr_arfcn);
                if !arfcn_to_restore.is_empty() {
                    let _ = crate::radio_tuning::write_nr_arfcn_lock(
                        state,
                        &arfcn_to_restore,
                        Priority::Background,
                    )
                    .await;
                }
                tracker.saved_mode_pref = None;
                tracker.healthy_standby_since = None;
                crate::handlers::forget_radio_mode(state);
                let msg = format!(
                    "Restored mode_pref to {saved} after failover ended and registration stayed healthy for {}s",
                    BAND_ESCAPE_RESTORE_HEALTHY_SECS
                );
                state.push_daemon_log(&msg);
                push_alert(state, "band_escape", &msg).await;
                crate::obs::emit(
                    crate::obs::EventKind::BandChange,
                    crate::obs::Severity::Info,
                    format!("Restored mode_pref to {saved} after failover"),
                    serde_json::json!({
                        "escaped": false,
                        "restoredModePref": saved,
                    }),
                );
            } else {
                tracker.healthy_standby_since = Some(now);
            }
        }
    }
}

#[cfg(test)]
mod nr_arfcn_tests {
    use super::*;

    #[test]
    fn parses_and_matches_nr_arfcn_only_locks() {
        let locks = vec!["521310:30".to_string(), "632628:30".to_string()];
        assert_eq!(parse_nr_arfcn_numbers(&locks), vec![521_310, 632_628]);

        let mut serving = ServingCellInfo {
            state: "NOCONN".into(),
            rat: "NR5G-SA".into(),
            band: "n41".into(),
            arfcn: Some(521_310),
            ..Default::default()
        };
        assert!(serving_matches_nr_arfcn(&serving, &locks));

        serving.arfcn = Some(123_456);
        assert!(!serving_matches_nr_arfcn(&serving, &locks));

        // NSA NR5G leg match
        serving.rat = "NR5G-NSA".into();
        serving.nsa_nr5g_arfcn = Some(632_628);
        assert!(serving_matches_nr_arfcn(&serving, &locks));

        // Unregistered cell never matches
        serving.state = "SEARCH".into();
        assert!(!serving_matches_nr_arfcn(&serving, &locks));
    }

    #[tokio::test]
    async fn deadman_bypasses_and_restores_nr_arfcn_only_lock() {
        use std::io::{Read, Write};
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixStream;

        let sbx = crate::paths::TestSandbox::new("nr-arfcn-deadman");
        std::fs::create_dir_all(sbx.root.join("tmp/cellcore")).unwrap();
        let earfcn_state = Arc::new(std::sync::Mutex::new("1,521310:30".to_string()));
        let earfcn_srv = Arc::clone(&earfcn_state);

        let (a, mut b) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    let body = if cmd == r#"AT+QNWCFG="nr5g_earfcn_lock""# {
                        format!(r#"+QNWCFG: "nr5g_earfcn_lock",{}"#, *earfcn_srv.lock().unwrap())
                    } else if let Some(val) = cmd.strip_prefix(r#"AT+QNWCFG="nr5g_earfcn_lock","#) {
                        *earfcn_srv.lock().unwrap() = val.trim().to_string();
                        String::new()
                    } else if cmd == "AT+CPIN?" {
                        "+CPIN: READY".to_string()
                    } else {
                        String::new()
                    };
                    let reply = if body.is_empty() {
                        format!("{cmd}\r\r\nOK\r\n")
                    } else {
                        format!("{cmd}\r\r\n{body}\r\nOK\r\n")
                    };
                    let _ = b.write_all(reply.as_bytes());
                }
            }
        });
        let fd_opt = std::sync::Mutex::new(Some(a.into_raw_fd()));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                crate::radio_tuning::set_cached_nr_arfcn_lock(vec!["521310:30".into()]);
                set_bypassed_nr_arfcn(Vec::new());

                let epoch = crate::handlers::modem_read_cache_epoch(&app);
                // Bypass clears nr5g_earfcn_lock and saves it in tmpfs
                assert!(
                    bypass_cell_lock_temporarily(
                        &app,
                        "test nr_arfcn bypass",
                        CellLockBypassReason::Deadman,
                    )
                    .await
                );
                assert_eq!(*earfcn_state.lock().unwrap(), "0");
                let after_bypass = crate::handlers::modem_read_cache_epoch(&app);
                assert_ne!(after_bypass, epoch, "a bypass invalidates the cached lock reads");
                assert!(app.cell_lock_bypassed.load(Ordering::Acquire));

                // Restore puts nr5g_earfcn_lock back on the modem
                let cfg = app.settings.read().await.clone();
                restore_cell_lock_from_settings(&app, &cfg).await;
                assert_eq!(*earfcn_state.lock().unwrap(), "1,521310:30");
                let after_restore = crate::handlers::modem_read_cache_epoch(&app);
                assert_ne!(after_restore, after_bypass);
                // The 60-minute re-probe changes the lock twice (engage, clear again).
                run_trial_cell_lock_restore(app.clone(), cfg.clone(), Duration::ZERO).await;
                assert_ne!(crate::handlers::modem_read_cache_epoch(&app), after_restore);
                clear_cell_lock_bypass_state(&app);
                assert!(!app.cell_lock_bypassed.load(Ordering::Acquire));
                crate::radio_tuning::set_cached_nr_arfcn_lock(Vec::new());
            })
            .await;
    }
}

