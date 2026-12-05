//! Keep-or-revert for radio changes (band lists, network mode, cell lock).
//!
//! A change that can take the gateway off the air is dangerous for exactly
//! the person least able to fix it: someone who reaches the gateway over the
//! cellular link itself. A browser-side "revert unless kept" cannot help
//! there, because the revert request has no path left to travel.
//!
//! So the daemon holds the previous setting. A request that asks for a
//! confirm window (`confirmSeconds`, or `commitConfirm: true` for the default
//! of [`DEFAULT_CONFIRM_SECS`]) is applied at once, and the setting it
//! replaced is recorded in memory and in [`PENDING_PATH`]. Unless a confirm
//! call arrives before the window ends, the daemon puts the previous setting
//! back itself, through the same planned-write engine as any radio change
//! ([`crate::radio::run_change`]). The record is on flash: a daemon restart
//! (or a reboot) in the middle of the window resumes the countdown, with at
//! least [`RESTART_GRACE_SECS`] left so the page has time to reconnect.
//!
//! The record is written **before** the first modem write ([`prepare`]),
//! marked `partial`: if the daemon dies between two writes of the change,
//! the next start finds it and puts the previous setting back. It is
//! removed again if the change fails and is rolled back ([`abandon`]) and
//! replaced by the final record when the change succeeds ([`arm`]).
//!
//! Only what the change itself set is put back. If, when the window ends,
//! the modem holds neither the applied nor the previous configuration,
//! something else changed it in the meantime (the console, a schedule,
//! `r10-modem-ctl`) and that later change is left alone. The exception is a
//! `partial` trial (interrupted change, or a revert that failed part-way):
//! there the in-between state is the daemon's own doing and is reverted.
//!
//! A revert the modem refuses is never given up: it is retried (see
//! [`retry_delay_secs`]) until it succeeds, is superseded, or the user keeps
//! or cancels the change. The record stays on flash the whole time.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{
    handlers::{RadioConfig, plan_radio_steps_from},
    obs::{EventKind, Severity},
    radio::{PlannedWrite, RadioIo, SmdRadio},
    smd::Priority,
    state::{AppState, mono_ms},
};

pub const PENDING_PATH: &str = "/etc/cellcore/pending-revert.json";
/// Window used for `commitConfirm: true`.
pub const DEFAULT_CONFIRM_SECS: u32 = 90;
pub const MIN_CONFIRM_SECS: u32 = 15;
pub const MAX_CONFIRM_SECS: u32 = 600;
/// Least time left after a daemon restart found a pending revert.
pub const RESTART_GRACE_SECS: u32 = 20;
/// A revert the modem refused is tried again this far apart for the first
/// [`REVERT_QUICK_ATTEMPTS`] attempts, then with a doubling delay up to
/// [`REVERT_RETRY_MAX_SECS`], without end.
const REVERT_QUICK_ATTEMPTS: u32 = 4;
const REVERT_RETRY_SECS: u64 = 20;
const REVERT_RETRY_MAX_SECS: u64 = 300;

/// Delay before the next attempt, after `attempts` failed ones:
/// 20, 20, 20, 40, 80, 160, 300, 300, ... seconds.
pub fn retry_delay_secs(attempts: u32) -> u64 {
    let doublings = attempts.saturating_sub(REVERT_QUICK_ATTEMPTS - 1).min(8);
    (REVERT_RETRY_SECS << doublings).min(REVERT_RETRY_MAX_SECS)
}

/// Band lists and mode, as stored and as sent to the UI (same field names as
/// POST /api/v1/cellular/bands).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct RadioSnapshot {
    pub lte_bands: Vec<String>,
    pub nsa_nr5g_bands: Vec<String>,
    pub nr5g_bands: Vec<String>,
    pub mode_pref: String,
    pub nr5g_disable_mode: i32,
}

impl From<&RadioConfig> for RadioSnapshot {
    fn from(c: &RadioConfig) -> Self {
        RadioSnapshot {
            lte_bands: c.lte.clone(),
            nsa_nr5g_bands: c.nsa.clone(),
            nr5g_bands: c.sa.clone(),
            mode_pref: c.mode.clone(),
            nr5g_disable_mode: c.disable,
        }
    }
}

impl RadioSnapshot {
    pub fn config(&self) -> RadioConfig {
        RadioConfig {
            lte: self.lte_bands.clone(),
            nsa: self.nsa_nr5g_bands.clone(),
            sa: self.nr5g_bands.clone(),
            mode: self.mode_pref.clone(),
            disable: self.nr5g_disable_mode,
        }
    }
}

/// The cell locks as the daemon records them (`QNWLOCK` parameter strings,
/// empty = unlocked) with their keep-across-reboot flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct CellLockSnapshot {
    pub lte: String,
    pub nr5g: String,
    pub lte_persist: bool,
    pub nr5g_persist: bool,
}

impl CellLockSnapshot {
    pub async fn read(app: &AppState) -> Self {
        let s = app.settings.read().await;
        CellLockSnapshot {
            lte: s.cell_lock_lte.clone(),
            nr5g: s.cell_lock_nr5g.clone(),
            lte_persist: s.cell_lock_lte_persist,
            nr5g_persist: s.cell_lock_nr5g_persist,
        }
    }
}

/// What a change replaced and what it set, for one kind of setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Trial<T> {
    pub previous: T,
    pub applied: T,
    /// The daemon's own writes may have left the modem between `previous`
    /// and `applied`: the change was interrupted before it finished, or a
    /// revert failed part-way. Such a trial is reverted from whatever state
    /// the modem is in, with every step sent again.
    #[serde(default)]
    pub partial: bool,
}

impl<T> Trial<T> {
    pub fn new(previous: T, applied: T) -> Self {
        Trial { previous, applied, partial: false }
    }
}

/// A change waiting to be kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Pending {
    pub id: String,
    /// "bands", "mode", "cellLock": what the user changed (for the dialog).
    pub what: Vec<String>,
    pub window_secs: u32,
    /// Unix seconds; `deadlineAt` is where the countdown ends.
    pub started_at: u64,
    pub deadline_at: u64,
    pub radio: Option<Trial<RadioSnapshot>>,
    pub cell_lock: Option<Trial<CellLockSnapshot>>,
    /// Reverts tried so far by this daemon (the modem refused or could not
    /// be reached). Above 0 the window is over and `remainingSecs` counts
    /// down to the next attempt.
    pub attempts: u32,
    /// Why the last attempt failed (empty before the first failure).
    pub last_error: String,
    /// Monotonic deadline of this process; not stored.
    #[serde(skip)]
    deadline_mono_ms: u64,
}

/// How the last pending change ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Last {
    pub id: String,
    /// "confirmed", "reverted" or "superseded".
    pub outcome: &'static str,
    /// "confirm", "cancel" or "timeout".
    pub reason: &'static str,
    pub at: u64,
    pub detail: String,
}

/// Per-daemon state, kept inside [`crate::handlers::RadioCache`].
#[derive(Debug, Default)]
pub struct RevertState {
    pending: Option<Pending>,
    last: Option<Last>,
    wake: std::sync::Arc<tokio::sync::Notify>,
}

fn with_state<R>(app: &AppState, f: impl FnOnce(&mut RevertState) -> R) -> R {
    let mut g = app.radio.lock().unwrap_or_else(|p| p.into_inner());
    f(&mut g.revert)
}

/// The window a request asked for: `Ok(None)` when it asked for none.
/// `confirmSeconds` wins over `commitConfirm`; 0 means no window.
pub fn requested_window(confirm_seconds: Option<u32>, commit_confirm: Option<bool>) -> Result<Option<u32>, String> {
    match (confirm_seconds, commit_confirm) {
        (Some(0), _) | (None, None | Some(false)) => Ok(None),
        (Some(n), _) if (MIN_CONFIRM_SECS..=MAX_CONFIRM_SECS).contains(&n) => Ok(Some(n)),
        (Some(_), _) => Err(format!("confirmSeconds must be 0 or {MIN_CONFIRM_SECS}..{MAX_CONFIRM_SECS}")),
        (None, Some(true)) => Ok(Some(DEFAULT_CONFIRM_SECS)),
    }
}

/// A radio change that does not ask for a window is refused while another
/// one is waiting to be kept: it would silently decide the pending question.
pub fn refuse_while_pending(app: &AppState, window: Option<u32>) -> Result<(), String> {
    if window.is_none() && with_state(app, |s| s.pending.is_some()) {
        return Err(
            "A radio change is waiting to be kept or reverted. Confirm or cancel it first (POST /api/v1/cellular/revert/confirm or /cancel)"
                .into(),
        );
    }
    Ok(())
}

fn remaining_secs(p: &Pending) -> u64 {
    p.deadline_mono_ms.saturating_sub(mono_ms()).div_ceil(1000)
}

fn pending_json(p: &Pending) -> serde_json::Value {
    let mut v = serde_json::to_value(p).unwrap_or_default();
    v["remainingSecs"] = serde_json::json!(remaining_secs(p));
    v
}

/// `{ pendingRevert, lastRevert, defaultConfirmSecs }` for GET
/// /api/v1/cellular/revert, the bootstrap payload and the `radio_revert`
/// WebSocket frame.
pub fn status_json(app: &AppState) -> serde_json::Value {
    with_state(app, |s| {
        serde_json::json!({
            "pendingRevert": s.pending.as_ref().map(pending_json),
            "lastRevert": s.last,
            "defaultConfirmSecs": DEFAULT_CONFIRM_SECS,
        })
    })
}

/// The pending change alone (`null` when there is none).
pub fn pending_value(app: &AppState) -> serde_json::Value {
    with_state(app, |s| s.pending.as_ref().map(pending_json).unwrap_or(serde_json::Value::Null))
}

fn broadcast(app: &AppState) {
    app.broadcast_with(|| {
        let mut v = status_json(app);
        v["channel"] = serde_json::json!("radio_revert");
        v
    });
}

/// Frame for a client that has just connected: sent only while a change is
/// pending, so the dialog reappears after a reconnect.
pub fn ws_initial_frame(app: &AppState) -> Option<axum::extract::ws::Utf8Bytes> {
    with_state(app, |s| s.pending.is_some()).then(|| {
        let mut v = status_json(app);
        v["channel"] = serde_json::json!("radio_revert");
        crate::state::ws_frame(&v)
    })?
}

fn persist(pending: Option<&Pending>) -> Result<(), String> {
    let path = crate::paths::p(PENDING_PATH);
    match pending {
        Some(p) => {
            let raw = serde_json::to_vec(p).map_err(|e| format!("serialize pending revert: {e}"))?;
            crate::state::atomic_write(std::path::Path::new(&path), &raw, 0o600)
        }
        None => match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove {path}: {e}")),
        },
    }
}

async fn persist_async(pending: Option<Pending>) -> Result<(), String> {
    crate::paths::spawn_blocking(move || persist(pending.as_ref()))
        .await
        .map_err(|e| format!("pending revert write: {e}"))?
}

fn push_what(list: &mut Vec<String>, what: &str) {
    if !list.iter().any(|w| w == what) {
        list.push(what.to_string());
    }
}

/// Merge a newly applied change into the pending one (or start one). The
/// previous setting of a pending change is never replaced: a second change
/// inside the window still reverts to where the first one started.
fn merge(
    existing: Option<Pending>,
    what: &[&str],
    window_secs: u32,
    radio: Option<Trial<RadioSnapshot>>,
    cell_lock: Option<Trial<CellLockSnapshot>>,
    (now_wall, now_mono): (u64, u64),
    id: String,
) -> Pending {
    let mut p = existing.unwrap_or_else(|| Pending { id, started_at: now_wall, ..Default::default() });
    for w in what {
        push_what(&mut p.what, w);
    }
    p.window_secs = window_secs;
    p.deadline_at = now_wall + u64::from(window_secs);
    p.deadline_mono_ms = now_mono + u64::from(window_secs) * 1000;
    p.attempts = 0;
    p.last_error.clear();
    if let Some(t) = radio {
        p.radio = Some(match p.radio.take() {
            Some(old) => Trial { previous: old.previous, applied: t.applied, partial: t.partial },
            None => t,
        });
    }
    if let Some(t) = cell_lock {
        p.cell_lock = Some(match p.cell_lock.take() {
            Some(old) => Trial { previous: old.previous, applied: t.applied, partial: t.partial },
            None => t,
        });
    }
    p
}

/// Write the trial to flash before the first modem write of a change that
/// asked for a window. Called with the radio lock held. The record is marked
/// `partial` and is not yet the pending change in memory (no dialog, no
/// countdown): it only matters if the daemon does not live to call [`arm`]
/// or [`abandon`], in which case the next start reverts it.
pub async fn prepare(
    app: &AppState,
    what: &[&str],
    window_secs: u32,
    radio: Option<Trial<RadioSnapshot>>,
    cell_lock: Option<Trial<CellLockSnapshot>>,
) -> Result<(), String> {
    let id = crate::auth::random_hex(6).unwrap_or_else(|_| format!("{:x}", mono_ms()));
    let existing = with_state(app, |s| s.pending.clone());
    let record = merge(
        existing,
        what,
        window_secs,
        radio.map(|t| Trial { partial: true, ..t }),
        cell_lock.map(|t| Trial { partial: true, ..t }),
        (crate::auth::now_secs(), mono_ms()),
        id,
    );
    persist_async(Some(record)).await
}

/// The change announced with [`prepare`] did not happen (refused and rolled
/// back, or nothing needed writing): flash goes back to what is pending in
/// memory, or to nothing.
pub async fn abandon(app: &AppState) {
    let current = with_state(app, |s| s.pending.clone());
    if let Err(e) = persist_async(current).await {
        app.push_daemon_log(format!("Pending revert record could not be withdrawn: {e}"));
    }
}

/// Record that a change was applied on trial. Called with the radio lock
/// held, after the writes succeeded (replaces the [`prepare`] record).
/// `Err`: the record could not be stored;
/// the caller reports it (the change is applied but not protected across a
/// restart; the in-memory countdown still runs).
pub async fn arm(
    app: &AppState,
    what: &[&str],
    window_secs: u32,
    radio: Option<Trial<RadioSnapshot>>,
    cell_lock: Option<Trial<CellLockSnapshot>>,
) -> Result<serde_json::Value, String> {
    let id = crate::auth::random_hex(6).unwrap_or_else(|_| format!("{:x}", mono_ms()));
    let (pending, wake) = with_state(app, |s| {
        let p = merge(s.pending.take(), what, window_secs, radio, cell_lock, (crate::auth::now_secs(), mono_ms()), id);
        s.pending = Some(p.clone());
        (p, s.wake.clone())
    });
    wake.notify_one();
    app.push_daemon_log(format!(
        "Radio change ({}) applied on trial: reverts in {window_secs}s unless kept",
        pending.what.join(", ")
    ));
    let stored = persist_async(Some(pending.clone())).await;
    broadcast(app);
    stored.map(|()| pending_json(&pending))
}

fn finish(app: &AppState, id: &str, outcome: &'static str, reason: &'static str, detail: String) {
    with_state(app, |s| {
        if s.pending.as_ref().is_some_and(|p| p.id == id) {
            s.pending = None;
        }
        s.last = Some(Last { id: id.to_string(), outcome, reason, at: crate::auth::now_secs(), detail });
    });
}

/// Why the cellular link counts as down for keeping a radio trial, or `None`
/// when it is up or cannot be told. Keeping a change that took the link down
/// makes the outage permanent, so the confirm route asks for `force` then.
///
/// Mirrors the console's link verdict (`src/lib/link-verdict.ts`): no serving
/// cell, or a data session reported and none of its bearers connected. Only a
/// snapshot from a modem that answered its last poll is judged: a silent AT
/// channel says nothing about the radio, and then nothing is refused.
pub fn link_down_reason(m: &crate::state::ModemSnapshot) -> Option<&'static str> {
    if m.answering != Some(true) {
        return None;
    }
    if no_serving_cell(m) {
        return Some("no serving cell");
    }
    let session_down = !m.bearers.is_empty()
        && !m.bearers.iter().any(|b| {
            b.status.eq_ignore_ascii_case("CONNECTED") || b.ipv4.is_some() || b.ipv6.is_some()
        });
    session_down.then_some("no data session")
}

/// Whether a modem that answered its last poll reports no serving cell (no
/// RAT, or no band). `false` when the modem is silent: then nothing is known.
/// The one test of "no serving cell" shared by the keep guard above and the
/// health check's registration row, so the two never disagree.
pub fn no_serving_cell(m: &crate::state::ModemSnapshot) -> bool {
    m.answering == Some(true)
        && !m.serving.as_ref().is_some_and(|s| {
            let rat = s.rat.trim();
            let band = s.band.trim();
            !rat.is_empty() && !rat.eq_ignore_ascii_case("UNKNOWN") && !band.is_empty() && band != "-"
        })
}

/// Whether a radio change is on trial.
pub fn is_pending(app: &AppState) -> bool {
    with_state(app, |s| s.pending.is_some())
}

/// Keep the pending change. `None`: nothing was pending.
///
/// Takes the radio lock, as a revert does: a confirm that arrives while the
/// timeout revert is already writing waits for it and then answers with
/// what really happened (`None`, and `lastRevert` says "reverted"), instead
/// of reporting "kept" for a change that is being undone.
pub async fn confirm(app: &AppState) -> Option<serde_json::Value> {
    let _radio = crate::radio::lock(app).await;
    let p = with_state(app, |s| s.pending.clone())?;
    finish(app, &p.id, "confirmed", "confirm", format!("kept {}", p.what.join(", ")));
    let _ = persist_async(None).await;
    app.push_daemon_log(format!("Radio change ({}) kept", p.what.join(", ")));
    broadcast(app);
    Some(status_json(app))
}

/// Outcome of putting one pending change back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reverted {
    /// Everything recorded is back (list of what was written).
    Done(Vec<String>),
    /// The modem no longer holds what the change applied: left alone.
    Superseded(String),
    /// A write failed; try again later.
    Failed(String),
}

/// Put the previous radio configuration back, unless something else has
/// changed the radio since. Generic over the modem so it runs against the
/// in-memory model in the tests.
pub(crate) async fn revert_radio<I: RadioIo>(io: &I, trial: &Trial<RadioSnapshot>) -> Reverted {
    let (prev, applied) = (trial.previous.config(), trial.applied.config());
    let cur = io.read().await.ok();
    if let Some(c) = cur.as_ref() {
        if c.same(&prev) {
            return Reverted::Done(Vec::new());
        }
        // A partial trial: the in-between state is our own, not a newer change.
        if !trial.partial && !c.same(&applied) {
            return Reverted::Superseded(format!("the radio is now {} (changed since the trial began)", c.describe()));
        }
    }
    let lists = [prev.lte.clone(), prev.nsa.clone(), prev.sa.clone()];
    let steps = plan_radio_steps_from(cur.as_ref(), Some(&lists), Some(&prev.mode), Some(prev.disable));
    let known = cur.is_some();
    let writes: Vec<PlannedWrite> = steps.into_iter().map(|s| PlannedWrite::radio(s, known)).collect();
    match crate::radio::run_change(io, cur.as_ref(), Some(&prev), writes).await {
        Ok(applied) => Reverted::Done(applied),
        Err(f) => {
            // The engine's own repair aims at the state before *its* writes
            // (the trial configuration). What matters here is where the modem
            // ended up.
            match f.rollback.final_state.as_ref() {
                Some(end) if end.same(&prev) => Reverted::Done(f.applied.clone()),
                Some(end) => Reverted::Failed(format!("{} failed ({:?}); the radio is now {}", f.failed, f.outcome, end.describe())),
                None => Reverted::Failed(format!("{} failed ({:?}); the radio could not be read back", f.failed, f.outcome)),
            }
        }
    }
}

/// Put the previous cell locks back (and the daemon's record of them):
/// the locks on the modem, the settings in memory, `save_ctrl`, the settings
/// file. A `partial` trial sends every step again whatever the settings
/// say: an earlier attempt may have restored the settings and then failed
/// at `save_ctrl` or the file, and "settings already match" would hide that.
async fn revert_cell_lock(app: &AppState, trial: &Trial<CellLockSnapshot>) -> Reverted {
    if !trial.partial {
        let now = CellLockSnapshot::read(app).await;
        if now == trial.previous {
            return Reverted::Done(Vec::new());
        }
        if now != trial.applied {
            return Reverted::Superseded("the cell lock was changed again since the trial began".into());
        }
    }
    let mut done = Vec::new();
    for (key, name, was, is) in [
        ("common/4g", "LTE cell lock", &trial.previous.lte, &trial.applied.lte),
        ("common/5g", "5G cell lock", &trial.previous.nr5g, &trial.applied.nr5g),
    ] {
        if was == is && !trial.partial {
            continue;
        }
        let value = if was.is_empty() { "0" } else { was.as_str() };
        let cmd = format!("AT+QNWLOCK=\"{key}\",{value}");
        match app.smd.exec(cmd, Priority::Interactive, Duration::from_secs(10)).await {
            Ok(r) if r.ok => done.push(name.to_string()),
            Ok(r) => {
                // The modem answers an unlock with an error when there is
                // nothing to unlock (as DELETE /cell-lock allows for).
                let already_unlocked = was.is_empty()
                    && app
                        .smd
                        .exec(format!("AT+QNWLOCK=\"{key}\""), Priority::Interactive, Duration::from_secs(6))
                        .await
                        .is_ok_and(|q| q.ok && crate::handlers::qnwlock_is_unlocked(&q.body, key));
                if !already_unlocked {
                    return Reverted::Failed(format!("the modem refused to restore the {name}: {}", r.body.trim()));
                }
            }
            Err(e) => return Reverted::Failed(format!("restoring the {name} was not confirmed by the modem: {e}")),
        }
    }
    let snap = {
        let mut s = app.settings.write().await;
        s.cell_lock_lte = trial.previous.lte.clone();
        s.cell_lock_nr5g = trial.previous.nr5g.clone();
        s.cell_lock_lte_persist = trial.previous.lte_persist;
        s.cell_lock_nr5g_persist = trial.previous.nr5g_persist;
        s.clone()
    };
    crate::telemetry::clear_cell_lock_bypass_state(app);
    let save_ctrl = format!(
        "AT+QNWLOCK=\"save_ctrl\",{},{}",
        u8::from(trial.previous.lte_persist),
        u8::from(trial.previous.nr5g_persist)
    );
    let ctrl_ok = app.smd.exec(save_ctrl, Priority::Interactive, Duration::from_secs(6)).await.is_ok_and(|r| r.ok);
    let saved = crate::state::save_json_atomic_async(crate::handlers::SETTINGS_JSON_PATH, snap, 0o600).await;
    match (ctrl_ok, saved) {
        (true, Ok(())) => Reverted::Done(done),
        (false, _) => Reverted::Failed("the cell lock is restored, but the modem did not confirm save_ctrl".into()),
        (_, Err(e)) => Reverted::Failed(format!("the cell lock is restored, but the settings could not be saved: {e}")),
    }
}

/// Put the pending change back now. `reason` is "cancel" (the user asked) or
/// "timeout" (the window ended). Returns the new status, or `None` when
/// nothing was pending.
pub async fn revert_now(app: &AppState, reason: &'static str) -> Option<serde_json::Value> {
    // One radio change at a time, from the read to the last write.
    let _radio = crate::radio::lock(app).await;
    let p = with_state(app, |s| s.pending.clone())?;
    let (mut radio_failed, mut lock_failed) = (false, false);
    let mut results: Vec<Reverted> = Vec::new();
    if let Some(t) = p.radio.as_ref() {
        let io = SmdRadio { app };
        let r = revert_radio(&io, t).await;
        radio_failed = matches!(r, Reverted::Failed(_));
        results.push(r);
        crate::handlers::forget_radio_mode(app);
    }
    if let Some(t) = p.cell_lock.as_ref() {
        let r = revert_cell_lock(app, t).await;
        lock_failed = matches!(r, Reverted::Failed(_));
        results.push(r);
    }
    let failed: Vec<String> = results.iter().filter_map(|r| if let Reverted::Failed(e) = r { Some(e.clone()) } else { None }).collect();
    let superseded: Vec<String> =
        results.iter().filter_map(|r| if let Reverted::Superseded(e) = r { Some(e.clone()) } else { None }).collect();
    let what = p.what.join(", ");
    if !failed.is_empty() {
        // Never given up, never dropped from flash: the person this is for
        // may have no other way in than the link this change took down.
        let attempts = p.attempts + 1;
        let detail = failed.join("; ");
        let delay = retry_delay_secs(attempts);
        let again = with_state(app, |s| {
            s.pending.as_mut().filter(|cur| cur.id == p.id).map(|cur| {
                cur.attempts = attempts;
                cur.last_error = detail.clone();
                // What failed may be half-restored: send every step next time.
                if let Some(t) = cur.radio.as_mut() {
                    t.partial |= radio_failed;
                }
                if let Some(t) = cur.cell_lock.as_mut() {
                    t.partial |= lock_failed;
                }
                cur.deadline_mono_ms = mono_ms() + delay * 1000;
                cur.deadline_at = crate::auth::now_secs() + delay;
                (cur.clone(), s.wake.clone())
            })
        });
        if let Some((cur, wake)) = again {
            wake.notify_one();
            let _ = persist_async(Some(cur)).await;
        }
        app.push_daemon_log(format!(
            "Reverting the radio change ({what}) failed (attempt {attempts}): {detail}; trying again in {delay}s"
        ));
        if attempts == REVERT_QUICK_ATTEMPTS {
            crate::obs::emit(
                EventKind::RadioReverted,
                Severity::Critical,
                "Radio change could not be reverted yet",
                serde_json::json!({ "what": p.what, "reason": reason, "error": detail, "attempts": attempts, "stillTrying": true }),
            );
        }
    } else {
        let (outcome, detail, severity) = if superseded.is_empty() {
            ("reverted", format!("restored the previous {what}"), Severity::Warning)
        } else {
            ("superseded", superseded.join("; "), Severity::Info)
        };
        finish(app, &p.id, outcome, reason, detail.clone());
        let _ = persist_async(None).await;
        app.push_daemon_log(format!(
            "Radio change ({what}) {}: {detail}",
            if reason == "cancel" { "cancelled" } else { "was not kept in time" }
        ));
        crate::obs::emit(
            EventKind::RadioReverted,
            severity,
            if outcome == "reverted" { "Radio change reverted" } else { "Radio change not reverted (changed again since)" },
            serde_json::json!({ "what": p.what, "reason": reason, "outcome": outcome, "detail": detail, "windowSecs": p.window_secs }),
        );
        app.wake_rf_loop();
    }
    broadcast(app);
    Some(status_json(app))
}

/// Time left for a pending change found on disk at start. A restart must
/// neither shorten the window to nothing (the page needs time to come back)
/// nor extend it past its own length; with no usable wall clock the full
/// window runs again.
pub fn remaining_after_restart(p: &Pending, now_wall: u64) -> u32 {
    let window = p.window_secs.clamp(MIN_CONFIRM_SECS, MAX_CONFIRM_SECS);
    let clock_ok = now_wall >= crate::state::MIN_VALID_WALL_CLOCK_SECS && p.started_at >= crate::state::MIN_VALID_WALL_CLOCK_SECS;
    if !clock_ok || now_wall < p.started_at {
        return window;
    }
    let left = p.deadline_at.saturating_sub(now_wall).min(u64::from(window)) as u32;
    left.max(RESTART_GRACE_SECS.min(window))
}

/// Load a change that was pending when the previous daemon stopped.
pub fn load_persisted(app: &AppState) -> bool {
    let path = crate::paths::p(PENDING_PATH);
    let Ok(raw) = std::fs::read(&path) else {
        return false;
    };
    let Ok(mut p) = serde_json::from_slice::<Pending>(&raw) else {
        // Unreadable: nothing can be restored from it.
        let _ = std::fs::remove_file(&path);
        return false;
    };
    if p.id.is_empty() || (p.radio.is_none() && p.cell_lock.is_none()) {
        let _ = std::fs::remove_file(&path);
        return false;
    }
    // A new daemon gets a fresh set of quick attempts.
    p.attempts = 0;
    let left = remaining_after_restart(&p, crate::auth::now_secs());
    p.deadline_mono_ms = mono_ms() + u64::from(left) * 1000;
    p.deadline_at = crate::auth::now_secs() + u64::from(left);
    app.push_daemon_log(format!(
        "Radio change ({}) from before the restart is still on trial: reverts in {left}s unless kept",
        p.what.join(", ")
    ));
    let wake = with_state(app, |s| {
        s.pending = Some(p);
        s.wake.clone()
    });
    wake.notify_one();
    true
}

/// Test seam: the window of the pending change has run out.
#[cfg(test)]
pub fn expire_for_test(app: &AppState) {
    with_state(app, |s| {
        if let Some(p) = s.pending.as_mut() {
            p.deadline_mono_ms = 0;
        }
    });
}

/// Test seam: what a daemon restart leaves of the in-memory state (nothing).
#[cfg(test)]
pub fn forget_for_test(app: &AppState) {
    with_state(app, |s| {
        s.pending = None;
        s.last = None;
    });
}

#[cfg(test)]
impl RevertState {
    pub fn is_pending_for_test(&self) -> bool {
        self.pending.is_some()
    }
}

/// How long until the pending change is due (`None`: nothing pending).
fn due_in(app: &AppState) -> Option<Duration> {
    with_state(app, |s| s.pending.as_ref().map(|p| Duration::from_millis(p.deadline_mono_ms.saturating_sub(mono_ms()))))
}

/// One pass of the countdown: revert if the pending change is due.
pub async fn tick(app: &AppState) {
    if due_in(app).is_some_and(|d| d.is_zero()) {
        revert_now(app, "timeout").await;
    }
}

/// Start the countdown task. Called once from `main`.
pub fn spawn(app: AppState) {
    tokio::spawn(async move {
        let boot = app.clone();
        let _ = tokio::task::spawn_blocking(move || load_persisted(&boot)).await;
        let wake = with_state(&app, |s| s.wake.clone());
        loop {
            match due_in(&app) {
                None => wake.notified().await,
                Some(d) if d.is_zero() => tick(&app).await,
                Some(d) => {
                    tokio::select! {
                        _ = tokio::time::sleep(d) => {}
                        _ = wake.notified() => {}
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(lte: &str, mode: &str) -> RadioSnapshot {
        RadioSnapshot {
            lte_bands: lte.split(':').filter(|s| !s.is_empty()).map(String::from).collect(),
            nsa_nr5g_bands: vec!["41".into()],
            nr5g_bands: vec!["41".into()],
            mode_pref: mode.into(),
            nr5g_disable_mode: 0,
        }
    }

    #[test]
    fn the_window_is_opt_in_and_bounded() {
        assert_eq!(requested_window(None, None), Ok(None));
        assert_eq!(requested_window(Some(0), Some(true)), Ok(None));
        assert_eq!(requested_window(None, Some(false)), Ok(None));
        assert_eq!(requested_window(None, Some(true)), Ok(Some(DEFAULT_CONFIRM_SECS)));
        assert_eq!(DEFAULT_CONFIRM_SECS, 90);
        assert_eq!(requested_window(Some(120), None), Ok(Some(120)));
        assert_eq!(requested_window(Some(30), Some(true)), Ok(Some(30)));
        assert!(requested_window(Some(5), None).is_err());
        assert!(requested_window(Some(100_000), None).is_err());
    }

    #[test]
    fn a_second_change_in_the_window_keeps_the_first_previous_setting() {
        let first = merge(
            None,
            &["bands"],
            90,
            Some(Trial::new(snap("2:66", "AUTO"), snap("66", "AUTO"))),
            None,
            (2_000_000_000, 1_000),
            "a".into(),
        );
        assert_eq!(first.deadline_at, 2_000_000_090);
        assert_eq!(first.deadline_mono_ms, 91_000);
        let second = merge(
            Some(first.clone()),
            &["mode", "bands"],
            60,
            Some(Trial::new(snap("66", "AUTO"), snap("66", "LTE"))),
            Some(Trial::new(CellLockSnapshot::default(), CellLockSnapshot { lte: "1,66786,371".into(), ..Default::default() })),
            (2_000_000_030, 31_000),
            "b".into(),
        );
        assert_eq!(second.id, "a", "still the same trial");
        assert_eq!(second.started_at, 2_000_000_000);
        assert_eq!(second.what, vec!["bands", "mode"]);
        let radio = second.radio.unwrap();
        assert_eq!(radio.previous, snap("2:66", "AUTO"), "reverts to where the first change started");
        assert_eq!(radio.applied, snap("66", "LTE"));
        assert_eq!(second.deadline_mono_ms, 91_000, "the countdown starts again");
        assert!(second.cell_lock.is_some());
    }

    #[test]
    fn a_refused_revert_is_retried_quickly_then_with_backoff_and_never_given_up() {
        let delays: Vec<u64> = (1..=9).map(retry_delay_secs).collect();
        assert_eq!(delays, vec![20, 20, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(retry_delay_secs(u32::MAX), REVERT_RETRY_MAX_SECS);
    }

    #[test]
    fn a_record_from_an_older_build_reads_as_a_whole_trial() {
        let raw = r#"{"id":"a","what":["bands"],"windowSecs":90,"startedAt":1,"deadlineAt":2,
            "radio":{"previous":{"lteBands":["2"]},"applied":{"lteBands":["66"]}},"cellLock":null,"attempts":3}"#;
        let p: Pending = serde_json::from_str(raw).unwrap();
        assert!(!p.radio.unwrap().partial);
        assert_eq!((p.attempts, p.last_error.as_str()), (3, ""));
    }

    #[test]
    fn a_restart_resumes_the_countdown_with_a_floor_and_a_ceiling() {
        let t0 = 2_000_000_000u64;
        let p = Pending { window_secs: 90, started_at: t0, deadline_at: t0 + 90, ..Default::default() };
        assert_eq!(remaining_after_restart(&p, t0 + 30), 60);
        assert_eq!(remaining_after_restart(&p, t0 + 85), RESTART_GRACE_SECS, "time for the page to reconnect");
        assert_eq!(remaining_after_restart(&p, t0 + 5000), RESTART_GRACE_SECS, "long overdue: still not instant");
        // Clock went backwards, or no real clock yet (1970 before NTP): the full window, never more.
        assert_eq!(remaining_after_restart(&p, t0 - 10), 90);
        assert_eq!(remaining_after_restart(&p, 120), 90);
        let pre_ntp = Pending { window_secs: 90, started_at: 100, deadline_at: 190, ..Default::default() };
        assert_eq!(remaining_after_restart(&pre_ntp, t0), 90);
        // A stored deadline far in the future cannot extend the window.
        let odd = Pending { window_secs: 90, started_at: t0, deadline_at: t0 + 100_000, ..Default::default() };
        assert_eq!(remaining_after_restart(&odd, t0 + 1), 90);
        // The record round-trips without the process-local deadline.
        let json = serde_json::to_string(&Pending { id: "x".into(), deadline_mono_ms: 55, ..p.clone() }).unwrap();
        assert!(!json.contains("deadlineMono"), "{json}");
        let back: Pending = serde_json::from_str(&json).unwrap();
        assert_eq!((back.id.as_str(), back.deadline_mono_ms, back.deadline_at), ("x", 0, t0 + 90));
    }
}
