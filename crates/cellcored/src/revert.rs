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
//!
//! MBN and radio-tuning changes use the same trial (`what` "mbn" / "tuning"),
//! with two differences. They can only be judged once they are in effect,
//! which needs a restart: a modem restart for an MBN change
//! ([`crate::mbn_trial`]), a radio cycle (`AT+CFUN=0/1`) for tuning. So such
//! a trial goes through [`Stage`]s before its window: `restarting` (waiting
//! for the modem to answer AT again, at most [`MODEM_BACK_TIMEOUT_SECS`]),
//! then `settling` (waiting for a fresh link report with a serving cell and a
//! data session, at most [`SETTLE_SECS`]); only then does the keep window
//! start to count. Keeping is refused (409 `link_down`) unless forced while a
//! trial is still restarting or settling. Undoing an MBN change needs its own
//! restart: the revert re-selects the profile that was loaded before, restarts
//! the modem and finishes in stage `reverting` once the modem answers again.
//! What could not be verified (a tuning field that reads back differently, an
//! MBN the modem did not load) is listed in `unverified` and is always put
//! back by a revert. These trials do not join others: while one is pending
//! every other radio, MBN or tuning change is refused.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{
    handlers::{RadioConfig, plan_radio_steps_from},
    mbn_trial::{MbnRevert, MbnSnapshot},
    obs::{EventKind, Severity},
    radio::{PlannedWrite, RadioIo, SmdRadio},
    radio_tuning::RadioTuningPatch,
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
/// Longest wait for the modem to answer AT again after a restart a trial
/// asked for. Past it the trial reverts (or, while reverting, counts a failed
/// attempt and tries again).
pub const MODEM_BACK_TIMEOUT_SECS: u64 = 240;
/// The modem is not asked whether it is back before this long after the
/// restart: right after the reset request it may still answer from before.
pub const RESTART_MIN_SECS: u64 = 20;
/// Longest wait, once the modem answers, for a link report with a serving
/// cell and a data session before the keep window starts anyway.
pub const SETTLE_SECS: u64 = 120;
/// How often the restarting / settling / reverting stages look again.
const STAGE_POLL_SECS: u64 = 3;

/// Where a trial stands before and after its keep window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    /// The keep window counts down (`remainingSecs`) to the revert.
    #[default]
    Window,
    /// The modem is restarting to load the change; no countdown yet.
    /// `remainingSecs` is the time left to wait for it.
    Restarting,
    /// The modem answers again; waiting for the link before the window starts.
    /// `remainingSecs` is the most this still waits.
    Settling,
    /// A revert that needed a modem restart is waiting for the modem to come
    /// back and confirm the previous setting.
    Reverting,
}

/// Which change a request makes, for the one-trial-at-a-time rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrialKind {
    /// Bands or network mode.
    Radio,
    CellLock,
    Mbn,
    Tuning,
}

/// The parts of one change on trial.
#[derive(Debug, Clone, Default)]
pub struct Parts {
    pub radio: Option<Trial<RadioSnapshot>>,
    pub cell_lock: Option<Trial<CellLockSnapshot>>,
    pub mbn: Option<Trial<MbnSnapshot>>,
    pub tuning: Option<Trial<RadioTuningPatch>>,
    /// Tuning: the change was applied with a radio cycle, and so is the revert.
    pub radio_cycle: bool,
    /// What could not be verified, and why.
    pub unverified: Vec<String>,
    pub verify_note: String,
}

impl Parts {
    pub fn radio(t: Trial<RadioSnapshot>) -> Self {
        Parts { radio: Some(t), ..Default::default() }
    }
    pub fn cell_lock(t: Trial<CellLockSnapshot>) -> Self {
        Parts { cell_lock: Some(t), ..Default::default() }
    }
    fn partial(mut self) -> Self {
        if let Some(t) = self.radio.as_mut() {
            t.partial = true;
        }
        if let Some(t) = self.cell_lock.as_mut() {
            t.partial = true;
        }
        if let Some(t) = self.mbn.as_mut() {
            t.partial = true;
        }
        if let Some(t) = self.tuning.as_mut() {
            t.partial = true;
        }
        self
    }
}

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
/// empty = unlocked, plus `nr5g_earfcn_lock` frequency lock list) with their
/// keep-across-reboot flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct CellLockSnapshot {
    pub lte: String,
    pub nr5g: String,
    pub lte_persist: bool,
    pub nr5g_persist: bool,
    #[serde(default)]
    pub nr_arfcn: Vec<String>,
}

impl CellLockSnapshot {
    pub async fn read(app: &AppState) -> Self {
        let nr_arfcn = crate::radio_tuning::cached_nr_arfcn_lock(app).await;
        let s = app.settings.read().await;
        CellLockSnapshot {
            lte: s.cell_lock_lte.clone(),
            nr5g: s.cell_lock_nr5g.clone(),
            lte_persist: s.cell_lock_lte_persist,
            nr5g_persist: s.cell_lock_nr5g_persist,
            nr_arfcn,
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
    /// MBN selection / AutoSel (`what` "mbn"); applied with a modem restart.
    pub mbn: Option<Trial<MbnSnapshot>>,
    /// Radio tuning fields (`what` "tuning"), as POST /api/v1/cellular/tuning
    /// names them; `previous` holds exactly the fields `applied` sets.
    pub tuning: Option<Trial<RadioTuningPatch>>,
    /// The tuning change was applied with a radio cycle; its revert cycles too.
    pub radio_cycle: bool,
    pub stage: Stage,
    /// What could not be verified after the change was applied: tuning field
    /// names whose read-back differs (or failed), or "mbn". Always restored
    /// by a revert, whatever the modem reads by then.
    pub unverified: Vec<String>,
    /// The same in words (empty when everything was verified).
    pub verify_note: String,
    /// Why a revert in stage `reverting` was started ("cancel", "timeout").
    pub revert_reason: String,
    /// Reverts tried so far by this daemon (the modem refused or could not
    /// be reached). Above 0 the window is over and `remainingSecs` counts
    /// down to the next attempt.
    pub attempts: u32,
    /// Why the last attempt failed (empty before the first failure).
    pub last_error: String,
    /// True once a Keep or Revert decision succeeded on the modem and only
    /// deleting `/etc/cellcore/pending-revert.json` remains. Retries must unlink
    /// without replaying modem commands.
    #[serde(default)]
    pub cleanup_only: bool,
    /// Decision that entered cleanup-only mode (`"confirm"` or `"revert"`).
    #[serde(default)]
    pub cleanup_outcome: String,
    /// Monotonic revision of this trial record (incremented on merge/replace,
    /// never on countdown ticks).
    #[serde(default)]
    pub revision: u64,
    /// Opaque concurrency precondition token covering the persisted trial revision.
    #[serde(default)]
    pub review_token: String,
    /// Monotonic deadline of this process; not stored.
    #[serde(skip)]
    deadline_mono_ms: u64,
    /// Restarting / reverting: do not ask the modem before this (not stored).
    #[serde(skip)]
    not_before_mono_ms: u64,
    /// Settling: a link report counts only from this moment on (not stored).
    #[serde(skip)]
    back_mono_ms: u64,
}

impl Pending {
    fn kinds(&self) -> impl Iterator<Item = TrialKind> {
        [
            self.radio.as_ref().map(|_| TrialKind::Radio),
            self.cell_lock.as_ref().map(|_| TrialKind::CellLock),
            self.mbn.as_ref().map(|_| TrialKind::Mbn),
            self.tuning.as_ref().map(|_| TrialKind::Tuning),
        ]
        .into_iter()
        .flatten()
    }

    /// Put the trial in `stage`, with that stage's clock.
    fn enter(&mut self, stage: Stage, (now_wall, now_mono): (u64, u64)) {
        self.stage = stage;
        let secs = match stage {
            Stage::Window => u64::from(self.window_secs),
            Stage::Restarting | Stage::Reverting => MODEM_BACK_TIMEOUT_SECS,
            Stage::Settling => SETTLE_SECS,
        };
        self.deadline_at = now_wall + secs;
        self.deadline_mono_ms = now_mono + secs * 1000;
        self.not_before_mono_ms = if matches!(stage, Stage::Restarting | Stage::Reverting) { now_mono + RESTART_MIN_SECS * 1000 } else { now_mono };
        self.back_mono_ms = now_mono;
    }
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
    recovery_blocked: bool,
    recovery_blocked_reason: Option<String>,
}

pub const ROLLBACK_PREPARE_ERR: &str = "The rollback record could not be stored. Nothing was changed.";

fn fresh_review_token(id: &str, revision: u64) -> String {
    let nonce = crate::auth::random_hex(4).unwrap_or_else(|_| format!("{:x}", mono_ms()));
    format!("{id}:{revision}:{nonce}")
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TrialActionBody {
    pub force: bool,
    pub review_token: Option<String>,
}

/// Strictly parse `/api/v1/cellular/revert/{confirm,cancel}` request bodies.
/// Empty or `{}` is valid for legacy callers; non-empty bodies must be JSON
/// objects with no duplicate keys, no unknown keys, a nonblank string
/// `reviewToken`, and (when `allow_force`) boolean `force`.
pub fn parse_trial_action_body(raw: &[u8], allow_force: bool) -> Result<TrialActionBody, String> {
    use serde::de::{DeserializeSeed, Deserializer, Error as DeError, MapAccess, Visitor};
    use std::fmt;

    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(TrialActionBody::default());
    }

    struct StrictSeed(bool);
    struct BodyVisitor(bool);

    impl<'de> DeserializeSeed<'de> for StrictSeed {
        type Value = TrialActionBody;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_any(BodyVisitor(self.0))
        }
    }

    impl<'de> Visitor<'de> for BodyVisitor {
        type Value = TrialActionBody;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a JSON object with optional reviewToken/force fields")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut seen_force = false;
            let mut seen_token = false;
            let mut out = TrialActionBody::default();
            while let Some(key) = map.next_key::<String>()? {
                match key.as_str() {
                    "force" => {
                        if !self.0 {
                            return Err(DeError::custom("unknown field `force`"));
                        }
                        if seen_force {
                            return Err(DeError::custom("duplicate field `force`"));
                        }
                        seen_force = true;
                        out.force = map.next_value::<bool>()?;
                    }
                    "reviewToken" => {
                        if seen_token {
                            return Err(DeError::custom("duplicate field `reviewToken`"));
                        }
                        seen_token = true;
                        let tok = map.next_value::<String>()?;
                        if tok.trim().is_empty() {
                            return Err(DeError::custom("`reviewToken` must not be blank"));
                        }
                        out.review_token = Some(tok);
                    }
                    other => {
                        return Err(DeError::custom(format!("unknown field `{other}`")));
                    }
                }
            }
            Ok(out)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(raw);
    let parsed = StrictSeed(allow_force)
        .deserialize(&mut de)
        .map_err(|e| format!("Invalid trial action JSON: {e}"))?;
    de.end()
        .map_err(|e| format!("Invalid trailing trial action JSON: {e}"))?;
    Ok(parsed)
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
/// A change with a window joins the pending trial only when both are band /
/// mode / cell-lock changes; MBN and tuning trials stand alone (each needs
/// its own restart to be judged).
pub fn is_recovery_blocked(app: &AppState) -> bool {
    with_state(app, |s| s.recovery_blocked)
}

pub fn is_cleanup_only(app: &AppState) -> bool {
    with_state(app, |s| s.pending.as_ref().is_some_and(|p| p.cleanup_only))
}

pub fn refuse_while_pending(app: &AppState, window: Option<u32>, kind: TrialKind) -> Result<(), String> {
    let (blocked, blocked_reason, cleanup_only, kinds) = with_state(app, |s| {
        (
            s.recovery_blocked,
            s.recovery_blocked_reason.clone(),
            s.pending.as_ref().is_some_and(|p| p.cleanup_only),
            s.pending.as_ref().map(|p| p.kinds().collect::<Vec<_>>()),
        )
    });
    if blocked {
        return Err(blocked_reason.unwrap_or_else(|| {
            "Rollback recovery is blocked because /etc/cellcore/pending-revert.json could not be loaded cleanly"
                .into()
        }));
    }
    if cleanup_only {
        return Err(
            "A finished radio trial is waiting on rollback journal cleanup; retry confirm or cancel before starting another change"
                .into(),
        );
    }
    let Some(kinds) = kinds else {
        return Ok(());
    };
    if window.is_none() {
        return Err(
            "A radio change is waiting to be kept or reverted. Confirm or cancel it first (POST /api/v1/cellular/revert/confirm or /cancel)"
                .into(),
        );
    }
    let joinable = |k: &TrialKind| matches!(k, TrialKind::Radio | TrialKind::CellLock);
    if !joinable(&kind) || !kinds.iter().all(joinable) {
        return Err(
            "Another change is on trial. Keep or revert it first (POST /api/v1/cellular/revert/confirm or /cancel): MBN and tuning trials do not combine with other changes"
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

/// `{ pendingRevert, lastRevert, defaultConfirmSecs, recoveryBlocked }` for GET
/// /api/v1/cellular/revert, the bootstrap payload and the `radio_revert`
/// WebSocket frame.
pub fn status_json(app: &AppState) -> serde_json::Value {
    with_state(app, |s| {
        serde_json::json!({
            "pendingRevert": s.pending.as_ref().map(pending_json),
            "lastRevert": s.last,
            "defaultConfirmSecs": DEFAULT_CONFIRM_SECS,
            "recoveryBlocked": s.recovery_blocked,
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
fn merge(existing: Option<Pending>, what: &[&str], window_secs: u32, parts: Parts, (now_wall, now_mono): (u64, u64), id: String) -> Pending {
    fn join<T>(old: Option<Trial<T>>, new: Option<Trial<T>>) -> Option<Trial<T>> {
        match (old, new) {
            (Some(old), Some(t)) => Some(Trial { previous: old.previous, applied: t.applied, partial: t.partial }),
            (old, None) => old,
            (None, t) => t,
        }
    }
    let mut p = existing.unwrap_or_else(|| Pending { id, started_at: now_wall, ..Default::default() });
    for w in what {
        push_what(&mut p.what, w);
    }
    p.window_secs = window_secs;
    p.enter(Stage::Window, (now_wall, now_mono));
    p.attempts = 0;
    p.last_error.clear();
    p.cleanup_only = false;
    p.cleanup_outcome.clear();
    p.revision = p.revision.saturating_add(1).max(1);
    p.review_token = fresh_review_token(&p.id, p.revision);
    p.radio = join(p.radio.take(), parts.radio);
    p.cell_lock = join(p.cell_lock.take(), parts.cell_lock);
    p.mbn = join(p.mbn.take(), parts.mbn);
    p.tuning = join(p.tuning.take(), parts.tuning);
    p.radio_cycle |= parts.radio_cycle;
    for u in parts.unverified {
        push_what(&mut p.unverified, &u);
    }
    if !parts.verify_note.is_empty() {
        p.verify_note = parts.verify_note;
    }
    p
}

/// Write the trial to flash before the first modem write of a change that
/// asked for a window. Called with the radio lock held. The record is marked
/// `partial` and is not yet the pending change in memory (no dialog, no
/// countdown): it only matters if the daemon does not live to call [`arm`]
/// or [`abandon`], in which case the next start reverts it.
pub async fn prepare(app: &AppState, what: &[&str], window_secs: u32, parts: Parts) -> Result<(), String> {
    let id = crate::auth::random_hex(6).unwrap_or_else(|_| format!("{:x}", mono_ms()));
    let existing = with_state(app, |s| {
        if s.recovery_blocked {
            return Err("rollback recovery blocked".to_string());
        }
        if s.pending.as_ref().is_some_and(|p| p.cleanup_only) {
            return Err("rollback journal cleanup pending".to_string());
        }
        Ok(s.pending.clone())
    })?;
    let rollback = existing.clone();
    let record = merge(existing, what, window_secs, parts.partial(), (crate::auth::now_secs(), mono_ms()), id);
    if let Err(e) = persist_async(Some(record)).await {
        // If temp->pending rename succeeded before directory fsync failed, do not
        // leave a partial/unapplied journal for a change that was refused pre-write.
        let _ = persist_async(rollback).await;
        return Err(e);
    }
    Ok(())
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
///
/// `stage`: [`Stage::Window`] starts the countdown now; a change that still
/// has to restart the modem ([`Stage::Restarting`]) or wait for the link
/// after a radio cycle ([`Stage::Settling`]) starts it later (see [`tick`]).
pub async fn arm(app: &AppState, what: &[&str], window_secs: u32, parts: Parts, stage: Stage) -> Result<serde_json::Value, String> {
    let id = crate::auth::random_hex(6).unwrap_or_else(|_| format!("{:x}", mono_ms()));
    let (pending, wake) = with_state(app, |s| {
        let clock = (crate::auth::now_secs(), mono_ms());
        let mut p = merge(s.pending.take(), what, window_secs, parts, clock, id);
        p.enter(stage, clock);
        s.pending = Some(p.clone());
        (p, s.wake.clone())
    });
    wake.notify_one();
    app.push_daemon_log(match stage {
        Stage::Window => format!("Radio change ({}) applied on trial: reverts in {window_secs}s unless kept", pending.what.join(", ")),
        Stage::Restarting => format!(
            "Radio change ({}) applied on trial: the modem restarts to load it; the {window_secs}s keep window starts once it is back",
            pending.what.join(", ")
        ),
        _ => format!(
            "Radio change ({}) applied on trial: the {window_secs}s keep window starts once the link is back (at most {SETTLE_SECS}s)",
            pending.what.join(", ")
        ),
    });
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

/// Maximum telemetry snapshot age (2 min) before `/dev/smd11` + QRTR are
/// considered wedged/stale for non-forced trial confirmation.
pub const LINK_SNAPSHOT_STALE_MS: u64 = 120_000;

/// Pure link-down verdict used by [`link_down_reason`].
///
/// Rejects non-forced `Keep` when:
/// - `Native` WDS has no connected IPv4/IPv6 bearer,
/// - `/dev/smd11` is not answering (`answering == Some(false)`) or telemetry is stale,
/// - there is no serving cell,
/// - `CFUN != 1` (radio offline / airplane mode),
/// - or a data session is reported with no connected bearer.
pub(crate) fn link_down_reason_with(
    m: &crate::state::ModemSnapshot,
    now_mono_ms: u64,
    native_mode: bool,
    native_wds_connected: bool,
) -> Option<&'static str> {
    if native_mode && !native_wds_connected {
        return Some("no native WDS bearer");
    }
    match m.answering {
        Some(false) => return Some("modem not answering"),
        None => return None,
        Some(true) => {}
    }
    if m.updated_mono_ms > 0
        && now_mono_ms.saturating_sub(m.updated_mono_ms) > LINK_SNAPSHOT_STALE_MS
    {
        return Some("modem telemetry stale");
    }
    if no_serving_cell(m) {
        return Some("no serving cell");
    }
    if m.identity.cfun != 1 {
        return Some("radio offline (CFUN != 1)");
    }
    let session_down = !m.bearers.is_empty()
        && !m.bearers.iter().any(|b| {
            b.status.eq_ignore_ascii_case("CONNECTED") || b.ipv4.is_some() || b.ipv6.is_some()
        });
    session_down.then_some("no data session")
}

/// Why the cellular link counts as down for keeping a radio trial, or `None`
/// when it is up or cannot be told. Keeping a change that took the link down
/// makes the outage permanent, so the confirm route asks for `force` then.
pub fn link_down_reason(m: &crate::state::ModemSnapshot) -> Option<&'static str> {
    link_down_reason_with(
        m,
        mono_ms(),
        crate::dataplane::is_native_mode(),
        crate::dataplane::is_wds_connected(),
    )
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmOutcome {
    Kept,
    Nothing,
    Reverting,
    TrialChanged,
    LinkDown(&'static str),
    StorageError(String),
    CleanupConflict(String),
}

fn spawn_in_test_env<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    #[cfg(test)]
    if let Ok(env) = crate::paths::TEST_ENV.try_with(Clone::clone) {
        return tokio::spawn(crate::paths::TEST_ENV.scope(env, fut));
    }
    tokio::spawn(fut)
}

/// Keep the pending change with optional `reviewToken` concurrency check and
/// `force` override. Runs inside a spawned task so an HTTP client disconnect
/// while waiting for `radio_lock` cannot strand journal cleanup.
pub async fn confirm_with_options(
    app: &AppState,
    expected_review_token: Option<String>,
    force: bool,
) -> ConfirmOutcome {
    let radio = std::sync::Arc::clone(&app.radio_lock).lock_owned().await;
    let app = app.clone();
    spawn_in_test_env(async move {
        let _radio = radio;
        let Some(p) = with_state(&app, |s| s.pending.clone()) else {
            return ConfirmOutcome::Nothing;
        };
        if let Some(want) = expected_review_token.as_deref()
            && p.review_token != want
        {
            return ConfirmOutcome::TrialChanged;
        }
        if p.stage == Stage::Reverting {
            return ConfirmOutcome::Reverting;
        }
        if p.cleanup_only && p.cleanup_outcome == "revert" {
            return ConfirmOutcome::CleanupConflict(
                "The previous radio configuration was already restored; only rollback journal cleanup remains (retry cancel)"
                    .into(),
            );
        }
        if !force && !p.cleanup_only {
            let reason = match p.stage {
                Stage::Restarting => Some("the modem is restarting"),
                Stage::Settling => Some("waiting for the link after the restart"),
                _ => link_down_reason(&*app.modem.read().await),
            };
            if let Some(reason) = reason {
                return ConfirmOutcome::LinkDown(reason);
            }
        }
        if let Err(e) = persist_async(None).await {
            let wake = with_state(&app, |s| {
                if let Some(cur) = s.pending.as_mut().filter(|cur| cur.id == p.id) {
                    cur.cleanup_only = true;
                    cur.cleanup_outcome = "confirm".into();
                    cur.last_error = e.clone();
                }
                s.wake.clone()
            });
            wake.notify_one();
            app.push_daemon_log(format!(
                "Radio change ({}) rollback record could not be removed ({e}); entering cleanup-only retry state",
                p.what.join(", ")
            ));
            broadcast(&app);
            return ConfirmOutcome::StorageError(e);
        }
        finish(&app, &p.id, "confirmed", "confirm", format!("kept {}", p.what.join(", ")));
        app.push_daemon_log(format!("Radio change ({}) kept", p.what.join(", ")));
        broadcast(&app);
        ConfirmOutcome::Kept
    })
    .await
    .unwrap_or_else(|e| ConfirmOutcome::StorageError(format!("confirm task failed: {e}")))
}

/// Keep the pending change (unforced, no reviewToken precondition).
pub async fn confirm(app: &AppState) -> Confirmed {
    match confirm_with_options(app, None, true).await {
        ConfirmOutcome::Kept => Confirmed::Kept,
        ConfirmOutcome::Nothing => Confirmed::Nothing,
        ConfirmOutcome::Reverting => Confirmed::Reverting,
        ConfirmOutcome::StorageError(e) | ConfirmOutcome::CleanupConflict(e) => Confirmed::StorageError(e),
        ConfirmOutcome::TrialChanged => Confirmed::Reverting,
        ConfirmOutcome::LinkDown(_) => Confirmed::Reverting,
    }
}

/// What a keep did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirmed {
    Kept,
    /// Nothing was pending (it ended before the keep arrived).
    Nothing,
    /// The trial is already being reverted (stage `reverting`): nothing kept.
    Reverting,
    /// Durable removal of the rollback journal failed (`cleanupOnly: true` set).
    StorageError(String),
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
    if trial.previous.nr_arfcn != trial.applied.nr_arfcn
        || (trial.partial && (!trial.previous.nr_arfcn.is_empty() || !trial.applied.nr_arfcn.is_empty()))
    {
        match crate::radio_tuning::write_nr_arfcn_lock(app, &trial.previous.nr_arfcn, Priority::Interactive).await {
            Ok(()) => {
                crate::radio_tuning::remember_nr_arfcn_lock(app, &trial.previous.nr_arfcn).await;
                done.push("5G ARFCN lock".to_string());
            }
            Err(e) => return Reverted::Failed(format!("restoring the 5G ARFCN lock failed: {e}")),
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

fn static_reason(reason: &str) -> &'static str {
    match reason {
        "cancel" => "cancel",
        "restartFailed" => "restartFailed",
        _ => "timeout",
    }
}

/// Change the pending trial `id` (if it is still the pending one) and store
/// the result. Returns the updated trial.
async fn update_pending(app: &AppState, id: &str, f: impl FnOnce(&mut Pending)) -> Option<Pending> {
    let (cur, wake) = with_state(app, |s| {
        s.pending.as_mut().filter(|cur| cur.id == id).map(|cur| {
            f(cur);
            (cur.clone(), s.wake.clone())
        })
    })?;
    wake.notify_one();
    if let Err(e) = persist_async(Some(cur.clone())).await {
        app.push_daemon_log(format!("Pending revert record could not be updated: {e}"));
    }
    broadcast(app);
    Some(cur)
}

/// Put the pending change back now. `reason` is "cancel" (the user asked),
/// "timeout" (the window ended) or "restartFailed" (the modem restart that
/// was to load the change could not be requested). Returns the new status,
/// or `None` when nothing was pending.
///
/// An MBN revert that needs a modem restart does not finish here: the trial
/// moves to [`Stage::Reverting`] and [`tick`] finishes it once the modem
/// answers again. A call while a trial is in that stage changes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevertCancelErr {
    TrialChanged,
}

/// Like [`revert_now`], but validates an optional `reviewToken` under the radio
/// lock before dispatching or replaying any modem command.
pub async fn revert_now_checked(
    app: &AppState,
    reason: &'static str,
    expected_review_token: Option<String>,
) -> Result<Option<serde_json::Value>, RevertCancelErr> {
    let restore_scope = app.coordinator.enter_restore_scope();
    let Ok(restore_lease) = app
        .coordinator
        .acquire_cooperative(
            crate::safety::Action::Restore,
            || false,
            Duration::from_secs(15),
            Duration::from_secs(120),
        )
        .await
    else {
        drop(restore_scope);
        app.push_daemon_log(format!(
            "Radio revert ({reason}) deferred: coordinator Restore lease busy or stalled"
        ));
        return Ok(with_state(app, |s| s.pending.is_some()).then(|| status_json(app)));
    };
    // One radio change at a time, from the read to the last write.
    let radio = std::sync::Arc::clone(&app.radio_lock).lock_owned().await;
    if restore_lease.check(false).is_err() {
        drop(radio);
        drop(restore_lease);
        drop(restore_scope);
        return Ok(with_state(app, |s| s.pending.is_some()).then(|| status_json(app)));
    }
    let app = app.clone();
    spawn_in_test_env(async move {
        let _restore_scope = restore_scope;
        let _restore_lease = restore_lease;
        let _radio = radio;
        let Some(p) = with_state(&app, |s| s.pending.clone()) else {
            let _ = _restore_lease.finish_with_fallback(crate::safety::Terminal::Restored);
            return Ok(None);
        };
        if let Some(want) = expected_review_token.as_deref()
            && p.review_token != want
        {
            let _ = _restore_lease.finish_with_fallback(crate::safety::Terminal::Restored);
            return Err(RevertCancelErr::TrialChanged);
        }
        if p.stage == Stage::Reverting {
            let _ = _restore_lease.finish_with_fallback(crate::safety::Terminal::Restored);
            return Ok(Some(status_json(&app)));
        }
        let what = p.what.join(", ");
        if p.cleanup_only {
            match persist_async(None).await {
                Ok(()) => {
                    let (outcome, detail) = if p.cleanup_outcome == "confirm" {
                        ("confirmed", format!("kept {what}"))
                    } else {
                        ("reverted", format!("restored the previous {what}"))
                    };
                    finish(&app, &p.id, outcome, reason, detail);
                    app.push_daemon_log(format!(
                        "Radio change ({what}) cleanup finished without replaying modem writes"
                    ));
                    broadcast(&app);
                    return Ok(Some(status_json(&app)));
                }
                Err(e) => {
                    let attempts = p.attempts + 1;
                    let delay = retry_delay_secs(attempts);
                    let wake = with_state(&app, |s| {
                        if let Some(cur) = s.pending.as_mut().filter(|cur| cur.id == p.id) {
                            cur.attempts = attempts;
                            cur.last_error = e.clone();
                            cur.stage = Stage::Window;
                            cur.deadline_mono_ms = mono_ms() + delay * 1000;
                            cur.deadline_at = crate::auth::now_secs() + delay;
                        }
                        s.wake.clone()
                    });
                    wake.notify_one();
                    app.push_daemon_log(format!(
                        "Radio change ({what}) rollback journal cleanup failed ({e}); trying again in {delay}s"
                    ));
                    broadcast(&app);
                    return Ok(Some(status_json(&app)));
                }
            }
        }
        // Every path below may have written to the modem: drop the cached GET
        // reads after the last write, still under the radio lock.
        let _inv = crate::handlers::ReadCacheInvalidateGuard(&app);
        let (mut radio_failed, mut lock_failed, mut mbn_failed, mut tuning_failed) = (false, false, false, false);
        let mut results: Vec<Reverted> = Vec::new();
        if let Some(t) = p.radio.as_ref() {
            let io = SmdRadio { app: &app };
            let r = revert_radio(&io, t).await;
            radio_failed = matches!(r, Reverted::Failed(_));
            results.push(r);
            crate::handlers::forget_radio_mode(&app);
        }
        if let Some(t) = p.cell_lock.as_ref() {
            let r = revert_cell_lock(&app, t).await;
            lock_failed = matches!(r, Reverted::Failed(_));
            results.push(r);
        }
        if let Some(t) = p.tuning.as_ref() {
            let r = crate::radio_tuning::revert_tuning(&app, t, &p.unverified, p.radio_cycle).await;
            tuning_failed = matches!(r, Reverted::Failed(_));
            results.push(r);
        }
        if let Some(t) = p.mbn.as_ref() {
            // An MBN the modem did not load as asked is ours to undo whatever it reads now.
            let t = if p.unverified.iter().any(|u| u == "mbn") { Trial { partial: true, ..t.clone() } } else { t.clone() };
            let r = match crate::mbn_trial::revert_send(&app, &t).await {
                MbnRevert::Restarting(sent) => {
                    app.push_daemon_log(format!(
                        "Radio change ({what}) {}: previous carrier configuration selected again ({}); the modem restarts to load it",
                        if reason == "cancel" { "cancelled" } else { "was not kept in time" },
                        sent.join("; ")
                    ));
                    update_pending(&app, &p.id, |cur| {
                        cur.enter(Stage::Reverting, (crate::auth::now_secs(), mono_ms()));
                        cur.revert_reason = reason.to_string();
                    })
                    .await;
                    return Ok(Some(status_json(&app)));
                }
                MbnRevert::Done(sent) => Reverted::Done(sent),
                MbnRevert::Superseded(e) => Reverted::Superseded(e),
                MbnRevert::Failed(e) => Reverted::Failed(e),
            };
            mbn_failed = matches!(r, Reverted::Failed(_));
            results.push(r);
        }
        let failed: Vec<String> = results.iter().filter_map(|r| if let Reverted::Failed(e) = r { Some(e.clone()) } else { None }).collect();
        let superseded: Vec<String> =
            results.iter().filter_map(|r| if let Reverted::Superseded(e) = r { Some(e.clone()) } else { None }).collect();
        if !failed.is_empty() {
            let attempts = p.attempts + 1;
            let detail = failed.join("; ");
            let delay = retry_delay_secs(attempts);
            let again = with_state(&app, |s| {
                s.pending.as_mut().filter(|cur| cur.id == p.id).map(|cur| {
                    cur.attempts = attempts;
                    cur.last_error = detail.clone();
                    if let Some(t) = cur.radio.as_mut() {
                        t.partial |= radio_failed;
                    }
                    if let Some(t) = cur.cell_lock.as_mut() {
                        t.partial |= lock_failed;
                    }
                    if let Some(t) = cur.mbn.as_mut() {
                        t.partial |= mbn_failed;
                    }
                    if let Some(t) = cur.tuning.as_mut() {
                        t.partial |= tuning_failed;
                    }
                    cur.stage = Stage::Window;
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
            if let Err(e) = persist_async(None).await {
                let wake = with_state(&app, |s| {
                    if let Some(cur) = s.pending.as_mut().filter(|cur| cur.id == p.id) {
                        cur.cleanup_only = true;
                        cur.cleanup_outcome = "revert".into();
                        cur.last_error = e.clone();
                        cur.stage = Stage::Window;
                        cur.deadline_mono_ms = mono_ms() + retry_delay_secs(cur.attempts + 1) * 1000;
                        cur.deadline_at = crate::auth::now_secs() + retry_delay_secs(cur.attempts + 1);
                    }
                    s.wake.clone()
                });
                wake.notify_one();
                app.push_daemon_log(format!(
                    "Radio change ({what}) reverted on modem, but rollback journal unlink failed ({e}); keeping cleanup-only retry"
                ));
                broadcast(&app);
                return Ok(Some(status_json(&app)));
            }
            finish(&app, &p.id, outcome, reason, detail.clone());
            app.push_daemon_log(format!(
                "Radio change ({what}) {}: {detail}",
                match reason {
                    "cancel" => "cancelled",
                    "restartFailed" => "undone (the modem could not be restarted to load it)",
                    _ => "was not kept in time",
                }
            ));
            crate::obs::emit(
                EventKind::RadioReverted,
                severity,
                if outcome == "reverted" { "Radio change reverted" } else { "Radio change not reverted (changed again since)" },
                serde_json::json!({ "what": p.what, "reason": reason, "outcome": outcome, "detail": detail, "windowSecs": p.window_secs }),
            );
            app.wake_rf_loop();
        }
        broadcast(&app);
        let _ = _restore_lease.finish_with_fallback(crate::safety::Terminal::Restored);
        Ok(Some(status_json(&app)))
    })
    .await
    .unwrap_or(Ok(None))
}

pub async fn revert_now(app: &AppState, reason: &'static str) -> Option<serde_json::Value> {
    revert_now_checked(app, reason, None).await.ok().flatten()
}

/// Whether a fresh link report (taken after `since_mono_ms`) shows a serving
/// cell and a connected data session. A bearer must be reported: right after
/// a restart the modem registers well before its data session comes up, and
/// the bearer list is empty until then (seen on the production modem, 3.0.1),
/// so "no bearers yet" is not a link that is up.
pub fn link_up_since(m: &crate::state::ModemSnapshot, since_mono_ms: u64) -> bool {
    m.answering == Some(true)
        && m.updated_mono_ms >= since_mono_ms
        && !no_serving_cell(m)
        && m.bearers.iter().any(|b| b.status.eq_ignore_ascii_case("CONNECTED") || b.ipv4.is_some() || b.ipv6.is_some())
}

/// The stage of the pending trial (`None`: nothing pending).
pub fn stage(app: &AppState) -> Option<Stage> {
    with_state(app, |s| s.pending.as_ref().map(|p| p.stage))
}

/// Whether an MBN change is on trial (the SIM profile sync leaves the MBN
/// alone meanwhile).
pub fn mbn_on_trial(app: &AppState) -> bool {
    with_state(app, |s| s.pending.as_ref().is_some_and(|p| p.mbn.is_some()))
}

/// Restarting: once the modem answers, record what it loaded and wait for
/// the link. If it stays silent past [`MODEM_BACK_TIMEOUT_SECS`], revert
/// (the revert keeps trying until the modem answers).
async fn advance_restarting(app: &AppState, p: &Pending, due: bool) {
    let read = {
        let Ok(lease) = app
            .coordinator
            .acquire_cooperative(
                crate::safety::Action::Restore,
                || false,
                Duration::from_secs(4),
                Duration::from_secs(30),
            )
            .await
        else {
            return;
        };
        let _radio = crate::radio::lock(app).await;
        if stage(app) != Some(Stage::Restarting) || lease.check(false).is_err() {
            return;
        }
        let res = crate::mbn_trial::read(app).await;
        let _ = lease.finish_with_fallback(crate::safety::Terminal::Restored);
        res
    };
    match read {
        Ok(observed) => {
            let note = p.mbn.as_ref().and_then(|t| crate::mbn_trial::unverified_after_restart(&t.applied, &observed));
            let cur = update_pending(app, &p.id, |cur| {
                if let Some(t) = cur.mbn.as_mut() {
                    t.applied.activated = observed.activated.clone();
                }
                if let Some(n) = note.as_ref() {
                    push_what(&mut cur.unverified, "mbn");
                    cur.verify_note = n.clone();
                }
                cur.enter(Stage::Settling, (crate::auth::now_secs(), mono_ms()));
            })
            .await;
            if cur.is_some() {
                app.push_daemon_log(format!(
                    "Radio change ({}) on trial: the modem is back ({}){}; waiting for the link before the keep window starts",
                    p.what.join(", "),
                    observed.describe(),
                    note.map(|n| format!(", not verified: {n}")).unwrap_or_default()
                ));
            }
        }
        Err(e) if due => {
            app.push_daemon_log(format!(
                "Radio change ({}) on trial: the modem did not answer within {MODEM_BACK_TIMEOUT_SECS}s of the restart ({e}); reverting",
                p.what.join(", ")
            ));
            revert_now(app, "timeout").await;
        }
        Err(_) => {}
    }
}

/// Settling: start the keep window once a fresh link report shows the link
/// up, or after [`SETTLE_SECS`] whatever it shows.
async fn advance_settling(app: &AppState, p: &Pending, due: bool) {
    let up = link_up_since(&*app.modem.read().await, p.back_mono_ms);
    if !up && !due {
        return;
    }
    let window = p.window_secs;
    if update_pending(app, &p.id, |cur| {
        if cur.stage == Stage::Settling {
            cur.enter(Stage::Window, (crate::auth::now_secs(), mono_ms()));
        }
    })
    .await
    .is_some()
    {
        app.push_daemon_log(format!(
            "Radio change ({}) on trial: {}; reverts in {window}s unless kept",
            p.what.join(", "),
            if up { "the link is up" } else { "the link is not up yet" }
        ));
    }
}

/// Reverting: once the modem answers after the revert's restart, check that
/// it loaded the previous configuration and finish. Silent past
/// [`MODEM_BACK_TIMEOUT_SECS`]: a failed attempt, tried again later.
async fn advance_reverting(app: &AppState, p: &Pending, due: bool) {
    let _restore_scope = app.coordinator.enter_restore_scope();
    let Ok(restore_lease) = app
        .coordinator
        .acquire_cooperative(
            crate::safety::Action::Restore,
            || false,
            Duration::from_secs(10),
            Duration::from_secs(60),
        )
        .await
    else {
        return;
    };
    let _radio = crate::radio::lock(app).await;
    if stage(app) != Some(Stage::Reverting) || restore_lease.check(false).is_err() {
        return;
    }
    let reason = static_reason(&p.revert_reason);
    let what = p.what.join(", ");
    match crate::mbn_trial::read(app).await {
        Ok(observed) => {
            let prev = p.mbn.as_ref().map(|t| t.previous.clone()).unwrap_or_default();
            let mismatch = observed.activated != prev.activated;
            let detail = if mismatch {
                format!(
                    "the previous carrier configuration ({}) was selected again and the modem restarted, but it loaded {}",
                    if prev.activated.is_empty() { "none" } else { &prev.activated },
                    if observed.activated.is_empty() { "none" } else { &observed.activated }
                )
            } else {
                format!("restored the previous {what} ({})", observed.describe())
            };
            // The modem restarted and loaded another carrier configuration.
            crate::handlers::forget_radio_mode(app);
            if let Err(e) = persist_async(None).await {
                let wake = with_state(app, |s| {
                    if let Some(cur) = s.pending.as_mut().filter(|cur| cur.id == p.id) {
                        cur.cleanup_only = true;
                        cur.cleanup_outcome = "revert".into();
                        cur.last_error = e.clone();
                        cur.stage = Stage::Window;
                        cur.deadline_mono_ms = mono_ms() + retry_delay_secs(cur.attempts + 1) * 1000;
                        cur.deadline_at = crate::auth::now_secs() + retry_delay_secs(cur.attempts + 1);
                    }
                    s.wake.clone()
                });
                wake.notify_one();
                app.push_daemon_log(format!("Radio change ({what}) reverted, but rollback journal unlink failed ({e})"));
                broadcast(app);
                return;
            }
            finish(app, &p.id, "reverted", reason, detail.clone());
            app.push_daemon_log(format!("Radio change ({what}) reverted: {detail}"));
            crate::obs::emit(
                EventKind::RadioReverted,
                if mismatch { Severity::Critical } else { Severity::Warning },
                if mismatch { "Carrier configuration reverted, but not the one expected" } else { "Radio change reverted" },
                serde_json::json!({ "what": p.what, "reason": reason, "outcome": "reverted", "detail": detail, "windowSecs": p.window_secs, "verified": !mismatch }),
            );
            app.wake_rf_loop();
            broadcast(app);
            let _ = restore_lease.finish_with_fallback(crate::safety::Terminal::Restored);
        }
        Err(e) if due => {
            let attempts = p.attempts + 1;
            let delay = retry_delay_secs(attempts);
            let detail = format!("the modem did not answer within {MODEM_BACK_TIMEOUT_SECS}s of the restart ({e})");
            update_pending(app, &p.id, |cur| {
                cur.attempts = attempts;
                cur.last_error = detail.clone();
                if let Some(t) = cur.mbn.as_mut() {
                    t.partial = true;
                }
                cur.stage = Stage::Window;
                cur.deadline_mono_ms = mono_ms() + delay * 1000;
                cur.deadline_at = crate::auth::now_secs() + delay;
            })
            .await;
            app.push_daemon_log(format!("Reverting the radio change ({what}) failed (attempt {attempts}): {detail}; trying again in {delay}s"));
        }
        Err(_) => {}
    }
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
    let raw = match std::fs::read(&path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            with_state(app, |s| {
                s.recovery_blocked = false;
                s.recovery_blocked_reason = None;
            });
            return false;
        }
        Err(e) => {
            let reason = format!("could not read {path}: {e}");
            with_state(app, |s| {
                s.recovery_blocked = true;
                s.recovery_blocked_reason = Some(reason.clone());
            });
            app.push_daemon_log(format!(
                "Rollback journal error ({reason}); preserving record and blocking new trials"
            ));
            return false;
        }
    };
    let Ok(mut p) = serde_json::from_slice::<Pending>(&raw) else {
        // Corrupt/unreadable: preserve record and block new trials rather than deleting evidence.
        with_state(app, |s| {
            s.recovery_blocked = true;
            s.recovery_blocked_reason = Some(format!(
                "Rollback journal {path} is malformed; preserving record and blocking new trials"
            ));
        });
        app.push_daemon_log(format!(
            "Rollback journal {path} could not be parsed; preserving record and blocking new trials"
        ));
        return false;
    };
    if p.id.is_empty() || (p.kinds().next().is_none() && !p.cleanup_only) {
        with_state(app, |s| {
            s.recovery_blocked = true;
            s.recovery_blocked_reason = Some(format!(
                "Rollback journal {path} has an incomplete trial record; preserving record and blocking new trials"
            ));
        });
        app.push_daemon_log(format!(
            "Rollback journal {path} is incomplete; preserving record and blocking new trials"
        ));
        return false;
    }
    if p.revision == 0 {
        p.revision = 1;
    }
    if p.review_token.trim().is_empty() {
        p.review_token = fresh_review_token(&p.id, p.revision);
    }
    // A new daemon gets a fresh set of quick attempts.
    p.attempts = 0;
    let now = (crate::auth::now_secs(), mono_ms());
    match p.stage {
        Stage::Window => {
            let left = remaining_after_restart(&p, now.0);
            p.deadline_mono_ms = now.1 + u64::from(left) * 1000;
            p.deadline_at = now.0 + u64::from(left);
            app.push_daemon_log(format!(
                "Radio change ({}) from before the restart is still on trial: reverts in {left}s unless kept",
                p.what.join(", ")
            ));
        }
        stage => {
            // The stage starts over: whatever restarted (the daemon, or the
            // whole unit with the modem), the modem is asked again at once and
            // the link gets its full chance before the window counts.
            p.enter(stage, now);
            p.not_before_mono_ms = now.1;
            app.push_daemon_log(format!(
                "Radio change ({}) from before the restart is still on trial ({stage:?}): waiting for the modem and the link before the keep window",
                p.what.join(", ")
            ));
        }
    }
    let wake = with_state(app, |s| {
        s.recovery_blocked = false;
        s.recovery_blocked_reason = None;
        s.pending = Some(p);
        s.wake.clone()
    });
    wake.notify_one();
    true
}

/// Test seam: the window (or the wait of the current stage) of the pending
/// change has run out.
#[cfg(test)]
pub fn expire_for_test(app: &AppState) {
    with_state(app, |s| {
        if let Some(p) = s.pending.as_mut() {
            p.deadline_mono_ms = 0;
            p.not_before_mono_ms = 0;
        }
    });
}

/// Test seam: the restart has had its minimum time; the modem may be asked.
#[cfg(test)]
pub fn restart_wait_over_for_test(app: &AppState) {
    with_state(app, |s| {
        if let Some(p) = s.pending.as_mut() {
            p.not_before_mono_ms = 0;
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

/// How long until the countdown task should look again (`None`: nothing
/// pending, wait for a wake-up).
fn next_look(app: &AppState) -> Option<Duration> {
    let now = mono_ms();
    with_state(app, |s| {
        s.pending.as_ref().map(|p| {
            let to_deadline = p.deadline_mono_ms.saturating_sub(now);
            let ms = match p.stage {
                Stage::Window => to_deadline,
                Stage::Settling => to_deadline.min(STAGE_POLL_SECS * 1000),
                Stage::Restarting | Stage::Reverting => {
                    let wait = p.not_before_mono_ms.saturating_sub(now);
                    if wait > 0 { wait.min(to_deadline) } else { to_deadline.min(STAGE_POLL_SECS * 1000) }
                }
            };
            Duration::from_millis(ms)
        })
    })
}

/// One pass of the countdown: revert a trial whose window is over, and move
/// a trial that waits for the modem or the link on to its next stage.
pub async fn tick(app: &AppState) {
    let now = mono_ms();
    let Some(p) = with_state(app, |s| s.pending.clone()) else {
        return;
    };
    let due = p.deadline_mono_ms <= now;
    let may_ask = p.not_before_mono_ms <= now;
    match p.stage {
        Stage::Window if due => {
            revert_now(app, "timeout").await;
        }
        Stage::Window => {}
        Stage::Restarting if may_ask => advance_restarting(app, &p, due).await,
        Stage::Settling => advance_settling(app, &p, due).await,
        Stage::Reverting if may_ask => advance_reverting(app, &p, due).await,
        Stage::Restarting | Stage::Reverting => {}
    }
}

/// Start only the periodic countdown task (after `load_persisted` completed at boot).
pub fn spawn_tick(app: AppState) {
    tokio::spawn(async move {
        let wake = with_state(&app, |s| s.wake.clone());
        loop {
            match next_look(&app) {
                None => wake.notified().await,
                Some(d) if d.is_zero() => tick(&app).await,
                Some(d) => {
                    tokio::select! {
                        _ = tokio::time::sleep(d) => tick(&app).await,
                        _ = wake.notified() => {}
                    }
                }
            }
        }
    });
}

/// Start the countdown task. Called once from `main`.
#[allow(dead_code)]
pub fn spawn(app: AppState) {
    tokio::spawn(async move {
        let boot = app.clone();
        let _ = tokio::task::spawn_blocking(move || load_persisted(&boot)).await;
        spawn_tick(app);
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
        let first = merge(None, &["bands"], 90, Parts::radio(Trial::new(snap("2:66", "AUTO"), snap("66", "AUTO"))), (2_000_000_000, 1_000), "a".into());
        assert_eq!(first.deadline_at, 2_000_000_090);
        assert_eq!(first.deadline_mono_ms, 91_000);
        let second = merge(
            Some(first.clone()),
            &["mode", "bands"],
            60,
            Parts {
                radio: Some(Trial::new(snap("66", "AUTO"), snap("66", "LTE"))),
                cell_lock: Some(Trial::new(CellLockSnapshot::default(), CellLockSnapshot { lte: "1,66786,371".into(), ..Default::default() })),
                ..Default::default()
            },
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

    #[test]
    fn link_down_reason_rejects_cfun_not_one_wedged_stale_and_disconnected_native_wds() {
        let healthy = || {
            let mut m = crate::state::ModemSnapshot {
                answering: Some(true),
                updated_mono_ms: 10_000,
                serving: Some(crate::parsers::ServingCellInfo {
                    rat: "NR5G-SA".into(),
                    band: "n41".into(),
                    ..Default::default()
                }),
                bearers: vec![crate::parsers::WwanBearerInfo {
                    status: "CONNECTED".into(),
                    ipv4: Some("10.0.0.2".into()),
                    ..Default::default()
                }],
                ..Default::default()
            };
            m.identity.cfun = 1;
            m
        };

        // Healthy coexist and native connected -> allowed (None)
        assert_eq!(link_down_reason_with(&healthy(), 15_000, false, false), None);
        assert_eq!(link_down_reason_with(&healthy(), 15_000, true, true), None);

        // Native WDS with no connected v4/v6 bearer -> rejected
        assert_eq!(
            link_down_reason_with(&healthy(), 15_000, true, false),
            Some("no native WDS bearer")
        );

        // CFUN != 1 -> rejected
        let mut cfun0 = healthy();
        cfun0.identity.cfun = 0;
        assert_eq!(
            link_down_reason_with(&cfun0, 15_000, false, false),
            Some("radio offline (CFUN != 1)")
        );
        let mut cfun4 = healthy();
        cfun4.identity.cfun = 4;
        assert_eq!(
            link_down_reason_with(&cfun4, 15_000, false, false),
            Some("radio offline (CFUN != 1)")
        );

        // /dev/smd11 wedged (answering == Some(false)) -> rejected
        let mut wedged = healthy();
        wedged.answering = Some(false);
        assert_eq!(
            link_down_reason_with(&wedged, 15_000, false, false),
            Some("modem not answering")
        );

        // Stale snapshot (> LINK_SNAPSHOT_STALE_MS) -> rejected
        assert_eq!(
            link_down_reason_with(&healthy(), 10_000 + LINK_SNAPSHOT_STALE_MS + 1, false, false),
            Some("modem telemetry stale")
        );

        // No serving cell -> rejected
        let mut nocell = healthy();
        nocell.serving = None;
        assert_eq!(
            link_down_reason_with(&nocell, 15_000, false, false),
            Some("no serving cell")
        );
    }

    #[test]
    fn cell_lock_snapshot_round_trips_nr_arfcn() {
        let snap = CellLockSnapshot {
            nr_arfcn: vec!["521310:30".into(), "632628:30".into()],
            ..Default::default()
        };
        let raw = serde_json::to_string(&snap).unwrap();
        let back: CellLockSnapshot = serde_json::from_str(&raw).unwrap();
        assert_eq!(back, snap);
        // Older persisted records without nrArfcn still deserialize cleanly.
        let legacy: CellLockSnapshot = serde_json::from_str(r#"{"lte":"1,66786,371","nr5g":"","ltePersist":true,"nr5gPersist":false}"#).unwrap();
        assert!(legacy.nr_arfcn.is_empty());
    }
}
