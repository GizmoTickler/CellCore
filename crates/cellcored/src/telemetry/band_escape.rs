//! The way out of a band or mode restriction that finds no network while the
//! house depends on cellular: after [`BAND_ESCAPE_UNREG_SECS`] without
//! registration during a failover, every 5G band the modem supports and every
//! network mode are allowed again. What was set before is on flash first, and
//! comes back once the failover is over and the link has been steady.
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use super::{cell_lock::{push_alert, sim_ready_for_deadman}, is_modem_registered};
use crate::{
    parsers::parse_qnw_band_list,
    smd::Priority,
    state::{AppState, load_json_or_default, save_json_atomic_async},
};

pub const BAND_ESCAPE_UNREG_SECS: u64 = 45;
pub const BAND_ESCAPE_RESTORE_HEALTHY_SECS: u64 = 60;
const RECORD_PATH: &str = "/etc/cellcore/band-escape.json";
const READ: Duration = Duration::from_secs(4);
const WRITE: Duration = Duration::from_secs(6);

static WIDENED: AtomicBool = AtomicBool::new(false);

/// Whether the bands or the mode are widened for a failover right now.
pub fn widened_for_failover() -> bool {
    WIDENED.load(Ordering::Acquire)
}

/// What the escape changed. Empty fields were left alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BandEscape {
    pub active: bool,
    pub mode_pref: String,
    pub nr5g_bands: Vec<String>,
    /// The list written over `nr5g_bands`; anything else on the modem later is someone's own change.
    pub widened_bands: Vec<String>,
    pub nr_arfcn: Vec<String>,
}

#[derive(Debug, Default)]
pub struct BandLockEscapeTracker {
    pub unregistered_since: Option<Instant>,
    pub saved: Option<BandEscape>,
    pub healthy_standby_since: Option<Instant>,
}

impl BandLockEscapeTracker {
    /// Picks up an escape that was in effect when the daemon stopped.
    pub fn load() -> Self {
        let rec: BandEscape = load_json_or_default(RECORD_PATH);
        WIDENED.store(rec.active, Ordering::Release);
        Self { saved: rec.active.then_some(rec), ..Default::default() }
    }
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
    mode_pref.trim().eq_ignore_ascii_case("NR5G") || lacks_low_band(nr5g_bands)
}

fn lacks_low_band(nr5g_bands: &[String]) -> bool {
    !nr5g_bands.is_empty() && !nr5g_bands.iter().any(|b| b.trim() == "71")
}

/// Pure failover-aware band-lock escape state machine.
pub fn evaluate_band_escape(
    tracker: &mut BandLockEscapeTracker,
    failover_active: bool,
    cfun: i32,
    registered: bool,
    now: Instant,
) -> BandEscapeAction {
    if tracker.saved.is_none() {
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
        if now.saturating_duration_since(since) >= Duration::from_secs(BAND_ESCAPE_RESTORE_HEALTHY_SECS) {
            BandEscapeAction::Restore
        } else {
            BandEscapeAction::None
        }
    }
}

pub(crate) async fn tick_band_lock_escape(state: &AppState, tracker: &mut BandLockEscapeTracker, now: Instant) {
    let (cfun, registered) = {
        let m = state.modem.read().await;
        (m.identity.cfun, is_modem_registered(m.serving.as_ref()))
    };
    match evaluate_band_escape(tracker, crate::obs::failover::is_active(), cfun, registered, now) {
        BandEscapeAction::None => {}
        BandEscapeAction::ProbeAndEscape => {
            // A change on trial puts itself back; a missing SIM is not a band problem.
            if crate::revert::is_pending(state) || !sim_ready_for_deadman(state).await {
                tracker.unregistered_since = Some(now);
                return;
            }
            let Ok(lease) = state.coordinator.try_acquire(
                crate::safety::Action::CellLockScheduler,
                crate::obs::failover::is_active(),
                Duration::from_secs(20),
            ) else {
                tracker.unregistered_since = Some(now);
                return;
            };
            let Some(_guard) = crate::radio::lock_bounded(state, WRITE).await else {
                tracker.unregistered_since = Some(now);
                return;
            };
            if crate::revert::is_pending(state)
                || lease.check(crate::obs::failover::is_active()).is_err()
            {
                tracker.unregistered_since = Some(now);
                return;
            }
            match escape(state).await {
                Some(rec) => {
                    tracker.saved = Some(rec);
                    tracker.unregistered_since = None;
                    tracker.healthy_standby_since = None;
                }
                None => tracker.unregistered_since = Some(now),
            }
            let _ = lease.finish_with_fallback(crate::safety::Terminal::Completed);
        }
        BandEscapeAction::Restore => {
            let Some(rec) = tracker.saved.clone() else { return };
            let _restore_scope = state.coordinator.enter_restore_scope();
            let Ok(lease) = state
                .coordinator
                .acquire_cooperative(
                    crate::safety::Action::Restore,
                    || false,
                    WRITE,
                    Duration::from_secs(20),
                )
                .await
            else {
                tracker.healthy_standby_since = Some(now);
                return;
            };
            let Some(_guard) = crate::radio::lock_bounded(state, WRITE).await else {
                tracker.healthy_standby_since = Some(now);
                return;
            };
            if lease.check(false).is_err() {
                tracker.healthy_standby_since = Some(now);
                return;
            }
            if restore(state, &rec).await {
                tracker.saved = None;
                tracker.healthy_standby_since = None;
            } else {
                tracker.healthy_standby_since = Some(now);
            }
            let _ = lease.finish_with_fallback(crate::safety::Terminal::Restored);
        }
    }
}

async fn write_ok(state: &AppState, cmd: String, prio: Priority) -> bool {
    state.smd.exec(cmd, prio, WRITE).await.is_ok_and(|r| r.ok)
}

/// Mode, 5G SA bands, supported 5G SA bands and channel lock, as the modem reports them.
async fn read_restrictions(state: &AppState, prio: Priority) -> Option<(String, Vec<String>, Vec<String>, Vec<String>)> {
    let cmds = ["AT+QNWPREFCFG=\"mode_pref\"", "AT+QNWPREFCFG=\"nr5g_band\"", "AT+QNWPREFCFG=\"policy_band\"", "AT+QNWCFG=\"nr5g_earfcn_lock\""];
    let res = state.smd.exec_batch(cmds.map(|c| (c.to_string(), READ)).to_vec(), prio).await.ok()?;
    let body = |i: usize| res.get(i).and_then(|r| r.as_ref().ok()).filter(|r| r.ok).map(|r| r.body.as_str());
    Some((
        crate::handlers::parse_mode_pref(body(0)?)?,
        parse_qnw_band_list(body(1)?, "nr5g_band"),
        parse_qnw_band_list(body(2).unwrap_or(""), "nr5g_band"),
        crate::radio_tuning::parse_arfcn_list(body(3).unwrap_or(""), "nr5g_earfcn_lock"),
    ))
}

async fn escape(state: &AppState) -> Option<BandEscape> {
    let (mode, bands, supported, arfcn) = read_restrictions(state, Priority::Emergency).await?;
    if !is_restrictive_band_or_mode(&mode, &bands) && arfcn.is_empty() {
        return None;
    }
    let mut rec = BandEscape { active: true, ..Default::default() };
    if mode.eq_ignore_ascii_case("NR5G") {
        rec.mode_pref = mode;
    }
    if lacks_low_band(&bands) && supported.iter().any(|b| !bands.contains(b)) {
        rec.nr5g_bands = bands;
        rec.widened_bands = supported;
    }
    rec.nr_arfcn = arfcn;
    if rec.mode_pref.is_empty() && rec.nr5g_bands.is_empty() && rec.nr_arfcn.is_empty() {
        return None;
    }
    // On flash before the first write: these settings outlive a restart of the modem and of the daemon.
    if let Err(e) = save_json_atomic_async(RECORD_PATH, rec.clone(), 0o600).await {
        state.push_daemon_log(format!("Bands not widened for the failover: the current settings could not be stored ({e})"));
        return None;
    }
    let _inv = crate::handlers::ReadCacheInvalidateGuard(state);
    let mut done = Vec::new();
    if !rec.nr_arfcn.is_empty() {
        if crate::radio_tuning::write_nr_arfcn_lock(state, &[], Priority::Emergency).await.is_ok() {
            done.push("the channel lock is off".to_string());
        } else {
            rec.nr_arfcn.clear();
        }
    }
    if !rec.nr5g_bands.is_empty() {
        if write_ok(state, format!("AT+QNWPREFCFG=\"nr5g_band\",{}", rec.widened_bands.join(":")), Priority::Emergency).await {
            done.push(format!("5G bands are {} instead of {}", rec.widened_bands.join(", "), rec.nr5g_bands.join(", ")));
        } else {
            rec.nr5g_bands.clear();
            rec.widened_bands.clear();
        }
    }
    if !rec.mode_pref.is_empty() {
        if write_ok(state, "AT+QNWPREFCFG=\"mode_pref\",AUTO".into(), Priority::Emergency).await {
            done.push("the network mode is automatic instead of 5G only".to_string());
        } else {
            rec.mode_pref.clear();
        }
    }
    crate::handlers::forget_radio_mode(state);
    if done.is_empty() {
        forget_record();
        return None;
    }
    // The record as written stays correct for a write that was refused: restoring it is a no-op.
    WIDENED.store(true, Ordering::Release);
    let msg = format!("No network for {BAND_ESCAPE_UNREG_SECS} s during a failover, so the radio may use more: {}", done.join("; "));
    report(state, &msg, crate::obs::Severity::Warning, serde_json::json!({ "escaped": true, "previous": &rec })).await;
    Some(rec)
}

/// False: the modem refused, try again later.
async fn restore(state: &AppState, rec: &BandEscape) -> bool {
    let Some((mode, bands, _, arfcn)) = read_restrictions(state, Priority::Background).await else {
        return false;
    };
    let _inv = crate::handlers::ReadCacheInvalidateGuard(state);
    let mut done = Vec::new();
    // Whatever no longer reads as the escape left it was changed by someone since: leave it.
    if !rec.nr5g_bands.is_empty() && same_bands(&bands, &rec.widened_bands) {
        if !write_ok(state, format!("AT+QNWPREFCFG=\"nr5g_band\",{}", rec.nr5g_bands.join(":")), Priority::Background).await {
            return false;
        }
        done.push(format!("5G bands {}", rec.nr5g_bands.join(", ")));
    }
    if !rec.mode_pref.is_empty() && mode.eq_ignore_ascii_case("AUTO") {
        if !write_ok(state, format!("AT+QNWPREFCFG=\"mode_pref\",{}", rec.mode_pref), Priority::Background).await {
            return false;
        }
        done.push("5G only".to_string());
    }
    if !rec.nr_arfcn.is_empty() && arfcn.is_empty() {
        if crate::radio_tuning::write_nr_arfcn_lock(state, &rec.nr_arfcn, Priority::Background).await.is_err() {
            return false;
        }
        done.push(format!("channel lock {}", rec.nr_arfcn.join(", ")));
    }
    crate::handlers::forget_radio_mode(state);
    forget_record();
    WIDENED.store(false, Ordering::Release);
    let msg = if done.is_empty() {
        "Failover over: the bands and mode were changed since, so they stay as they are".to_string()
    } else {
        format!("Failover over and the link steady for {BAND_ESCAPE_RESTORE_HEALTHY_SECS} s: back to {}", done.join("; "))
    };
    report(state, &msg, crate::obs::Severity::Info, serde_json::json!({ "escaped": false, "restored": done })).await;
    true
}

fn same_bands(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|x| b.contains(x))
}

fn forget_record() {
    let _ = std::fs::remove_file(crate::paths::p(RECORD_PATH));
}

async fn report(state: &AppState, msg: &str, severity: crate::obs::Severity, data: serde_json::Value) {
    state.push_daemon_log(msg);
    push_alert(state, "band_escape", msg).await;
    crate::obs::emit(crate::obs::EventKind::BandChange, severity, msg.to_string(), data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakeat::{FakeModem, Radio};

    #[tokio::test]
    async fn a_band_lock_is_widened_and_put_back() {
        let root = std::env::temp_dir().join(format!("cellcore-band-escape-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let modem = FakeModem::new(Radio::new("2:66", "41", "25:41", "NR5G", 0));
        std::fs::create_dir_all(root.join("etc/cellcore")).unwrap();
        let env = crate::paths::TestEnv { root: Some(root.display().to_string()), bin: None };
        crate::paths::TEST_ENV
            .scope(env, async {
                let auth = crate::auth::AuthStore::new(root.join("sessions"));
                let app = AppState::for_tests_with_smd(root.clone(), auth, modem.client());
                let rec = escape(&app).await.expect("restrictive");
                let bands = |m: &FakeModem| m.with(|s| (s.radio.sa.clone(), s.radio.mode.clone()));
                let (sa, mode) = bands(&modem);
                assert!(sa.split(':').any(|b| b == "71"), "{sa}");
                assert_eq!(mode, "AUTO");
                // A daemon restarted now still knows what to put back.
                assert_eq!(BandLockEscapeTracker::load().saved, Some(rec.clone()));
                assert!(restore(&app, &rec).await);
                assert_eq!(bands(&modem), ("25:41".into(), "NR5G".into()));
                assert_eq!(BandLockEscapeTracker::load().saved, None);

                // Bands someone changed in the meantime are left alone.
                let rec = escape(&app).await.unwrap();
                assert!(write_ok(&app, "AT+QNWPREFCFG=\"nr5g_band\",41:71".into(), Priority::Background).await);
                assert!(restore(&app, &rec).await);
                assert_eq!(bands(&modem), ("41:71".into(), "NR5G".into()));
            })
            .await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn v7_02_band_escape_respects_coordinator_and_bounded_lock() {
        let _failover_guard = crate::obs::failover::test_active_lock().lock().await;
        let sbx = crate::paths::TestSandbox::new("v702-band-escape-coord");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        {
            let mut m = app.modem.write().await;
            m.identity.cfun = 1;
            m.identity.sim_slot = 1;
        }
        let t0 = Instant::now();
        let mut tracker = BandLockEscapeTracker {
            unregistered_since: Some(t0),
            healthy_standby_since: Some(t0),
            saved: Some(BandEscape {
                active: true,
                mode_pref: "NR5G".into(),
                ..Default::default()
            }),
        };

        let held_radio = crate::radio::lock(&app).await;
        tick_band_lock_escape(
            &app,
            &mut tracker,
            t0 + Duration::from_secs(BAND_ESCAPE_RESTORE_HEALTHY_SECS + 5),
        )
        .await;
        assert!(tracker.saved.is_some());
        assert!(!app.coordinator.restore_pending());
        assert!(app.coordinator.active_owner().is_none());
        assert_eq!(app.smd.stats().commands_total.load(std::sync::atomic::Ordering::Relaxed), 0);
        drop(held_radio);
    }
}
