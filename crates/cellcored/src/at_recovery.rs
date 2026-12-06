//! Recovery from a wedged AT channel.
//!
//! The AT actor (`smd.rs`) already handles a channel that stops answering on
//! one fd: after `MAX_CONSECUTIVE_RESYNC_FAILURES` timeouts it drops the port,
//! flushes the driver queues on the next open and alternates between
//! `/dev/smd11` and `/dev/smd7`. That is stage 1. It cannot fix a modem whose
//! AT service itself has stopped: field QA saw every AT command time out for
//! as long as the unit ran, with a reopen every 30 s, until a reboot.
//!
//! Stage 2, here: once the modem has answered nothing (no final result code,
//! no resync probe) for `SILENT_BEFORE_RESET` and stage 1 has cycled the port
//! at least `MIN_FAILED_CYCLES` times, reset the modem over QMI (DMS set
//! operating mode offline, then reset). QMI runs over QRTR, a path that does
//! not go through the wedged SMD AT channel; the reset restarts the modem
//! processor and with it the AT service, which is what the reboot did.
//!
//! Guard rails:
//! - not in safe mode (the daemon is crash-looping; it changes nothing on its
//!   own there);
//! - not while failover is active: the data path does not depend on AT, so a
//!   modem that carries the house's traffic is left alone until failover ends;
//! - at most one reset per `RESET_INTERVAL_MS`, and `MAX_RESETS_PER_BOOT` in a
//!   daemon lifetime; after that the state reads `exhausted` and a person has
//!   to look (health says so).
//!
//! The whole state is in `/api/v1/diagnostics/health` (`atChannel`).

use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::smd::SmdStats;

/// The modem must have been silent this long before a reset.
pub const SILENT_BEFORE_RESET_MS: u64 = 5 * 60_000;
/// ... and stage 1 must have dropped/reopened the port at least this often.
pub const MIN_FAILED_CYCLES: u64 = 3;
/// A failure older than this means nothing is asking the modem anything:
/// do not reset on stale evidence.
pub const FAILURE_FRESH_MS: u64 = 2 * 60_000;
/// Minimum time between two resets.
pub const RESET_INTERVAL_MS: u64 = 30 * 60_000;
/// Resets per daemon lifetime.
pub const MAX_RESETS_PER_BOOT: u32 = 3;
const CHECK_EVERY: Duration = Duration::from_secs(15);

/// QMI DMS operating modes used for the reset.
const DMS_MODE_OFFLINE: u8 = 3;
const DMS_MODE_RESET: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    pub now_ms: u64,
    pub silent_since_ms: u64,
    pub last_failure_ms: u64,
    pub failed_cycles: u64,
    pub safe_mode: bool,
    pub failover_active: bool,
}

impl Observation {
    pub fn from_stats(stats: &SmdStats, now_ms: u64, safe_mode: bool, failover_active: bool) -> Self {
        Self {
            now_ms,
            silent_since_ms: stats.silent_since_ms.load(Ordering::Relaxed),
            last_failure_ms: stats.last_failure_ms.load(Ordering::Relaxed),
            failed_cycles: stats.failed_cycles.load(Ordering::Relaxed),
            safe_mode,
            failover_active,
        }
    }

    fn silent_for_ms(&self) -> u64 {
        if self.silent_since_ms == 0 {
            0
        } else {
            self.now_ms.saturating_sub(self.silent_since_ms)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The modem answers.
    Answering,
    /// Silent, but stage 1 (reopen, flush, alternate port) is still trying.
    Reopening,
    /// A reset is due but held back (safe mode, failover traffic).
    Deferred(&'static str),
    /// A reset was issued less than `RESET_INTERVAL_MS` ago.
    Cooldown,
    /// `MAX_RESETS_PER_BOOT` used up.
    Exhausted,
    /// Reset the modem now.
    Reset,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Answering => "answering",
            Self::Reopening => "reopening",
            Self::Deferred(_) => "reset-deferred",
            Self::Cooldown => "reset-cooldown",
            Self::Exhausted => "exhausted",
            Self::Reset => "resetting",
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct RecoveryState {
    pub resets: u32,
    pub last_reset_ms: u64,
    pub last_result: Option<String>,
    pub last_decision: Option<Decision>,
}

pub fn decide(obs: &Observation, st: &RecoveryState) -> Decision {
    if obs.silent_since_ms == 0 {
        return Decision::Answering;
    }
    if obs.silent_for_ms() < SILENT_BEFORE_RESET_MS
        || obs.failed_cycles < MIN_FAILED_CYCLES
        || obs.now_ms.saturating_sub(obs.last_failure_ms) > FAILURE_FRESH_MS
    {
        return Decision::Reopening;
    }
    if st.resets >= MAX_RESETS_PER_BOOT {
        return Decision::Exhausted;
    }
    if st.last_reset_ms != 0 && obs.now_ms.saturating_sub(st.last_reset_ms) < RESET_INTERVAL_MS {
        return Decision::Cooldown;
    }
    if obs.safe_mode {
        return Decision::Deferred("safe mode");
    }
    if obs.failover_active {
        return Decision::Deferred("failover active");
    }
    Decision::Reset
}

static STATE: Mutex<RecoveryState> = Mutex::new(RecoveryState {
    resets: 0,
    last_reset_ms: 0,
    last_result: None,
    last_decision: None,
});

fn state() -> std::sync::MutexGuard<'static, RecoveryState> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// One supervision step: decide, and run `reset` when a reset is due.
/// Returns the decision and, after a reset, its outcome.
pub async fn tick<F, Fut>(st: &Mutex<RecoveryState>, obs: Observation, reset: F) -> (Decision, Option<Result<(), String>>)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let decision = {
        let mut g = st.lock().unwrap_or_else(|e| e.into_inner());
        let d = decide(&obs, &g);
        g.last_decision = Some(d);
        if d == Decision::Reset {
            // Counted before it runs: a reset that hangs or fails still uses
            // its slot, so a failing reset path cannot loop.
            g.resets += 1;
            g.last_reset_ms = obs.now_ms.max(1);
        }
        d
    };
    if decision != Decision::Reset {
        return (decision, None);
    }
    let res = reset().await;
    let mut g = st.lock().unwrap_or_else(|e| e.into_inner());
    g.last_result = Some(match &res {
        Ok(()) => "modem reset requested over QMI".to_string(),
        Err(e) => format!("modem reset failed: {e}"),
    });
    (decision, Some(res))
}

/// Reset the modem over QMI DMS: offline, then reset. The modem only accepts
/// "reset" from "offline".
pub(crate) async fn qmi_modem_reset() -> Result<(), String> {
    use crate::qmi::{SVC_DMS, dms, qrtr};
    let bus = qrtr::shared_bus().map_err(|e| format!("QRTR bus: {e}"))?;
    // DMS sends no indications we asked for; keep the receiver alive anyway.
    let (ind_tx, _ind_rx) = tokio::sync::mpsc::channel(4);
    let client = bus
        .open_service(SVC_DMS, "DMS-recovery", ind_tx, Duration::from_secs(5))
        .await
        .map_err(|e| format!("DMS client: {e}"))?;
    dms::set_operating_mode(client.as_ref(), DMS_MODE_OFFLINE)
        .await
        .map_err(|e| format!("DMS offline: {e}"))?;
    dms::set_operating_mode(client.as_ref(), DMS_MODE_RESET)
        .await
        .map_err(|e| format!("DMS reset: {e}"))
}

pub fn spawn(app: crate::state::AppState) {
    tokio::spawn(async move {
        let mut last_logged: Option<Decision> = None;
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            let obs = Observation::from_stats(
                app.smd.stats(),
                crate::state::mono_ms(),
                crate::safemode::active(),
                crate::obs::failover::is_active(),
            );
            let (decision, outcome) = tick(&STATE, obs, qmi_modem_reset).await;
            if let Some(res) = outcome {
                let msg = match res {
                    Ok(()) => format!(
                        "AT channel silent for {} s across {} reopens: modem reset requested over QMI",
                        obs.silent_for_ms() / 1000,
                        obs.failed_cycles
                    ),
                    Err(e) => format!("AT channel wedged: modem reset over QMI failed: {e}"),
                };
                eprintln!("cellcored: {msg}");
                app.push_daemon_log(msg);
            } else if last_logged != Some(decision)
                && matches!(decision, Decision::Exhausted | Decision::Deferred(_))
            {
                let msg = match decision {
                    Decision::Deferred(why) => format!("AT channel wedged: modem reset held back ({why})"),
                    _ => format!(
                        "AT channel wedged: {MAX_RESETS_PER_BOOT} modem resets did not bring it back; reboot the unit"
                    ),
                };
                eprintln!("cellcored: {msg}");
                app.push_daemon_log(msg);
            }
            last_logged = Some(decision);
        }
    });
}

/// The `atChannel` object of the health endpoint.
pub fn status_json(stats: &SmdStats, now_ms: u64, safe_mode: bool, failover_active: bool) -> serde_json::Value {
    let obs = Observation::from_stats(stats, now_ms, safe_mode, failover_active);
    let st = state().clone();
    status_json_from(&obs, &st, stats.port_opens.load(Ordering::Relaxed))
}

fn status_json_from(obs: &Observation, st: &RecoveryState, port_opens: u64) -> serde_json::Value {
    let decision = decide(obs, st);
    let (state, deferred) = match decision {
        // `decide` says a reset is due; the supervisor runs it within CHECK_EVERY.
        Decision::Reset => ("reset-due", None),
        Decision::Deferred(why) => (decision.as_str(), Some(why)),
        d => (d.as_str(), None),
    };
    serde_json::json!({
        "state": state,
        "answering": obs.silent_since_ms == 0,
        "silentForSecs": obs.silent_for_ms() / 1000,
        "failedCycles": obs.failed_cycles,
        "portOpens": port_opens,
        "deferredReason": deferred,
        "modemResets": st.resets,
        "maxModemResets": MAX_RESETS_PER_BOOT,
        "lastResetAgoSecs": (st.last_reset_ms != 0).then(|| obs.now_ms.saturating_sub(st.last_reset_ms) / 1000),
        "lastResult": st.last_result,
    })
}

/// The health check row for the AT channel.
pub fn health_check(status: &serde_json::Value) -> (bool, String) {
    let s = status.get("state").and_then(|v| v.as_str()).unwrap_or("answering");
    let silent = status.get("silentForSecs").and_then(|v| v.as_u64()).unwrap_or(0);
    let resets = status.get("modemResets").and_then(|v| v.as_u64()).unwrap_or(0);
    let detail = match s {
        "answering" if resets > 0 => format!("Answering (modem reset {resets}x this boot)"),
        "answering" => "Answering".to_string(),
        "reopening" => format!("Silent {silent} s, reopening the port"),
        "reset-deferred" => format!(
            "Silent {silent} s, modem reset held back ({})",
            status.get("deferredReason").and_then(|v| v.as_str()).unwrap_or("")
        ),
        "reset-cooldown" | "reset-due" => format!("Silent {silent} s, modem reset {resets}x, waiting"),
        "exhausted" => format!("Silent {silent} s after {resets} modem resets: reboot the unit"),
        other => other.to_string(),
    };
    (s == "answering", detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60_000;

    fn wedged(now: u64) -> Observation {
        Observation {
            now_ms: now,
            silent_since_ms: now - 6 * MIN,
            last_failure_ms: now - 1_000,
            failed_cycles: 12,
            safe_mode: false,
            failover_active: false,
        }
    }

    #[test]
    fn an_answering_modem_or_a_short_silence_is_left_to_the_reopen_stage() {
        let st = RecoveryState::default();
        let now = 100 * MIN;
        let mut o = wedged(now);
        o.silent_since_ms = 0;
        assert_eq!(decide(&o, &st), Decision::Answering);

        let mut o = wedged(now);
        o.silent_since_ms = now - 4 * MIN;
        assert_eq!(decide(&o, &st), Decision::Reopening, "5 min of silence first");

        let mut o = wedged(now);
        o.failed_cycles = 2;
        assert_eq!(decide(&o, &st), Decision::Reopening, "stage 1 must have cycled the port");

        let mut o = wedged(now);
        o.last_failure_ms = now - 3 * MIN;
        assert_eq!(decide(&o, &st), Decision::Reopening, "no reset on stale evidence");

        assert_eq!(decide(&wedged(now), &st), Decision::Reset);
    }

    #[test]
    fn safe_mode_and_failover_hold_the_reset_back() {
        let st = RecoveryState::default();
        let mut o = wedged(100 * MIN);
        o.failover_active = true;
        assert_eq!(decide(&o, &st), Decision::Deferred("failover active"));
        o.failover_active = false;
        o.safe_mode = true;
        assert_eq!(decide(&o, &st), Decision::Deferred("safe mode"));
    }

    #[tokio::test]
    async fn resets_are_rate_limited_and_capped_per_boot_even_when_they_fail() {
        let st = Mutex::new(RecoveryState::default());
        let mut now = 100 * MIN;
        let mut calls = 0u32;
        for round in 0..6 {
            let (d, out) = tick(&st, wedged(now), || {
                calls += 1;
                async { Err::<(), String>("no DMS".into()) }
            })
            .await;
            if round < MAX_RESETS_PER_BOOT as usize {
                assert_eq!(d, Decision::Reset);
                assert!(out.unwrap().is_err());
                // Within the interval: no second reset (after the last one
                // allowed, the cap is what holds it back).
                let (d2, out2) = tick(&st, wedged(now + 10 * MIN), || async { Ok(()) }).await;
                let held = if round + 1 < MAX_RESETS_PER_BOOT as usize { Decision::Cooldown } else { Decision::Exhausted };
                assert_eq!(d2, held);
                assert!(out2.is_none());
            } else {
                assert_eq!(d, Decision::Exhausted);
                assert!(out.is_none());
            }
            now += RESET_INTERVAL_MS;
        }
        assert_eq!(calls, MAX_RESETS_PER_BOOT);
        let g = st.lock().unwrap();
        assert_eq!(g.resets, MAX_RESETS_PER_BOOT);
        assert!(g.last_result.as_deref().unwrap().contains("no DMS"));
    }

    #[test]
    fn the_health_row_reports_the_stage() {
        let now = 100 * MIN;
        let st = RecoveryState::default();
        let j = status_json_from(&wedged(now), &st, 14);
        assert_eq!(j["state"], "reset-due");
        assert_eq!(j["failedCycles"], 12);
        assert_eq!(j["portOpens"], 14);
        assert_eq!(j["silentForSecs"], 360);
        assert!(!health_check(&j).0);

        let mut o = wedged(now);
        o.failover_active = true;
        let j = status_json_from(&o, &st, 14);
        assert_eq!(j["state"], "reset-deferred");
        assert_eq!(j["deferredReason"], "failover active");
        assert!(health_check(&j).1.contains("failover active"));

        let done = RecoveryState {
            resets: MAX_RESETS_PER_BOOT,
            last_reset_ms: now - 40 * MIN,
            ..Default::default()
        };
        let j = status_json_from(&wedged(now), &done, 14);
        assert_eq!(j["state"], "exhausted");
        assert!(health_check(&j).1.contains("reboot"));

        let mut o = wedged(now);
        o.silent_since_ms = 0;
        let j = status_json_from(&o, &done, 15);
        assert_eq!(j["state"], "answering");
        assert_eq!(j["lastResetAgoSecs"], 2400);
        assert!(health_check(&j).0);
    }
}
