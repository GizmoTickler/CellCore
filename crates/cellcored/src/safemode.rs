//! Crash-loop breaker.
//!
//! procd restarts the daemon five seconds after any exit, forever (the
//! backup-WAN modem must never be left without its daemon). If a start-up
//! path itself is what kills it (the native data plane, a tunnel, a bad
//! piece of persisted state), that is an endless loop of half-applied
//! network changes on the one link that has to work.
//!
//! Every daemon start is written to a small ledger in tmpfs; a clean
//! shutdown marks its entry. When [`MAX_ABNORMAL_EXITS`] starts of the same
//! version inside [`WINDOW_SECS`] ended without that mark, the next start
//! comes up in **safe mode**: the management plane (HTTPS, WebSocket, IPC,
//! the AT channel and telemetry, events and notifications) runs as usual,
//! and everything that changes the data path does not. The native data
//! plane is not started and whatever it left behind is handed back to the
//! vendor connection manager; tunnels, the ACME renewal task and the
//! firmware slot auto-confirm are not started either. The UI shows a banner
//! and a `safe_mode` event is recorded (and notified).
//!
//! A daemon in safe mode is a normal running daemon: it holds the device
//! lock and answers on the IPC socket, so `cellctl` / `r10-modem-ctl` keep
//! working through it. Nothing here ever sleeps or backs off while holding
//! the lock, which would leave those tools with neither IPC nor direct AT
//! access (cli.rs refuses direct access while a daemon process exists).
//!
//! Leaving safe mode: any clean restart (`/etc/init.d/cellcored restart`,
//! POST /api/v1/system/safe-mode/exit, a reboot) starts normally again. If
//! the cause is still there the loop is cut short again after the same
//! number of crashes.
//!
//! While a self-upgrade is in its health gate the breaker stays out of the
//! way: a new build that crash-loops must keep failing the gate so the
//! installer rolls it back, not settle into safe mode and pass.

use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

/// tmpfs: cleared by a reboot, which is itself a fresh start.
pub const LEDGER_PATH: &str = "/tmp/cellcore/start-ledger.json";
/// Abnormal exits (of this version, inside the window) that trip the breaker.
pub const MAX_ABNORMAL_EXITS: usize = 4;
pub const WINDOW_SECS: u64 = 600;
const LEDGER_MAX_ENTRIES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Start {
    /// Seconds since boot (CLOCK_BOOTTIME): immune to wall-clock jumps.
    pub at: u64,
    pub version: String,
    pub pid: u32,
    /// Set by the clean-shutdown path. A start without it ended abnormally
    /// (crash, abort, SIGKILL, start-up failure) or is still running.
    pub clean: bool,
    pub safe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Ledger {
    pub starts: Vec<Start>,
}

/// What this start should be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub safe: bool,
    /// Abnormal exits of this version inside the window (not counting this start).
    pub abnormal: usize,
    /// The breaker would have tripped, but an upgrade's health gate is running.
    pub held_for_upgrade: bool,
}

/// Decide from the ledger as the previous daemons left it. Pure.
pub fn judge(ledger: &Ledger, version: &str, now: u64, upgrade_running: bool) -> Verdict {
    let abnormal = ledger
        .starts
        .iter()
        .filter(|s| s.version == version && !s.clean && s.at <= now && now - s.at <= WINDOW_SECS)
        .count();
    let tripped = abnormal >= MAX_ABNORMAL_EXITS;
    Verdict { safe: tripped && !upgrade_running, abnormal, held_for_upgrade: tripped && upgrade_running }
}

/// The ledger with this start appended (entries from before a reboot, i.e.
/// with a boot time in the future, and the oldest beyond the cap are dropped).
pub fn with_start(mut ledger: Ledger, start: Start) -> Ledger {
    ledger.starts.retain(|s| s.at <= start.at);
    ledger.starts.push(start);
    let extra = ledger.starts.len().saturating_sub(LEDGER_MAX_ENTRIES);
    ledger.starts.drain(..extra);
    ledger
}

/// The ledger after a clean shutdown of `pid`. A clean exit from safe mode
/// (or of a normal run) is the owner's or the system's deliberate restart:
/// the history is dropped so the next start gets a full set of attempts.
pub fn after_clean_exit(_ledger: Ledger, _pid: u32) -> Ledger {
    Ledger::default()
}

fn boottime_secs() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: plain syscall writing into a local timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return 0;
    }
    ts.tv_sec.max(0) as u64
}

fn load() -> Ledger {
    std::fs::read(crate::paths::p(LEDGER_PATH))
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

fn store(ledger: &Ledger) {
    let path = crate::paths::p(LEDGER_PATH);
    if let Some(dir) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(raw) = serde_json::to_vec(ledger) {
        let _ = crate::state::atomic_write_tmpfs(std::path::Path::new(&path), &raw, 0o600);
    }
}

static ACTIVE: AtomicBool = AtomicBool::new(false);
static INFO: std::sync::OnceLock<Verdict> = std::sync::OnceLock::new();

/// True when this daemon runs in safe mode.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// `{ active, abnormalExits, windowSecs, threshold, heldForUpgrade }` for
/// the bootstrap payload and GET /api/v1/system/safe-mode.
pub fn status_json() -> serde_json::Value {
    let v = INFO.get();
    serde_json::json!({
        "active": active(),
        "abnormalExits": v.map_or(0, |v| v.abnormal),
        "threshold": MAX_ABNORMAL_EXITS,
        "windowSecs": WINDOW_SECS,
        "heldForUpgrade": v.is_some_and(|v| v.held_for_upgrade),
    })
}

/// Record this start and decide its mode. Called once, by the daemon only,
/// after the single-instance guard (a refused second copy never counts).
pub fn begin(version: &str) -> Verdict {
    let now = boottime_secs();
    let ledger = load();
    let verdict = judge(&ledger, version, now, crate::ota::upgrade_running());
    store(&with_start(
        ledger,
        Start { at: now, version: version.to_string(), pid: std::process::id(), clean: false, safe: verdict.safe },
    ));
    ACTIVE.store(verdict.safe, Ordering::Release);
    let _ = INFO.set(verdict.clone());
    verdict
}

/// The clean-shutdown path ran to its end.
pub fn mark_clean_exit() {
    store(&after_clean_exit(load(), std::process::id()));
}

/// The line for the daemon log, the event and the UI banner.
pub fn banner(v: &Verdict) -> String {
    format!(
        "Safe mode: the daemon ended abnormally {} times in the last {} minutes, so it started with the management plane and the AT channel only. \
         The data path is left to the modem's own connection manager; the native data plane, tunnels and certificate renewal are off. \
         Restart the daemon (System > Safe mode > Exit, or /etc/init.d/cellcored restart) to start normally again",
        v.abnormal,
        WINDOW_SECS / 60
    )
}

/// [`banner`] for this daemon's own verdict.
pub fn banner_now() -> String {
    banner(INFO.get().unwrap_or(&Verdict { safe: active(), abnormal: 0, held_for_upgrade: false }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(at: u64, version: &str, clean: bool) -> Start {
        Start { at, version: version.into(), pid: 1, clean, safe: false }
    }

    #[test]
    fn four_abnormal_exits_in_ten_minutes_trip_the_breaker() {
        let mut l = Ledger::default();
        for (i, at) in [100u64, 106, 112].into_iter().enumerate() {
            assert!(!judge(&l, "3.0.0", at, false).safe, "start {i} is still a normal start");
            l = with_start(l, s(at, "3.0.0", false));
        }
        // three crashes so far: the fourth start is still normal
        let v = judge(&l, "3.0.0", 118, false);
        assert_eq!((v.safe, v.abnormal), (false, 3));
        l = with_start(l, s(118, "3.0.0", false));
        // ...and it crashed too: the fifth start is safe mode
        let v = judge(&l, "3.0.0", 124, false);
        assert_eq!((v.safe, v.abnormal, v.held_for_upgrade), (true, 4, false));
        assert!(banner(&v).contains("4 times"));
    }

    #[test]
    fn clean_exits_old_crashes_and_other_versions_do_not_count() {
        let l = Ledger {
            starts: vec![s(10, "3.0.0", false), s(20, "3.0.0", true), s(30, "3.0.0", true), s(40, "3.0.0", false), s(50, "2.1.1", false), s(60, "2.1.1", false)],
        };
        assert_eq!(judge(&l, "3.0.0", 70, false).abnormal, 2);
        // the same crashes, an hour later: outside the window
        let old = Ledger { starts: (0..6).map(|i| s(i * 5, "3.0.0", false)).collect() };
        assert!(judge(&old, "3.0.0", 60, false).safe);
        assert!(!judge(&old, "3.0.0", 60 + WINDOW_SECS + 30, false).safe);
        // a rolled-back version starts with a clean slate
        assert!(!judge(&old, "2.1.1", 60, false).safe);
    }

    #[test]
    fn an_upgrade_in_its_health_gate_keeps_the_breaker_out() {
        let l = Ledger { starts: (0..5).map(|i| s(i * 6, "3.0.1", false)).collect() };
        let v = judge(&l, "3.0.1", 40, true);
        assert_eq!((v.safe, v.held_for_upgrade), (false, true), "the crash loop must stay visible to the installer");
        assert!(judge(&l, "3.0.1", 40, false).safe);
    }

    #[test]
    fn a_clean_exit_from_safe_mode_gives_a_fresh_set_of_attempts() {
        let mut l = Ledger { starts: (0..4).map(|i| s(i * 6, "3.0.0", false)).collect() };
        assert!(judge(&l, "3.0.0", 30, false).safe);
        l = with_start(l, Start { safe: true, ..s(30, "3.0.0", false) });
        // an abnormal exit of the safe-mode run keeps it in safe mode
        assert!(judge(&l, "3.0.0", 40, false).safe);
        // a clean one clears the history
        let l = after_clean_exit(l, 1);
        assert!(l.starts.is_empty());
        assert!(!judge(&l, "3.0.0", 50, false).safe);
    }

    #[test]
    fn the_ledger_is_bounded_and_survives_a_reboot_clock_reset() {
        let mut l = Ledger::default();
        for i in 0..40u64 {
            l = with_start(l, s(1000 + i, "3.0.0", false));
        }
        assert_eq!(l.starts.len(), LEDGER_MAX_ENTRIES);
        // After a reboot the boot clock starts again below the stored times:
        // the old entries are dropped instead of counting forever.
        let l = with_start(l, s(12, "3.0.0", false));
        assert_eq!(l.starts.len(), 1);
        assert!(!judge(&l, "3.0.0", 20, false).safe);
    }

    #[test]
    fn begin_and_clean_exit_use_the_ledger_file() {
        let sbx = crate::paths::TestSandbox::new("safemode-ledger");
        let now = boottime_secs();
        store(&Ledger { starts: (0..4).map(|i| s(now.saturating_sub(i), "9.9.9", false)).collect() });
        assert!(judge(&load(), "9.9.9", now, false).safe);
        assert_eq!(load().starts.len(), 4);
        mark_clean_exit();
        assert!(load().starts.is_empty());
        // an unreadable ledger is an empty one, never a refusal to start
        sbx.write(LEDGER_PATH, "{ not json");
        assert_eq!(load(), Ledger::default());
    }
}
