mod actor;
mod client;
mod framer;
mod session;
mod stats;
mod transport;

use std::{os::fd::RawFd, time::Duration};

#[allow(unused_imports)]
pub use client::{SmdClient, sanitize_at_command};
#[allow(unused_imports)]
pub use framer::{Framer, clean_at_body, is_final_result_line};
#[cfg(test)]
pub use framer::check_at_terminator;
#[allow(unused_imports)]
pub use session::DirectSession;
#[allow(unused_imports)]
pub use stats::{CommandStat, LATENCY_BUCKETS_US, PER_COMMAND_MAX, SmdStats};
#[allow(unused_imports)]
pub use transport::{open_device_fd, open_device_rotating, open_device_with_fallback};

#[allow(unused_imports)]
pub(crate) use client::is_qcmap_dependent_at_cmd;
#[allow(unused_imports)]
pub(crate) use stats::stat_key;
#[allow(unused_imports)]
pub(crate) use transport::smd_device_candidates;

pub const DEFAULT_SMD_DEVICE: &str = "/dev/smd11";
pub const FALLBACK_SMD_DEVICE: &str = "/dev/smd7";
/// Consecutive failed `QMRESYNC` cycles before closing & reopening the serial fd (~90s wedged).
pub const MAX_CONSECUTIVE_RESYNC_FAILURES: u32 = 3;
/// Maximum buffered partial bytes in [`Framer::pending`] before dropping and forcing resync.
pub const MAX_FRAMER_PENDING: usize = 64 * 1024;

/// Long commands that have run at least this long yield to Emergency work.
pub const PREEMPT_GRACE: Duration = Duration::from_secs(2);
/// A write that has not completed within this is reported as failed.
pub(super) const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// After a timeout, read until the line has been silent this long ...
pub(super) const DRAIN_QUIET: Duration = Duration::from_millis(200);
/// ... but never longer than this.
pub(super) const DRAIN_MAX: Duration = Duration::from_millis(1500);
/// A timed-out command's late terminator is expected at most this long.
pub(super) const STALE_TTL: Duration = Duration::from_secs(200);
/// Resync probe command. It does not exist on the modem (answers ERROR); only
/// its echo matters: the per-probe nonce makes that echo line unique, so
/// on a modem that echoes lines in the order they were written, everything
/// before it is older output. See [`Framer::start_sync`] for the exact guarantee.
pub(super) const RESYNC_PROBE_PREFIX: &str = "AT+QMRESYNC=";
/// An unanswered probe is re-sent after this long (the modem may have dropped it).
pub(super) const PROBE_RETRY: Duration = Duration::from_secs(10);
/// How long the probe waits for the `ATE1` that precedes it to be answered.
pub(super) const PROBE_ECHO_ON_WAIT: Duration = Duration::from_secs(1);
/// An Emergency command written behind an unanswered probe gets its own
/// timeout, clamped to this range, for its final result code; past that the
/// resync gives up on it and re-probes (see [`Framer::sync_overdue`]).
pub(super) const UNAWAITED_REPLY_MIN: Duration = Duration::from_secs(1);
pub(super) const UNAWAITED_REPLY_MAX: Duration = Duration::from_secs(5);
/// `ATE0` refused this many times in a row (once per resync) is given up on:
/// the modem keeps echoing and the framer copes.
pub(super) const ECHO_RESTORE_ATTEMPTS: u32 = 3;

pub type Opener = Box<dyn FnMut() -> Result<RawFd, String> + Send>;


/// Prefix of an `exec` error raised before the command reached the device
/// (the port could not be opened, or was already broken): the modem cannot
/// have acted on it. Any other transport error leaves that open.
pub const NOT_SENT: &str = "command not sent: ";

/// Did this `exec` error happen before the command reached the device?
pub fn never_sent(err: &str) -> bool {
    err.starts_with(NOT_SENT)
        || err.ends_with("; command not sent")
        || err.ends_with("before it reached the modem")
        || err.ends_with("during resync")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Emergency = 0,
    Interactive = 1,
    Telemetry = 2,
    Background = 3,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AtResponse {
    pub command: String,
    pub raw: String,
    pub body: String,
    pub ok: bool,
    pub latency_ms: u64,
}


#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
#[cfg(test)]
use std::sync::atomic::Ordering as AtomicOrdering;
#[cfg(test)]
use std::thread;
#[cfg(test)]
use std::time::Instant;
#[cfg(test)]
use tokio::sync::oneshot;
#[cfg(test)]
use transport::write_all_fd;
#[cfg(test)]
use transport::Port;
#[cfg(test)]
use stats::PER_COMMAND_OTHER;

#[cfg(test)]
use std::collections::{BinaryHeap, VecDeque};
#[cfg(test)]
use client::{QueuedRequest, WorkKind};
#[cfg(test)]
use transport::{ReadWake, StopFd, poll_readable_or_stop};

#[cfg(test)]
mod tests;
