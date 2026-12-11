use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

/// Upper bounds (µs) of the AT latency histogram buckets; the implicit last
/// bucket is +Inf. A typical round trip on the SMD channel is well under a
/// millisecond, so the scale starts at 250 µs: with the previous 25 ms floor
/// every sample but one in a million landed in the first bucket.
pub const LATENCY_BUCKETS_US: [u64; 14] = [
    250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000,
    2_500_000, 5_000_000,
];

/// Lock-free counters kept by the AT actor. Read by the metrics renderer;
/// observing them never touches the modem.
#[derive(Debug, Default)]
pub struct SmdStats {
    /// Requests accepted and not yet answered (waiting or executing).
    pub queued: AtomicU64,
    /// What the telemetry poller learned about this connection: the signal
    /// queries (`AT+QRSRP` and its siblings) answer ERROR while no cell is
    /// being served, so they are left out until one is. Cleared on reopen.
    pub signal_queries_down: std::sync::atomic::AtomicBool,
    /// `mono_ms()` of the last answered static identity query (0 = none).
    pub static_identity_tried_ms: AtomicU64,
    /// Telemetry snapshot refreshes that ran, by tier.
    pub rf_fast_polls: AtomicU64,
    pub rf_full_polls: AtomicU64,
    /// Individual AT commands written to the port.
    pub commands_total: AtomicU64,
    /// Commands that completed with a final ERROR / +CME / +CMS result.
    pub at_errors: AtomicU64,
    pub timeouts: AtomicU64,
    pub preempted: AtomicU64,
    /// Port open/write/read failures.
    pub broken: AtomicU64,
    /// Successful opens of the AT device (1 after the first). Capability
    /// probes cached "for this connection" are keyed on it.
    pub port_opens: AtomicU64,
    /// Wedge tracking that, unlike the per-fd counters in the actor, survives
    /// a reopen (see `at_recovery`). `mono_ms()` of the first failure (a
    /// timeout, a broken or unopenable port) since the modem last answered
    /// anything; 0 while it answers.
    pub silent_since_ms: AtomicU64,
    /// `mono_ms()` of the most recent such failure.
    pub last_failure_ms: AtomicU64,
    /// Reopen cycles (port dropped as wedged or broken, or an open that
    /// failed) since the modem last answered.
    pub failed_cycles: AtomicU64,
    /// Non-cumulative per-bucket counts for completed commands.
    pub latency_buckets: [AtomicU64; LATENCY_BUCKETS_US.len()],
    pub latency_count: AtomicU64,
    pub latency_sum_us: AtomicU64,
    pub last_latency_us: AtomicU64,
    /// Active raw console AT commands in flight (refcount).
    pub console_at_inflight: AtomicU64,
    /// Monotonic timestamp (`mono_ms()`) when the current console AT window began (`0` = none).
    pub console_at_started_ms: AtomicU64,
    /// Bounded timeout budget (ms) of the in-flight console AT command (`0` = none).
    pub console_at_timeout_ms: AtomicU64,
    /// Count and time per distinct command line, for `cellctl metrics --at`:
    /// which commands the daemon really sends, how often, and what the modem
    /// takes to answer each. Bounded (see [`PER_COMMAND_MAX`]).
    pub per_command: std::sync::Mutex<Vec<CommandStat>>,
}

/// Distinct command lines tracked individually; the rest share one row.
pub const PER_COMMAND_MAX: usize = 48;
/// Commands are keyed by at most this many bytes of the line.
pub(super) const PER_COMMAND_KEY_LEN: usize = 48;
pub(super) const PER_COMMAND_OTHER: &str = "(other)";

/// One row of the per-command table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandStat {
    pub command: String,
    pub count: u64,
    /// Answered with ERROR / +CME / +CMS, or not answered at all.
    pub failed: u64,
    pub total_us: u64,
    pub max_us: u64,
}

/// Commands whose first argument is a quoted sub-command name
/// (`AT+QENG="servingcell"`), not data: the selector is part of the key.
pub(super) const SELECTOR_COMMANDS: &[&str] = &["+QENG", "+QNWCFG", "+QCFG", "+QNWPREFCFG", "+QNWLOCK", "+QMBNCFG"];

/// Key of one AT line in the per-command table: the command names and
/// forms, with every argument value dropped. `AT+CPIN="1234"` is
/// `AT+CPIN=…`, `AT+CFUN?` stays, `AT+QNWPREFCFG="lte_band",2:66` is
/// `AT+QNWPREFCFG="lte_band",…`. A line that is not an AT command (an SMS
/// body after a prompt, say) is counted under [`PER_COMMAND_OTHER`].
pub(crate) fn stat_key(line: &str) -> String {
    let line = line.trim();
    let Some(body) = line.get(..2).filter(|p| p.eq_ignore_ascii_case("AT")).map(|_| &line[2..]) else {
        return PER_COMMAND_OTHER.to_string();
    };
    // Split on ';' outside quotes: each part of a compound line is its own command.
    let mut parts: Vec<&str> = Vec::new();
    let (mut start, mut quoted) = (0, false);
    for (i, c) in body.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ';' if !quoted => {
                parts.push(&body[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&body[start..]);
    let mut key = String::from("AT");
    for (n, part) in parts.iter().enumerate() {
        if n > 0 {
            key.push(';');
        }
        stat_key_part(part.trim(), &mut key);
        if key.len() >= PER_COMMAND_KEY_LEN {
            break;
        }
    }
    if key.len() > PER_COMMAND_KEY_LEN {
        let mut end = PER_COMMAND_KEY_LEN;
        while !key.is_char_boundary(end) {
            end -= 1;
        }
        key.truncate(end);
    }
    key
}

pub(super) fn stat_key_part(part: &str, key: &mut String) {
    // The command name: letters and the prefix characters, nothing else
    // (digits after a name are data: `D5551234`, `E0`, `S0=1`).
    let name_len = part.find(|c: char| !(c.is_ascii_alphabetic() || matches!(c, '+' | '&' | '^' | '$' | '#' | '%' | '*' | '_'))).unwrap_or(part.len());
    // `+QCFG`, `+C5GREG`: digits inside an extended command name belong to it.
    let name_len = if part.starts_with(['+', '^', '$', '#', '%', '*']) {
        part.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '^' | '$' | '#' | '%' | '*' | '_'))).unwrap_or(part.len())
    } else {
        name_len
    };
    let (name, rest) = part.split_at(name_len);
    // One row per command whatever case the console user typed it in.
    key.push_str(&name.to_ascii_uppercase());
    match rest.as_bytes().first() {
        None => {}
        Some(b'?') if rest.len() == 1 => key.push('?'),
        Some(b'=') if rest == "=?" => key.push_str("=?"),
        Some(b'=') => {
            key.push('=');
            let args = &rest[1..];
            let selector = SELECTOR_COMMANDS
                .iter()
                .any(|c| c.eq_ignore_ascii_case(name))
                .then(|| args.strip_prefix('"'))
                .flatten()
                .and_then(|a| a.find('"').map(|end| (&a[..end], &a[end + 1..])))
                .filter(|(sel, _)| !sel.is_empty() && sel.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/')));
            match selector {
                Some((sel, after)) => {
                    key.push('"');
                    key.push_str(sel);
                    key.push('"');
                    if !after.is_empty() {
                        key.push_str(",…");
                    }
                }
                None if args.is_empty() => {}
                None => key.push('…'),
            }
        }
        Some(_) => key.push('…'),
    }
}

impl SmdStats {
    /// Record one completed command's round trip (request written to final
    /// result code received), in microseconds.
    pub fn observe_latency_us(&self, us: u64) {
        if let Some(i) = LATENCY_BUCKETS_US.iter().position(|&b| us <= b) {
            self.latency_buckets[i].fetch_add(1, AtomicOrdering::Relaxed);
        }
        self.latency_count.fetch_add(1, AtomicOrdering::Relaxed);
        self.latency_sum_us.fetch_add(us, AtomicOrdering::Relaxed);
        self.last_latency_us.store(us, AtomicOrdering::Relaxed);
    }

    /// Record one command line in the per-command table. Rows are keyed by
    /// [`stat_key`], never by the line itself: console lines carry SIM PINs
    /// and APN passwords, and this table is printed by `cellctl metrics --at`.
    pub fn observe_command(&self, command: &str, us: u64, ok: bool) {
        let key = stat_key(command);
        let key = key.as_str();
        let mut table = self.per_command.lock().unwrap_or_else(|e| e.into_inner());
        let idx = match table.iter().position(|c| c.command == key) {
            Some(i) => i,
            None if table.len() < PER_COMMAND_MAX => {
                table.push(CommandStat { command: key.to_string(), ..CommandStat::default() });
                table.len() - 1
            }
            None => match table.iter().position(|c| c.command == PER_COMMAND_OTHER) {
                Some(i) => i,
                None => {
                    table.push(CommandStat { command: PER_COMMAND_OTHER.to_string(), ..CommandStat::default() });
                    table.len() - 1
                }
            },
        };
        let row = &mut table[idx];
        row.count += 1;
        row.failed += u64::from(!ok);
        row.total_us += us;
        row.max_us = row.max_us.max(us);
    }

    /// The per-command table, most total time first.
    pub fn per_command_snapshot(&self) -> Vec<CommandStat> {
        let mut rows = self.per_command.lock().unwrap_or_else(|e| e.into_inner()).clone();
        rows.sort_by_key(|r| std::cmp::Reverse(r.total_us));
        rows
    }

    /// The modem answered (a final result code, or a resync probe): the
    /// channel is not wedged, whatever happened before.
    pub(crate) fn note_answered(&self) {
        self.silent_since_ms.store(0, AtomicOrdering::Relaxed);
        self.failed_cycles.store(0, AtomicOrdering::Relaxed);
    }

    /// A command went unanswered, or the port could not be used.
    pub(crate) fn note_failure(&self) {
        let now = crate::state::mono_ms().max(1);
        let _ = self
            .silent_since_ms
            .compare_exchange(0, now, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed);
        self.last_failure_ms.store(now, AtomicOrdering::Relaxed);
    }

    /// The port was given up (or could not be opened) while silent.
    pub(crate) fn note_failed_cycle(&self) {
        self.note_failure();
        self.failed_cycles.fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub(super) fn dequeued(&self) {
        // Every decrement pairs with the increment in `SmdClient::enqueue`.
        self.queued.fetch_sub(1, AtomicOrdering::Relaxed);
    }
}

