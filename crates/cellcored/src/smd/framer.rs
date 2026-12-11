use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use super::{AtResponse, MAX_FRAMER_PENDING, STALE_TTL};

// ---------------------------------------------------------------------------
// Response framing / correlation (pure, unit-tested)
// ---------------------------------------------------------------------------

pub fn is_final_result_line(t: &str) -> Option<bool> {
    if t == "OK" {
        return Some(true);
    }
    if t == "ERROR" || t.starts_with("+CME ERROR:") || t.starts_with("+CMS ERROR:") {
        return Some(false);
    }
    None
}

pub(super) struct Current {
    pub(super) command: String,
    capturing: bool,
    saw_echo: bool,
    lines: Vec<String>,
    /// For the PDU body phase: never wait for an echo.
    no_echo_expect: bool,
}

/// Splits the byte stream into lines and attributes them to the command in
/// flight. Replies that belong to commands which already timed out
/// ("stale" commands) are recognised and discarded:
///
/// * if the channel echoes commands, the echo of the current command marks
///   the start of its response and everything before it is stale;
/// * otherwise one final result code is discarded per outstanding stale
///   command (each entry expires after `STALE_TTL`).
///
/// Counting final codes cannot tell a reply that will never come (dropped,
/// stuck, garbled) from one that is merely late. So before the AT actor
/// waits for a command's reply it brings the line back in step with a probe
/// ([`Framer::start_sync`]) whose echo is unique. The one exception is an
/// Emergency command whose resync did not finish in time: it is written
/// anyway, without waiting, and the framer is told a reply is owed
/// ([`Framer::expect_unawaited_reply`]).
#[derive(Default)]
pub struct Framer {
    pub(super) pending: Vec<u8>,
    pending_pos: usize,
    overflowed: bool,
    stale: VecDeque<Instant>,
    echo: Option<bool>,
    current: Option<Current>,
    /// The resync in progress, if any.
    sync: Option<SyncProbe>,
    /// Final result codes seen on the line (any owner).
    finals_seen: u64,
}

/// Where a resync has found the end of the older output.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fence {
    /// Not yet: every line is discarded.
    None,
    /// The probe's own echo.
    Probe,
    /// The echo of `behind[i]`, read before any echo of the probe (taken to
    /// mean the probe line was lost or garbled on the way to the modem).
    Behind(usize),
}

pub(super) struct SyncProbe {
    /// Upper-cased probe command.
    token: String,
    fence: Fence,
    /// Final result codes read since the fence.
    finals_after_fence: u32,
    /// Commands written behind the probe without waiting
    /// ([`Framer::expect_unawaited_reply`]), in write order.
    behind: Vec<Unawaited>,
}

pub(super) struct Unawaited {
    /// Upper-cased command, as the modem echoes it.
    pub(super) command: String,
    /// Its final result code is not waited for past this.
    reply_by: Instant,
}

impl SyncProbe {
    /// Final result codes the fence obliges the sync to read before it ends:
    /// one per line written at or after the fence.
    pub(super) fn finals_owed(&self) -> u32 {
        let n = match self.fence {
            Fence::None => return u32::MAX,
            Fence::Probe => 1 + self.behind.len(),
            Fence::Behind(i) => self.behind.len() - i,
        };
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// When the sync is given up on because a command written behind the
    /// probe did not answer in time (the latest `reply_by`), if any was.
    pub(super) fn give_up_at(&self) -> Option<Instant> {
        self.behind.iter().map(|b| b.reply_by).max()
    }
}

impl Framer {
    pub fn stale_count(&self) -> usize {
        self.stale.len()
    }

    pub fn prune_stale(&mut self, now: Instant) {
        self.stale.retain(|exp| *exp > now);
    }

    /// True when no resync is in progress and no abandoned command is still
    /// counted as owing a reply. Only then is the next reply attributed to
    /// the next command. (An abandoned command stops being counted when its
    /// `STALE_TTL` expires, when a reply is credited to it, or when a resync
    /// completes; see [`Framer::start_sync`] for what a resync guarantees.)
    pub fn in_sync(&self) -> bool {
        !self.overflowed && self.sync.is_none() && self.stale.is_empty()
    }

    pub fn syncing(&self) -> bool {
        self.sync.is_some()
    }

    /// The resync in progress waits for the reply of a command written behind
    /// its probe, and that command's `reply_by` has passed: something on the
    /// line was lost (that reply, the probe's, or the probe line itself) and
    /// waiting longer cannot finish the sync. The caller starts a fresh probe.
    pub fn sync_overdue(&self, now: Instant) -> bool {
        self.sync.as_ref().and_then(SyncProbe::give_up_at).is_some_and(|t| t <= now)
    }

    /// When [`Framer::sync_overdue`] becomes true, if it can.
    pub fn sync_give_up_at(&self) -> Option<Instant> {
        self.sync.as_ref().and_then(SyncProbe::give_up_at)
    }

    pub fn echo_state(&self) -> Option<bool> {
        self.echo
    }

    pub fn finals_seen(&self) -> u64 {
        self.finals_seen
    }

    /// Start a resync on `probe` (a command carrying a unique nonce, sent with
    /// echo on). Every line is discarded until the probe's echo; after it the
    /// sync ends at the N-th final result code, N being one for the probe plus
    /// one per command written behind it ([`Framer::expect_unawaited_reply`]).
    /// The framer is then in sync with echo on.
    ///
    /// What this guarantees, assuming the modem reads the lines in the order
    /// they were written and echoes each line as it reads it: no output of a
    /// command written before the probe is credited to a later command,
    /// unless that output arrives after the probe's echo (only a modem that
    /// holds back a final result code past the next line's echo does that).
    /// After the echo, final codes are counted, not matched: if each owed
    /// line answers exactly once, in any order, nothing owed is left over. A
    /// line that answers twice ends the sync early and its extra final is
    /// left over. A line that does not answer stalls the sync until the
    /// caller gives up on it (an unawaited command's `reply_by`, see
    /// [`Framer::sync_overdue`]; `PROBE_RETRY` for the probe) and starts a
    /// fresh probe; a final code that then arrives after the fresh probe's
    /// echo is miscounted.
    pub fn start_sync(&mut self, probe: &str) {
        self.current = None;
        self.overflowed = false;
        self.sync = Some(SyncProbe {
            token: probe.trim().to_ascii_uppercase(),
            fence: Fence::None,
            finals_after_fence: 0,
            behind: Vec::new(),
        });
    }

    /// `command` was written at `now` without waiting for its reply (the
    /// Emergency delivery on a line that could not be resynchronised).
    ///
    /// * While a probe is outstanding the command was written behind it: the
    ///   sync also counts the command's final code (so a reply order of
    ///   probe-then-command and command-then-probe both end the sync after
    ///   the second final), but only until `now + reply_wait`; after that the
    ///   sync is overdue and the caller re-probes instead of waiting for
    ///   `PROBE_RETRY`. If this command's echo arrives before any echo of
    ///   the probe, the probe line is taken as lost (echo is in write order):
    ///   the command's echo becomes the fence and only its final (and those
    ///   of later unawaited commands) are owed.
    /// * Otherwise it is accounted like an abandoned command (`STALE_TTL`),
    ///   which forces a resync before the next command is written.
    pub fn expect_unawaited_reply(&mut self, command: &str, now: Instant, reply_wait: Duration) {
        match self.sync.as_mut() {
            Some(sync) => sync.behind.push(Unawaited {
                command: command.trim().to_ascii_uppercase(),
                reply_by: now + reply_wait,
            }),
            None => self.stale.push_back(now + STALE_TTL),
        }
    }

    pub fn begin(&mut self, command: &str) {
        self.current = Some(Current {
            command: command.trim().to_string(),
            capturing: false,
            saw_echo: false,
            lines: Vec::new(),
            no_echo_expect: false,
        });
    }

    pub(super) fn begin_pdu_body(&mut self, hex: &str) {
        self.begin(hex);
        if let Some(c) = self.current.as_mut() {
            c.no_echo_expect = true;
        }
    }

    /// Drop any buffered partial line (idle URC noise) before a new command.
    pub fn clear_partial(&mut self) {
        self.pending.clear();
        self.pending_pos = 0;
    }

    pub(super) fn compact_pending(&mut self) {
        if self.pending_pos >= self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
        } else if self.pending_pos >= 4096 {
            self.pending.drain(..self.pending_pos);
            self.pending_pos = 0;
        }
    }

    #[cfg(test)]
    pub fn pending_len(&self) -> usize {
        self.pending.len().saturating_sub(self.pending_pos)
    }

    /// The current command will not be waited for any longer. Its final
    /// result code may still arrive and must not be credited to the next
    /// command.
    pub fn abandon(&mut self, expiry: Instant) {
        if let Some(cur) = self.current.take() {
            self.stale.push_back(expiry);
            if self.echo == Some(true) && !cur.saw_echo {
                // The echo assumption may be wrong (e.g. ATE0 issued
                // elsewhere); fall back to terminator counting.
                self.echo = None;
            }
        }
    }

    /// Feed bytes; returns `Some((ok, raw))` once the current command's
    /// response is complete. Caps unread buffer at [`MAX_FRAMER_PENDING`]
    /// (dropping buffered noise and forcing a resync on overflow) and uses a
    /// read cursor for O(N) scanning.
    pub fn feed(&mut self, bytes: &[u8]) -> Option<(bool, String)> {
        if self.pending_pos > 0 && self.pending_pos >= self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
        }
        let unread = self.pending.len().saturating_sub(self.pending_pos);
        if unread.saturating_add(bytes.len()) > MAX_FRAMER_PENDING {
            self.pending.clear();
            self.pending_pos = 0;
            self.overflowed = true;
            return None;
        }
        self.pending.extend_from_slice(bytes);
        while let Some(rel) = self.pending[self.pending_pos..]
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
        {
            let line_end = self.pending_pos + rel;
            let term = self.pending[line_end];
            let line = String::from_utf8_lossy(&self.pending[self.pending_pos..line_end]).into_owned();
            self.pending_pos = line_end + 1;
            if term == b'\r' && self.pending.get(self.pending_pos) == Some(&b'\n') {
                self.pending_pos += 1;
            }
            if let Some(done) = self.process_line(&line) {
                self.compact_pending();
                return Some(done);
            }
        }
        self.compact_pending();
        None
    }

    /// True when the unterminated tail of the buffer is an SMS `>` prompt.
    pub(super) fn take_prompt(&mut self) -> bool {
        let tail = String::from_utf8_lossy(&self.pending[self.pending_pos..]).to_string();
        if tail.trim_start().starts_with('>') {
            self.pending.clear();
            self.pending_pos = 0;
            return true;
        }
        false
    }

    pub(super) fn process_line(&mut self, line: &str) -> Option<(bool, String)> {
        let t = line.trim();
        if t.is_empty() {
            return None;
        }
        let final_code = is_final_result_line(t);
        if final_code.is_some() {
            self.finals_seen += 1;
        }
        if let Some(sync) = self.sync.as_mut() {
            // Suffix matches: a garbled partial line may precede an echo.
            let upper = t.to_ascii_uppercase();
            if upper.ends_with(&sync.token) {
                // The probe's echo is the authoritative fence (unique nonce).
                sync.fence = Fence::Probe;
                sync.finals_after_fence = 0;
                return None;
            }
            if sync.fence == Fence::None {
                // The echo of a command written behind the probe, read before
                // the probe's echo: on a modem that echoes lines in write
                // order, the probe line did not reach it intact (lost or
                // garbled), so no final code is counted for it. (A late echo of
                // an older identical command would be taken for this one.)
                if let Some(i) = sync.behind.iter().position(|b| upper.ends_with(&b.command)) {
                    sync.fence = Fence::Behind(i);
                    sync.finals_after_fence = 0;
                }
                return None;
            }
            if final_code.is_some() {
                sync.finals_after_fence += 1;
                if sync.finals_after_fence >= sync.finals_owed() {
                    self.sync = None;
                    self.stale.clear();
                    self.echo = Some(true);
                }
            }
            return None;
        }
        let expect_echo = self.echo == Some(true);
        let Some(cur) = self.current.as_mut() else {
            // Nothing in flight: late output of an abandoned command or URC.
            if final_code.is_some() {
                self.stale.pop_front();
            }
            return None;
        };
        if !cur.no_echo_expect && t.eq_ignore_ascii_case(&cur.command) {
            // Our own echo: everything before it belongs to older commands
            // (echo is in write order; a late final code is not).
            cur.capturing = true;
            cur.saw_echo = true;
            cur.lines = vec![line.to_string()];
            self.stale.clear();
            return None;
        }
        if !cur.capturing {
            let waiting_for_echo = expect_echo && !cur.no_echo_expect;
            match final_code {
                Some(_) if !self.stale.is_empty() => {
                    self.stale.pop_front();
                    return None;
                }
                Some(_) if waiting_for_echo => return None,
                Some(_) => {}
                None if !self.stale.is_empty() || waiting_for_echo => return None,
                None => {}
            }
            cur.capturing = true;
        }
        cur.lines.push(line.to_string());
        let ok = final_code?;
        let cur = self.current.take()?;
        if !cur.no_echo_expect {
            self.echo = if cur.command.to_ascii_uppercase().starts_with("ATE") {
                None
            } else {
                Some(cur.saw_echo)
            };
        }
        let mut raw = cur.lines.join("\r\n");
        raw.push_str("\r\n");
        Some((ok, raw))
    }
}

#[cfg(test)]
pub fn check_at_terminator(buf: &[u8]) -> Option<(bool, String)> {
    let text = String::from_utf8_lossy(buf).to_string();
    let norm = text.replace('\r', "\n");
    if !norm.ends_with('\n') {
        return None;
    }
    for line in norm.lines().rev() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        return is_final_result_line(t).map(|ok| (ok, text));
    }
    None
}

pub(super) fn is_unsolicited_urc_for(command: &str, trimmed_line: &str) -> bool {
    const ALWAYS_URC_PREFIXES: &[&str] = &[
        "+QIND:", "+CMTI:", "+CMT:", "+CBM:", "+CDS:", "+CRING:",
    ];
    const ALWAYS_URC_EXACT: &[&str] = &[
        "RING", "RDY", "APP RDY", "SMS DONE", "PB DONE", "CALL READY",
    ];
    let line_up = trimmed_line.to_ascii_uppercase();
    if ALWAYS_URC_EXACT.iter().any(|u| line_up == *u)
        || ALWAYS_URC_PREFIXES.iter().any(|p| line_up.starts_with(p))
    {
        return true;
    }
    const GATED_URCS: &[(&str, &str)] = &[
        ("+CREG:", "+CREG"),
        ("+CGREG:", "+CGREG"),
        ("+CEREG:", "+CEREG"),
        ("+C5GREG:", "+C5GREG"),
        ("+QNWINFO:", "+QNWINFO"),
        ("+QSIMSTAT:", "+QSIMSTAT"),
        ("+CPIN:", "+CPIN"),
        ("+QUIMSLOT:", "+QUIMSLOT"),
        ("+CFUN:", "+CFUN"),
    ];
    let cmd_up = command.to_ascii_uppercase();
    GATED_URCS
        .iter()
        .any(|(prefix, tag)| line_up.starts_with(prefix) && !cmd_up.contains(tag))
}

pub fn clean_at_body(command: &str, raw: &str) -> String {
    let cmd_trim = command.trim();
    let norm = raw.replace('\r', "");
    let mut lines: Vec<&str> = Vec::new();
    let mut skipped_echo = false;
    for line in norm.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if !skipped_echo && t.eq_ignore_ascii_case(cmd_trim) {
            skipped_echo = true;
            continue;
        }
        if t == "OK" {
            continue;
        }
        if is_unsolicited_urc_for(cmd_trim, t) {
            continue;
        }
        lines.push(line.trim_end());
    }
    lines.join("\n")
}

pub(super) fn make_response(command: &str, ok: bool, raw: String, started: Instant) -> AtResponse {
    let body = clean_at_body(command, &raw);
    AtResponse {
        command: command.to_string(),
        raw,
        body,
        ok,
        latency_ms: started.elapsed().as_millis() as u64,
    }
}

