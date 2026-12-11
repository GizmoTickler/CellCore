use std::{
    collections::BinaryHeap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
    time::{Duration, Instant},
};

use tokio::sync::mpsc;

use super::{
    AtResponse, DRAIN_MAX, DRAIN_QUIET, ECHO_RESTORE_ATTEMPTS, MAX_CONSECUTIVE_RESYNC_FAILURES,
    NOT_SENT, Opener, PREEMPT_GRACE, PROBE_ECHO_ON_WAIT, PROBE_RETRY, Priority,
    RESYNC_PROBE_PREFIX, STALE_TTL, UNAWAITED_REPLY_MAX, UNAWAITED_REPLY_MIN, never_sent,
    client::{QueuedRequest, WorkKind},
    framer::{Framer, make_response},
    stats::SmdStats,
    transport::{Port, RxEvent},
};

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

pub(super) struct Actor {
    pub(super) opener: Opener,
    pub(super) req_rx: mpsc::UnboundedReceiver<QueuedRequest>,
    pub(super) req_closed: bool,
    pub(super) heap: BinaryHeap<QueuedRequest>,
    pub(super) port: Option<Port>,
    pub(super) framer: Framer,
    pub(super) healthy: Arc<AtomicBool>,
    pub(super) stats: Arc<SmdStats>,
    /// Nonce source for resync probes.
    pub(super) probe_seq: u64,
    /// When the outstanding resync probe was written.
    pub(super) probe_sent: Option<Instant>,
    /// Counts the times the line came back in step: a probe answered (in a
    /// command's resync or while idle) or the port (re)opened.
    pub(super) sync_gen: u64,
    /// Echo was off before a probe turned it on: switch it off again once in
    /// sync. Kept across failed resyncs and port reopens (echo is modem
    /// state, not fd state). Cleared when `ATE0` is answered `OK`, or when it
    /// has been refused `ECHO_RESTORE_ATTEMPTS` times.
    pub(super) restore_echo_off: bool,
    /// `ATE0` refusals in a row while `restore_echo_off` is set.
    pub(super) echo_restore_refusals: u32,
    /// `sync_gen` at the last refusal: `ATE0` is retried after the next
    /// resync, not before every command.
    pub(super) echo_restore_refused_gen: Option<u64>,
    /// The outstanding resync probe went unanswered for a whole command
    /// budget. Set only by a resync that timed out; cleared when a fresh
    /// probe is sent, when the line is found in sync (in a resync or by
    /// `absorb_idle`), when a command is answered on an in-sync line, and when
    /// the port breaks or is reopened.
    pub(super) unresponsive: bool,
    /// Consecutive resync timeouts on the current open fd. At `>= MAX_CONSECUTIVE_RESYNC_FAILURES`,
    /// the fd is treated as wedged and reopened via `mark_broken`.
    pub(super) consecutive_resync_failures: u32,
    /// Round trip of the most recently completed command in µs
    /// (`AtResponse` only carries whole milliseconds).
    pub(super) last_latency_us: u64,
    /// Consecutive AT command timeouts in `send_and_wait` on the current open fd.
    pub(super) consecutive_timeouts: u32,
}

pub(super) enum WaitOutcome {
    Done(bool, String),
    Prompt,
    TimedOut,
    Preempted,
    Broken(String),
}

impl Actor {
    pub(super) async fn run(mut self) {
        loop {
            if self.heap.is_empty() {
                if self.req_closed {
                    break;
                }
                match self.req_rx.recv().await {
                    Some(item) => self.heap.push(item),
                    None => break,
                }
            }
            self.pull_pending();
            let Some(req) = self.heap.pop() else {
                continue;
            };
            self.execute(req, true).await;
        }
    }

    pub(super) fn pull_pending(&mut self) {
        while let Ok(more) = self.req_rx.try_recv() {
            self.heap.push(more);
        }
    }

    pub(super) fn has_preemptor(&self, current: Priority) -> bool {
        current > Priority::Emergency
            && self.heap.peek().is_some_and(|r| r.priority == Priority::Emergency)
    }

    pub(super) fn has_batch_preemptor(&self, current: Priority) -> bool {
        self.heap.peek().is_some_and(|r| r.priority < current)
    }

    pub(super) async fn execute(&mut self, req: QueuedRequest, allow_yield: bool) {
        self.execute_inner(req, allow_yield).await;
        self.stats.dequeued();
    }

    pub(super) async fn execute_inner(&mut self, req: QueuedRequest, allow_yield: bool) {
        let prio = req.priority;
        match req.work {
            WorkKind::Single {
                command,
                timeout,
                deadline,
                reply,
            } => {
                let deadline = deadline.unwrap_or_else(|| tokio::time::Instant::now() + timeout);
                // Emergency commands (Route10 actions) are delivered even when
                // the channel cannot be resynchronised in time, as before. The
                // final code of such a command is waited for (by the resync
                // that follows) for its own timeout, clamped.
                let must_send = (prio == Priority::Emergency)
                    .then(|| timeout.clamp(UNAWAITED_REPLY_MIN, UNAWAITED_REPLY_MAX));
                let res = self.exec_one(&command, deadline, prio, allow_yield, must_send).await;
                let _ = reply.send(res);
            }
            WorkKind::Batch { commands, reply } => {
                let mut results = Vec::with_capacity(commands.len());
                let mut failed = false;
                for (cmd, timeout) in commands {
                    if allow_yield {
                        // Chunking: higher-priority (Emergency / Interactive) work runs between batch items.
                        self.run_batch_preemptors(prio).await;
                    }
                    if failed && self.still_unresponsive() {
                        // The modem did not answer a resync probe: do not spend
                        // every remaining item's timeout on a dead line (the
                        // queue behind this batch would wait for all of them).
                        results.push(Err(format!("AT command skipped ({cmd}): AT channel unresponsive")));
                        continue;
                    }
                    let deadline = tokio::time::Instant::now() + timeout;
                    let res = self.exec_one(&cmd, deadline, prio, allow_yield, None).await;
                    failed |= res.is_err();
                    results.push(res);
                }
                let _ = reply.send(results);
            }
            WorkKind::Pdu {
                cmgs_cmd,
                hex_pdu,
                timeout,
                reply,
            } => {
                let res = self.exec_pdu(&cmgs_cmd, &hex_pdu, timeout).await;
                self.record(&res);
                let _ = reply.send(res);
            }
        }
    }

    pub(super) async fn run_batch_preemptors(&mut self, current: Priority) {
        self.pull_pending();
        while self.has_batch_preemptor(current) {
            let Some(r) = self.heap.pop() else { break };
            // Strictly higher priority (< current) bounds recursion to at most 3 levels
            // while keeping Emergency preemption active for Interactive/Telemetry preemptors
            // (so a slow console command that preempted a telemetry batch still yields to
            // an arriving Emergency command within PREEMPT_GRACE).
            let allow_yield = r.priority > Priority::Emergency;
            Box::pin(self.execute(r, allow_yield)).await;
            self.pull_pending();
        }
    }

    pub(super) async fn ensure_port(&mut self) -> Result<(), String> {
        if self.port.is_some() {
            return Ok(());
        }
        let reopening_after_failure = self.stats.silent_since_ms.load(AtomicOrdering::Relaxed) != 0;
        let res = (self.opener)()
            .inspect(|&fd| {
                if reopening_after_failure {
                    // Drop whatever the previous, wedged fd left queued in the
                    // driver in either direction. Best effort: a channel that
                    // is not a tty answers ENOTTY, which changes nothing.
                    unsafe {
                        libc::tcflush(fd, libc::TCIOFLUSH);
                    }
                }
            })
            .and_then(Port::start);
        match res {
            Ok(p) => {
                self.port = Some(p);
                // A fresh fd: nothing is owed on it and no probe is outstanding.
                // `restore_echo_off` is kept: a previous probe may have left the
                // modem's echo on; the restore is attempted before the next
                // command (see `restore_echo`).
                self.framer = Framer::default();
                self.probe_sent = None;
                self.unresponsive = false;
                self.consecutive_resync_failures = 0;
                self.consecutive_timeouts = 0;
                // A fresh start: a pending echo restore is tried again.
                self.sync_gen += 1;
                self.healthy.store(true, AtomicOrdering::Relaxed);
                self.stats.port_opens.fetch_add(1, AtomicOrdering::Relaxed);
                self.stats.signal_queries_down.store(false, AtomicOrdering::Relaxed);
                crate::telemetry::reset_compound_rf_cache();
                Ok(())
            }
            Err(e) => {
                self.healthy.store(false, AtomicOrdering::Relaxed);
                self.stats.note_failed_cycle();
                tokio::time::sleep(Duration::from_millis(250)).await;
                Err(e)
            }
        }
    }

    /// Consume whatever is already buffered (idle URCs, late replies of
    /// abandoned commands) without blocking.
    pub(super) fn absorb_idle(&mut self) -> Result<(), String> {
        let Some(port) = self.port.as_mut() else {
            return Ok(());
        };
        loop {
            match port.rx.try_recv() {
                Ok(RxEvent::Bytes(b)) => {
                    let _ = self.framer.feed(&b);
                }
                Ok(RxEvent::Broken(e)) => return Err(e),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => return Err("RX channel closed".into()),
            }
        }
        if self.framer.syncing() {
            // (A partial line may be the start of the probe echo: keep it.)
        } else {
            self.framer.clear_partial();
            // A probe answered while nothing was in flight is as good as one
            // answered while a command waited for it.
            self.note_in_sync();
        }
        Ok(())
    }

    /// If the line is in step, no probe is outstanding, so the channel is
    /// not unresponsive whatever the last probe did.
    pub(super) fn note_in_sync(&mut self) {
        if self.framer.in_sync() {
            let probe_answered = self.probe_sent.take().is_some();
            if probe_answered {
                self.sync_gen += 1;
                self.stats.note_answered();
            }
            if probe_answered || self.unresponsive {
                self.healthy.store(true, AtomicOrdering::Relaxed);
            }
            self.unresponsive = false;
            self.consecutive_resync_failures = 0;
        }
    }

    /// Whether the channel is still unresponsive, judged after consuming what
    /// the modem has sent meanwhile (a late probe answer clears it).
    pub(super) fn still_unresponsive(&mut self) -> bool {
        if self.unresponsive
            && let Err(e) = self.absorb_idle()
        {
            // The port is gone; the next item reopens it.
            let _ = self.mark_broken(&e);
        }
        self.unresponsive
    }

    pub(super) fn mark_broken(&mut self, err: &str) -> String {
        // The reader has exited (EOF / read error), so dropping the port
        // cannot close an fd under a blocked read. Reopen on next request.
        self.port = None;
        // Its outstanding probe died with it: unresponsiveness is re-judged on
        // the reopened port.
        self.probe_sent = None;
        self.unresponsive = false;
        self.consecutive_resync_failures = 0;
        self.consecutive_timeouts = 0;
        self.healthy.store(false, AtomicOrdering::Relaxed);
        self.stats.note_failed_cycle();
        format!("Broken SMD stream: {err}")
    }

    pub(super) async fn wait_response(
        &mut self,
        deadline: tokio::time::Instant,
        preempt: Option<(Priority, Instant)>,
        want_prompt: bool,
    ) -> WaitOutcome {
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return WaitOutcome::TimedOut;
            }
            let slice = (deadline - now).min(Duration::from_millis(250));
            let Some(port) = self.port.as_mut() else {
                return WaitOutcome::Broken("port closed".into());
            };
            tokio::select! {
                biased;
                ev = port.rx.recv() => match ev {
                    Some(RxEvent::Bytes(b)) => {
                        if let Some((ok, raw)) = self.framer.feed(&b) {
                            return WaitOutcome::Done(ok, raw);
                        }
                        if want_prompt && self.framer.take_prompt() {
                            return WaitOutcome::Prompt;
                        }
                    }
                    Some(RxEvent::Broken(e)) => return WaitOutcome::Broken(e),
                    None => return WaitOutcome::Broken("RX channel closed".into()),
                },
                req = self.req_rx.recv(), if !self.req_closed => match req {
                    Some(r) => self.heap.push(r),
                    None => self.req_closed = true,
                },
                _ = tokio::time::sleep(slice) => {}
            }
            if let Some((prio, started)) = preempt
                && started.elapsed() >= PREEMPT_GRACE
            {
                self.pull_pending();
                if self.has_preemptor(prio) {
                    return WaitOutcome::Preempted;
                }
            }
        }
    }

    /// After giving up on a command: keep reading until the line has been
    /// quiet for `DRAIN_QUIET` (at most `DRAIN_MAX`), so a late reply that
    /// arrives meanwhile is consumed here. Anything later is handled by the
    /// resync before the next command. The port is NOT reopened.
    pub(super) async fn drain_until_quiet(&mut self) -> Option<String> {
        let hard = tokio::time::Instant::now() + DRAIN_MAX;
        loop {
            if self.framer.stale_count() == 0 {
                return None;
            }
            let now = tokio::time::Instant::now();
            if now >= hard {
                return None;
            }
            let wait = DRAIN_QUIET.min(hard - now);
            let port = self.port.as_mut()?;
            match tokio::time::timeout(wait, port.rx.recv()).await {
                Ok(Some(RxEvent::Bytes(b))) => {
                    let _ = self.framer.feed(&b);
                }
                Ok(Some(RxEvent::Broken(e))) => return Some(e),
                Ok(None) => return Some("RX channel closed".into()),
                Err(_) => return None, // quiet
            }
        }
    }

    pub(super) async fn exec_one(
        &mut self,
        command: &str,
        deadline: tokio::time::Instant,
        prio: Priority,
        allow_preempt: bool,
        must_send: Option<Duration>,
    ) -> Result<AtResponse, String> {
        let began = Instant::now();
        let res = self.exec_one_inner(command, deadline, prio, allow_preempt, must_send).await;
        self.record(&res);
        match &res {
            Ok(r) => self.stats.observe_command(command, self.last_latency_us, r.ok),
            // Not answered: the time spent waiting is what it cost.
            Err(e) if !never_sent(e) => {
                self.stats.observe_command(command, began.elapsed().as_micros() as u64, false)
            }
            Err(_) => {}
        }
        res
    }

    /// Read until `done(&framer)` holds, the deadline passes, the line breaks
    /// or (with `preempt`) Emergency work is waiting.
    pub(super) async fn wait_framer(
        &mut self,
        deadline: tokio::time::Instant,
        preempt: Option<(Priority, Instant)>,
        done: impl Fn(&Framer) -> bool,
    ) -> WaitOutcome {
        loop {
            if done(&self.framer) {
                return WaitOutcome::Done(true, String::new());
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return WaitOutcome::TimedOut;
            }
            let mut slice = (deadline - now).min(Duration::from_millis(250));
            if let Some(at) = self.framer.sync_give_up_at() {
                // Re-check `done` as soon as the sync can become overdue.
                slice = slice.min(at.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)));
            }
            let Some(port) = self.port.as_mut() else {
                return WaitOutcome::Broken("port closed".into());
            };
            tokio::select! {
                biased;
                ev = port.rx.recv() => match ev {
                    Some(RxEvent::Bytes(b)) => {
                        let _ = self.framer.feed(&b);
                    }
                    Some(RxEvent::Broken(e)) => return WaitOutcome::Broken(e),
                    None => return WaitOutcome::Broken("RX channel closed".into()),
                },
                req = self.req_rx.recv(), if !self.req_closed => match req {
                    Some(r) => self.heap.push(r),
                    None => self.req_closed = true,
                },
                _ = tokio::time::sleep(slice) => {}
            }
            if let Some((prio, started)) = preempt
                && started.elapsed() >= PREEMPT_GRACE
            {
                self.pull_pending();
                if self.has_preemptor(prio) {
                    return WaitOutcome::Preempted;
                }
            }
        }
    }

    pub(super) async fn write_raw(&mut self, data: Vec<u8>) -> Result<(), String> {
        let res = match self.port.as_ref() {
            Some(p) => p.write(data).await,
            None => Err("SMD write error: port closed".into()),
        };
        if res.is_err() {
            self.healthy.store(false, AtomicOrdering::Relaxed);
        }
        res
    }

    /// Bring the line back in step after a dropped, late, stuck or garbled
    /// reply, within `deadline`.
    ///
    /// The sequence written on the shared SMD port (nothing else is written
    /// while it runs; the actor owns the port):
    ///
    /// 1. `ATE1`, unless echo is already known to be on. The probe only works
    ///    if the modem echoes it. If echo was known to be off,
    ///    `restore_echo_off` is set so that step 4 switches it off again.
    ///    Waited for at most `PROBE_ECHO_ON_WAIT` (its reply is discarded by
    ///    the sync anyway).
    /// 2. `AT+QMRESYNC=<nonce>`, the probe. The modem does not know it and
    ///    answers `ERROR`; only its echo matters: the nonce makes that echo a
    ///    line no earlier command can produce. [`Framer::start_sync`] states
    ///    what reading it (and the final codes owed after it) guarantees. A
    ///    probe still unanswered is reused (not re-sent) for `PROBE_RETRY`,
    ///    unless an Emergency command written behind it is overdue
    ///    ([`Framer::sync_overdue`]): then a fresh probe is sent at once,
    ///    within the same `deadline`. A stuck modem so receives at most one
    ///    probe per `PROBE_RETRY` plus one per Emergency command written
    ///    behind a probe.
    /// 3. Wait for the sync within `deadline`. If it does not complete the
    ///    channel is marked unresponsive and the command is not written
    ///    (except Emergency singles, see `exec_one_inner`). The probe stays
    ///    outstanding: its answer is picked up later, by the next command or
    ///    while the actor is idle (`absorb_idle`), which clears the flag.
    /// 4. On an in-sync line, `ATE0` if a probe turned echo on
    ///    ([`Actor::restore_echo`]). `resync` runs before every command and
    ///    reaches this step whenever the line is in sync, so a pending restore
    ///    is considered after a probe answered in this call, before the next
    ///    command when an earlier resync failed (timeout, preemption) and its
    ///    probe was answered later, and on a reopened port; it is written
    ///    unless `ATE0` was refused since the last resync. `ATE0` is never
    ///    written on a line that is not in sync: its echo/`OK` would then be
    ///    indistinguishable from older output.
    ///
    /// `Err` carries the kind of failure: a `WaitOutcome::TimedOut`,
    /// `Preempted` or `Broken`.
    pub(super) async fn resync(
        &mut self,
        deadline: tokio::time::Instant,
        preempt: Option<(Priority, Instant)>,
    ) -> Result<(), WaitOutcome> {
        while !self.framer.in_sync() {
            let reuse = self.framer.syncing()
                && self.probe_sent.is_some_and(|t| t.elapsed() < PROBE_RETRY)
                && !self.framer.sync_overdue(Instant::now());
            if !reuse {
                self.probe_seq = self.probe_seq.wrapping_add(1);
                let probe = format!("{RESYNC_PROBE_PREFIX}{}", self.probe_seq);
                let echo = self.framer.echo_state();
                if echo == Some(false) && !self.restore_echo_off {
                    self.restore_echo_off = true;
                    self.echo_restore_refusals = 0;
                    self.echo_restore_refused_gen = None;
                }
                self.framer.start_sync(&probe);
                self.probe_sent = Some(Instant::now());
                // A fresh probe has not gone unanswered yet.
                self.unresponsive = false;
                if echo != Some(true) {
                    // Step 1: echo on, so the probe's echo is seen.
                    if let Err(e) = self.write_raw(b"ATE1\r\n".to_vec()).await {
                        return Err(WaitOutcome::Broken(e));
                    }
                    let seen = self.framer.finals_seen();
                    let until = deadline.min(tokio::time::Instant::now() + PROBE_ECHO_ON_WAIT);
                    match self.wait_framer(until, preempt, |f| f.finals_seen() > seen || !f.syncing()).await {
                        WaitOutcome::Broken(e) => return Err(WaitOutcome::Broken(e)),
                        WaitOutcome::Preempted => return Err(WaitOutcome::Preempted),
                        _ => {}
                    }
                }
                // Step 2: the probe.
                if let Err(e) = self.write_raw(format!("{probe}\r\n").into_bytes()).await {
                    return Err(WaitOutcome::Broken(e));
                }
            }
            // Step 3. Done also when the sync turned overdue: the loop then
            // sends a fresh probe.
            match self
                .wait_framer(deadline, preempt, |f| !f.syncing() || f.sync_overdue(Instant::now()))
                .await
            {
                WaitOutcome::Done(..) => {}
                WaitOutcome::TimedOut => {
                    self.unresponsive = true;
                    self.consecutive_resync_failures = self.consecutive_resync_failures.saturating_add(1);
                    self.healthy.store(false, AtomicOrdering::Relaxed);
                    return Err(WaitOutcome::TimedOut);
                }
                other => return Err(other),
            }
        }
        self.note_in_sync();
        // Step 4.
        self.restore_echo(deadline, preempt).await
    }

    /// Switch echo back off if a resync probe turned it on. Only called on an
    /// in-sync line (see [`Actor::resync`], step 4).
    ///
    /// `ATE0` answered `OK` ends the restore. Refused, it is retried once
    /// after each later resync (not before every command), up to
    /// `ECHO_RESTORE_ATTEMPTS` refusals in a row; the modem then keeps echo on
    /// and the framer copes. Not answered (timeout, preemption, broken port),
    /// it stays pending and is retried the next time the line is in sync.
    pub(super) async fn restore_echo(
        &mut self,
        deadline: tokio::time::Instant,
        preempt: Option<(Priority, Instant)>,
    ) -> Result<(), WaitOutcome> {
        if !self.restore_echo_off || self.echo_restore_refused_gen == Some(self.sync_gen) {
            return Ok(());
        }
        // The framer expects the echo if it knows echo is on, and copes with
        // either if it does not (a reopened port).
        match self.send_and_wait("ATE0", deadline, preempt, Instant::now()).await {
            Ok(r) if r.ok => {
                self.restore_echo_off = false;
                self.echo_restore_refusals = 0;
                self.echo_restore_refused_gen = None;
                Ok(())
            }
            Ok(_) => {
                self.echo_restore_refusals += 1;
                if self.echo_restore_refusals >= ECHO_RESTORE_ATTEMPTS {
                    self.restore_echo_off = false;
                    self.echo_restore_refusals = 0;
                    self.echo_restore_refused_gen = None;
                } else {
                    self.echo_restore_refused_gen = Some(self.sync_gen);
                }
                Ok(())
            }
            Err(e) if e.starts_with("Broken") => Err(WaitOutcome::Broken(e)),
            Err(e) if e.starts_with("AT command preempted") => Err(WaitOutcome::Preempted),
            Err(_) => Err(WaitOutcome::TimedOut),
        }
    }

    pub(super) fn record(&self, res: &Result<AtResponse, String>) {
        let st = &self.stats;
        match res {
            Ok(r) => {
                st.note_answered();
                st.commands_total.fetch_add(1, AtomicOrdering::Relaxed);
                st.observe_latency_us(self.last_latency_us);
                if !r.ok {
                    st.at_errors.fetch_add(1, AtomicOrdering::Relaxed);
                }
            }
            Err(e) => {
                let counter = if e.starts_with("AT command timed out") || e.starts_with("Timed out") {
                    st.commands_total.fetch_add(1, AtomicOrdering::Relaxed);
                    &st.timeouts
                } else if e.starts_with("AT command preempted") {
                    st.commands_total.fetch_add(1, AtomicOrdering::Relaxed);
                    &st.preempted
                } else {
                    &st.broken
                };
                // Silence is a command the modem was sent and did not answer,
                // or a port that broke or would not open. Not a command that
                // waited out its budget in the queue behind a long one, one a
                // higher priority displaced, or a stray `>` prompt.
                let not_silence = e.starts_with("AT command preempted")
                    || e.ends_with("before it reached the modem")
                    || e == "Unexpected prompt";
                if !not_silence {
                    st.note_failure();
                }
                counter.fetch_add(1, AtomicOrdering::Relaxed);
            }
        }
    }

    /// `must_send`: write the command even if the line cannot be brought in
    /// step before `deadline`, and wait that long for its final code then.
    pub(super) async fn exec_one_inner(
        &mut self,
        command: &str,
        deadline: tokio::time::Instant,
        prio: Priority,
        allow_preempt: bool,
        must_send: Option<Duration>,
    ) -> Result<AtResponse, String> {
        // Failures before the first byte is written are marked: the modem
        // never saw the command (see [`NOT_SENT`]).
        self.ensure_port().await.map_err(|e| format!("{NOT_SENT}{e}"))?;
        self.framer.prune_stale(Instant::now());
        if let Err(e) = self.absorb_idle() {
            let e = self.mark_broken(&e);
            return Err(format!("{NOT_SENT}{e}"));
        }
        let started = Instant::now();
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("AT command timed out ({command}) before it reached the modem"));
        }
        let preempt = (allow_preempt && prio > Priority::Emergency).then_some((prio, started));
        if let Err(outcome) = self.resync(deadline, preempt).await {
            return Err(match outcome {
                WaitOutcome::Broken(e) => format!("{NOT_SENT}{}", self.mark_broken(&e)),
                WaitOutcome::Preempted => format!("AT command preempted by priority request ({command}) during resync"),
                _ => {
                    if let Some(reply_wait) = must_send {
                        // Delivered behind the outstanding probe (or behind an
                        // abandoned ATE0). The framer is told a reply is owed,
                        // for `reply_wait`: the sync that follows counts this
                        // command's final code as well as the probe's, in
                        // either order, and is given up on (fresh probe) once
                        // `reply_wait` has passed without both. What that
                        // does and does not guarantee: `Framer::start_sync`.
                        if self.write_raw(format!("{command}\r\n").into_bytes()).await.is_ok() {
                            self.framer.expect_unawaited_reply(command, Instant::now(), reply_wait);
                        }
                        if self.consecutive_resync_failures >= MAX_CONSECUTIVE_RESYNC_FAILURES {
                            let _ = self.mark_broken("consecutive QMRESYNC probes failed");
                        }
                        format!("AT command timed out ({command}): AT channel did not resync; command sent without waiting")
                    } else {
                        if self.consecutive_resync_failures >= MAX_CONSECUTIVE_RESYNC_FAILURES {
                            let _ = self.mark_broken("consecutive QMRESYNC probes failed");
                        }
                        format!("AT command timed out ({command}): AT channel did not resync; command not sent")
                    }
                }
            });
        }
        self.send_and_wait(command, deadline, preempt, started).await
    }

    /// Write one command on an in-sync line and wait for its reply.
    pub(super) async fn send_and_wait(
        &mut self,
        command: &str,
        deadline: tokio::time::Instant,
        preempt: Option<(Priority, Instant)>,
        started: Instant,
    ) -> Result<AtResponse, String> {
        self.framer.begin(command);
        if let Err(e) = self.write_raw(format!("{command}\r\n").into_bytes()).await {
            self.framer.abandon(Instant::now() + STALE_TTL);
            return Err(self.mark_broken(&e));
        }
        match self.wait_response(deadline, preempt, false).await {
            WaitOutcome::Done(ok, raw) => {
                // A reply (OK or an error result) on an in-sync line: the
                // channel answers.
                self.unresponsive = false;
                self.consecutive_resync_failures = 0;
                self.consecutive_timeouts = 0;
                self.healthy.store(true, AtomicOrdering::Relaxed);
                self.last_latency_us = started.elapsed().as_micros() as u64;
                Ok(make_response(command, ok, raw, started))
            }
            WaitOutcome::Broken(e) => Err(self.mark_broken(&e)),
            WaitOutcome::Prompt => Err("Unexpected prompt".into()),
            WaitOutcome::TimedOut => {
                // Return at the caller's deadline. Whatever this command still
                // prints is consumed by the resync that precedes the next one.
                self.framer.abandon(Instant::now() + STALE_TTL);
                self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
                if self.consecutive_timeouts >= MAX_CONSECUTIVE_RESYNC_FAILURES {
                    let _ = self.mark_broken("consecutive AT command timeouts");
                }
                Err(format!("AT command timed out ({command})"))
            }
            WaitOutcome::Preempted => {
                // Best-effort abort (V.250: abortable commands stop on any
                // character; a bare CR is ignored by an idle command parser).
                let _ = self.write_raw(b"\r".to_vec()).await;
                self.framer.abandon(Instant::now() + STALE_TTL);
                if let Some(e) = self.drain_until_quiet().await {
                    return Err(self.mark_broken(&e));
                }
                Err(format!("AT command preempted by priority request ({command})"))
            }
        }
    }

    pub(super) async fn exec_pdu(&mut self, cmgs_cmd: &str, hex_pdu: &str, timeout: Duration) -> Result<AtResponse, String> {
        self.ensure_port().await?;
        self.framer.prune_stale(Instant::now());
        if let Err(e) = self.absorb_idle() {
            return Err(self.mark_broken(&e));
        }
        match self.resync(tokio::time::Instant::now() + timeout, None).await {
            Ok(()) => {}
            Err(WaitOutcome::Broken(e)) => return Err(self.mark_broken(&e)),
            Err(_) => {
                if self.consecutive_resync_failures >= MAX_CONSECUTIVE_RESYNC_FAILURES {
                    let _ = self.mark_broken("consecutive QMRESYNC probes failed");
                }
                return Err("Timed out waiting for SMS > prompt: AT channel did not resync".into());
            }
        }
        let started = Instant::now();
        self.framer.begin(cmgs_cmd);
        if let Err(e) = self.write_raw(format!("{cmgs_cmd}\r").into_bytes()).await {
            self.framer.abandon(Instant::now() + STALE_TTL);
            return Err(self.mark_broken(&e));
        }
        let prompt_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        match self.wait_response(prompt_deadline, None, true).await {
            WaitOutcome::Prompt => {}
            WaitOutcome::Done(ok, raw) => {
                self.last_latency_us = started.elapsed().as_micros() as u64;
                return Ok(make_response(cmgs_cmd, ok, raw, started));
            }
            WaitOutcome::Broken(e) => return Err(self.mark_broken(&e)),
            WaitOutcome::TimedOut | WaitOutcome::Preempted => {
                let _ = self.write_raw(vec![0x1b]).await;
                self.framer.abandon(Instant::now() + STALE_TTL);
                let _ = self.drain_until_quiet().await;
                return Err("Timed out waiting for SMS > prompt".into());
            }
        }
        self.framer.begin_pdu_body(hex_pdu);
        if let Err(e) = self.write_raw(format!("{hex_pdu}\x1a").into_bytes()).await {
            self.framer.abandon(Instant::now() + STALE_TTL);
            return Err(self.mark_broken(&e));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        match self.wait_response(deadline, None, false).await {
            WaitOutcome::Done(ok, raw) => {
                self.last_latency_us = started.elapsed().as_micros() as u64;
                Ok(make_response(cmgs_cmd, ok, raw, started))
            }
            WaitOutcome::Broken(e) => Err(self.mark_broken(&e)),
            _ => {
                self.framer.abandon(Instant::now() + STALE_TTL);
                let _ = self.drain_until_quiet().await;
                Err("Timed out waiting for SMS submit confirmation".into())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Direct (daemon not running) synchronous session for the CLI
// ---------------------------------------------------------------------------

