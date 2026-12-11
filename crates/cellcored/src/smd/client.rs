use std::{
    cmp::Ordering,
    collections::BinaryHeap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering},
    },
    time::Duration,
};

use tokio::sync::{mpsc, oneshot};

use super::{
    AtResponse, Opener, Priority,
    actor::Actor,
    framer::Framer,
    stats::SmdStats,
    transport::open_device_rotating,
};

pub(super) enum WorkKind {
    Single {
        command: String,
        timeout: Duration,
        /// Fixed at enqueue time for callers whose timeout covers the wait in
        /// the queue too (`exec_within`); otherwise counted from dequeue.
        deadline: Option<tokio::time::Instant>,
        reply: oneshot::Sender<Result<AtResponse, String>>,
    },
    Batch {
        commands: Vec<(String, Duration)>,
        reply: oneshot::Sender<Vec<Result<AtResponse, String>>>,
    },
    Pdu {
        cmgs_cmd: String,
        hex_pdu: String,
        timeout: Duration,
        reply: oneshot::Sender<Result<AtResponse, String>>,
    },
}

pub(super) struct QueuedRequest {
    pub(super) priority: Priority,
    pub(super) seq: u64,
    pub(super) work: WorkKind,
}

impl PartialEq for QueuedRequest {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.seq == other.seq
    }
}

impl Eq for QueuedRequest {}

impl PartialOrd for QueuedRequest {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for QueuedRequest {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse order for max-heap -> lowest Priority enum value pops first, then earliest seq
        other
            .priority
            .cmp(&self.priority)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

#[derive(Clone)]
pub struct SmdClient {
    pub(super) tx: mpsc::UnboundedSender<QueuedRequest>,
    pub(super) seq: Arc<AtomicU64>,
    #[allow(dead_code)]
    pub(super) healthy: Arc<AtomicBool>,
    pub(super) stats: Arc<SmdStats>,
}

impl SmdClient {
    pub fn spawn(device: impl Into<String>) -> Self {
        let device = device.into();
        let mut attempt = 0usize;
        Self::spawn_with_opener(Box::new(move || {
            let res = open_device_rotating(&device, attempt);
            attempt = attempt.wrapping_add(1);
            res
        }))
    }

    /// Spawn the AT actor on an arbitrary fd source (tests use a socketpair).
    pub fn spawn_with_opener(opener: Opener) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let healthy = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(SmdStats::default());
        let actor = Actor {
            opener,
            req_rx: rx,
            req_closed: false,
            heap: BinaryHeap::new(),
            port: None,
            framer: Framer::default(),
            healthy: Arc::clone(&healthy),
            stats: Arc::clone(&stats),
            probe_seq: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
                % 1_000_000_000,
            probe_sent: None,
            sync_gen: 0,
            restore_echo_off: false,
            echo_restore_refusals: 0,
            echo_restore_refused_gen: None,
            unresponsive: false,
            consecutive_resync_failures: 0,
            last_latency_us: 0,
            consecutive_timeouts: 0,
        };
        tokio::spawn(actor.run());
        Self {
            tx,
            seq: Arc::new(AtomicU64::new(1)),
            healthy,
            stats,
        }
    }

    #[allow(dead_code)]
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(AtomicOrdering::Relaxed)
    }

    pub fn stats(&self) -> &SmdStats {
        &self.stats
    }

    fn enqueue(&self, req: QueuedRequest) -> Result<(), ()> {
        self.stats.queued.fetch_add(1, AtomicOrdering::Relaxed);
        self.tx.send(req).map_err(|_| self.stats.dequeued())
    }

    /// `timeout` bounds the command once it reaches the channel.
    pub async fn exec(
        &self,
        command: impl Into<String>,
        priority: Priority,
        timeout: Duration,
    ) -> Result<AtResponse, String> {
        self.exec_single(command.into(), priority, timeout, None).await
    }

    /// Like [`exec`](Self::exec), but `timeout` is the caller's whole budget,
    /// queue wait included: a request still queued at its deadline fails
    /// without ever being written to the modem.
    pub async fn exec_within(
        &self,
        command: impl Into<String>,
        priority: Priority,
        timeout: Duration,
    ) -> Result<AtResponse, String> {
        let command = command.into();
        let deadline = tokio::time::Instant::now() + timeout;
        // The actor drops the request unsent if it is dequeued after the
        // deadline; the caller does not wait for that to happen.
        match tokio::time::timeout_at(
            deadline + Duration::from_millis(50),
            self.exec_single(command.clone(), priority, timeout, Some(deadline)),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(format!("AT command timed out ({}) waiting for the AT channel", command.trim())),
        }
    }

    async fn exec_single(
        &self,
        command: String,
        priority: Priority,
        timeout: Duration,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<AtResponse, String> {
        self.exec_single_inner(
            command,
            priority,
            timeout,
            deadline,
            crate::dataplane::is_native_mode(),
        )
        .await
    }

    pub(super) async fn exec_single_inner(
        &self,
        command: String,
        priority: Priority,
        timeout: Duration,
        deadline: Option<tokio::time::Instant>,
        native_mode: bool,
    ) -> Result<AtResponse, String> {
        let command = sanitize_at_command(&command)?;
        if native_mode && is_qcmap_dependent_at_cmd(&command) {
            return Err(qcmap_unavailable_err(&command));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let seq = self.seq.fetch_add(1, AtomicOrdering::Relaxed);
        self.enqueue(QueuedRequest {
            priority,
            seq,
            work: WorkKind::Single {
                command,
                timeout,
                deadline,
                reply: reply_tx,
            },
        })
        .map_err(|_| "SMD actor stopped".to_string())?;
        reply_rx
            .await
            .map_err(|_| "SMD reply channel dropped".to_string())?
    }

    pub async fn exec_batch(
        &self,
        commands: Vec<(String, Duration)>,
        priority: Priority,
    ) -> Result<Vec<Result<AtResponse, String>>, String> {
        self.exec_batch_inner(commands, priority, crate::dataplane::is_native_mode())
            .await
    }

    pub(super) async fn exec_batch_inner(
        &self,
        commands: Vec<(String, Duration)>,
        priority: Priority,
        native_mode: bool,
    ) -> Result<Vec<Result<AtResponse, String>>, String> {
        let mut cleaned = Vec::with_capacity(commands.len());
        for (cmd, dur) in commands {
            cleaned.push((sanitize_at_command(&cmd)?, dur));
        }

        if !native_mode {
            let (reply_tx, reply_rx) = oneshot::channel();
            let seq = self.seq.fetch_add(1, AtomicOrdering::Relaxed);
            self.enqueue(QueuedRequest {
                priority,
                seq,
                work: WorkKind::Batch {
                    commands: cleaned,
                    reply: reply_tx,
                },
            })
            .map_err(|_| "SMD actor stopped".to_string())?;
            return reply_rx
                .await
                .map_err(|_| "SMD batch reply channel dropped".to_string());
        }

        let total = cleaned.len();
        let mut out: Vec<Option<Result<AtResponse, String>>> = vec![None; total];
        let mut pass_idx = Vec::with_capacity(total);
        let mut pass_cmds = Vec::with_capacity(total);
        for (idx, (cmd, dur)) in cleaned.into_iter().enumerate() {
            if is_qcmap_dependent_at_cmd(&cmd) {
                out[idx] = Some(Err(qcmap_unavailable_err(&cmd)));
            } else {
                pass_idx.push(idx);
                pass_cmds.push((cmd, dur));
            }
        }

        if !pass_cmds.is_empty() {
            let (reply_tx, reply_rx) = oneshot::channel();
            let seq = self.seq.fetch_add(1, AtomicOrdering::Relaxed);
            self.enqueue(QueuedRequest {
                priority,
                seq,
                work: WorkKind::Batch {
                    commands: pass_cmds,
                    reply: reply_tx,
                },
            })
            .map_err(|_| "SMD actor stopped".to_string())?;
            let replies = reply_rx
                .await
                .map_err(|_| "SMD batch reply channel dropped".to_string())?;
            for (idx, res) in pass_idx.into_iter().zip(replies) {
                out[idx] = Some(res);
            }
        }

        Ok(out
            .into_iter()
            .map(|slot| slot.unwrap_or_else(|| Err("SMD batch reply truncated".into())))
            .collect())
    }

    pub async fn exec_pdu(
        &self,
        cmgs_cmd: impl Into<String>,
        hex_pdu: impl Into<String>,
        priority: Priority,
        timeout: Duration,
    ) -> Result<AtResponse, String> {
        let cmgs_cmd = sanitize_at_command(&cmgs_cmd.into())?;
        let hex_pdu = hex_pdu.into().trim().to_string();
        if hex_pdu.is_empty() || !hex_pdu.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid SMS PDU hex payload".into());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let seq = self.seq.fetch_add(1, AtomicOrdering::Relaxed);
        self
            .enqueue(QueuedRequest {
                priority,
                seq,
                work: WorkKind::Pdu {
                    cmgs_cmd,
                    hex_pdu,
                    timeout,
                    reply: reply_tx,
                },
            })
            .map_err(|_| "SMD actor stopped".to_string())?;
        reply_rx
            .await
            .map_err(|_| "SMD PDU reply channel dropped".to_string())?
    }
}

pub(crate) fn is_qcmap_dependent_at_cmd(cmd: &str) -> bool {
    const PREFIXES: &[&str] = &["+QMAP", "+QMAPWAC", "+QDMZ", "+QIP6CFG"];
    let bytes = cmd.as_bytes();
    let mut in_quotes = false;
    let mut start = 0usize;
    for i in 0..=bytes.len() {
        let at_end = i == bytes.len();
        if !at_end && bytes[i] == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        if at_end || (!in_quotes && bytes[i] == b';') {
            let seg = cmd[start..i].trim();
            start = i + 1;
            if seg.is_empty() {
                continue;
            }
            let body = if seg.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("AT")) {
                seg.get(2..).unwrap_or("").trim_start()
            } else {
                seg
            };
            for &pfx in PREFIXES {
                if body
                    .get(..pfx.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(pfx))
                {
                    match body.as_bytes().get(pfx.len()) {
                        None | Some(b'=') | Some(b'?') | Some(b' ') | Some(b'\t') => return true,
                        _ => {}
                    }
                }
            }
        }
    }
    false
}

pub(super) fn qcmap_unavailable_err(cmd: &str) -> String {
    format!("{cmd} unavailable while QCMAP is stopped in Native mode")
}

pub fn sanitize_at_command(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("Invalid AT command length".into());
    }
    if !trimmed.is_ascii() {
        return Err("AT command must contain only ASCII characters".into());
    }
    if trimmed
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == 0x1a || (b.is_ascii_control() && b != b'\t'))
    {
        return Err("Invalid control character in AT command".into());
    }
    Ok(trimmed.to_string())
}


