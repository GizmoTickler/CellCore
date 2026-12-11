use super::*;

#[test]
fn at_terminator_and_clean_body() {
    let raw = b"AT+QGMR\r\nRM551EGL00AAR02A02M8G_01.001.01.001\r\n\r\nOK\r\n";
    let (ok, text) = check_at_terminator(raw).expect("terminator detected");
    assert!(ok);
    assert_eq!(
        clean_at_body("AT+QGMR", &text),
        "RM551EGL00AAR02A02M8G_01.001.01.001"
    );

    let err_raw = b"AT+BAD\r\n+CME ERROR: 100\r\n";
    let (ok2, _) = check_at_terminator(err_raw).expect("error terminator");
    assert!(!ok2);
}

#[test]
fn clean_at_body_strips_unsolicited_urcs_but_keeps_command_replies() {
    let storm = "AT+CFUN?\r\n+QIND: \"csq\",20,99\r\n+CMTI: \"ME\",9\r\n+CREG: 1\r\n+QNWINFO: \"FDD LTE\"\r\n+CFUN: 1\r\nOK\r\n";
    assert_eq!(clean_at_body("AT+CFUN?", storm), "+CFUN: 1");

    let ati = "ATI\r\n+QIND: \"nwscanmode\",1\r\nQuectel\r\nRM551E-GL\r\nOK\r\n";
    assert_eq!(clean_at_body("ATI", ati), "Quectel\nRM551E-GL");

    let creg = "AT+CREG?\r\n+QIND: \"csq\",20,99\r\n+CREG: 0,1\r\nOK\r\n";
    assert_eq!(clean_at_body("AT+CREG?", creg), "+CREG: 0,1");

    let qnw = "AT+QNWINFO\r\n+CREG: 1\r\n+QNWINFO: \"TDD NR5G\",\"310260\",\"NR5G BAND 41\",521310\r\nOK\r\n";
    assert_eq!(
        clean_at_body("AT+QNWINFO", qnw),
        "+QNWINFO: \"TDD NR5G\",\"310260\",\"NR5G BAND 41\",521310"
    );
}

#[test]
fn priority_queue_pops_lowest_enum_first() {
    let mut heap = BinaryHeap::new();
    let (tx1, _rx1) = oneshot::channel();
    let (tx2, _rx2) = oneshot::channel();
    let (tx3, _rx3) = oneshot::channel();
    heap.push(QueuedRequest {
        priority: Priority::Background,
        seq: 1,
        work: WorkKind::Single {
            command: "BG".into(),
            timeout: Duration::from_secs(1),
            deadline: None,
            reply: tx1,
        },
    });
    heap.push(QueuedRequest {
        priority: Priority::Emergency,
        seq: 2,
        work: WorkKind::Single {
            command: "EM".into(),
            timeout: Duration::from_secs(1),
            deadline: None,
            reply: tx2,
        },
    });
    heap.push(QueuedRequest {
        priority: Priority::Interactive,
        seq: 3,
        work: WorkKind::Single {
            command: "UI".into(),
            timeout: Duration::from_secs(1),
            deadline: None,
            reply: tx3,
        },
    });
    let p1 = match heap.pop().unwrap().work {
        WorkKind::Single { command, .. } => command,
        _ => unreachable!(),
    };
    let p2 = match heap.pop().unwrap().work {
        WorkKind::Single { command, .. } => command,
        _ => unreachable!(),
    };
    let p3 = match heap.pop().unwrap().work {
        WorkKind::Single { command, .. } => command,
        _ => unreachable!(),
    };
    assert_eq!((p1.as_str(), p2.as_str(), p3.as_str()), ("EM", "UI", "BG"));
}

// ---------------- framer ----------------

#[test]
fn framer_discards_late_reply_of_abandoned_command_without_echo() {
    let mut f = Framer::default();
    f.begin("AT+SLOW");
    assert!(f.feed(b"").is_none());
    f.abandon(Instant::now() + Duration::from_secs(60));
    f.begin("AT+CFUN?");
    // late reply of AT+SLOW, then the real CFUN reply, in one chunk
    let got = f.feed(b"\r\n+SLOW: 1\r\n\r\nOK\r\n\r\n+CFUN: 1\r\n\r\nOK\r\n").expect("cfun reply");
    assert!(got.0);
    assert_eq!(clean_at_body("AT+CFUN?", &got.1), "+CFUN: 1");
    assert_eq!(f.stale_count(), 0);
}

#[test]
fn framer_uses_echo_to_correlate() {
    let mut f = Framer::default();
    f.begin("AT+QGMR");
    let r = f.feed(b"AT+QGMR\r\nRM551E\r\nOK\r\n").unwrap();
    assert_eq!(clean_at_body("AT+QGMR", &r.1), "RM551E");
    // echo is now expected; a timed-out command's reply arrives late
    f.begin("AT+QSCAN=3,1");
    f.feed(b"AT+QSCAN=3,1\r\n+QSCAN: \"NR5G\",1\r\n");
    f.abandon(Instant::now() + Duration::from_secs(60));
    f.begin("AT+CFUN?");
    assert!(f.feed(b"+QSCAN: \"LTE\",2\r\nOK\r\n").is_none(), "stale lines must not complete CFUN");
    let r = f.feed(b"AT+CFUN?\r\n+CFUN: 1\r\n\r\nOK\r\n").unwrap();
    assert_eq!(clean_at_body("AT+CFUN?", &r.1), "+CFUN: 1");
}

#[test]
fn framer_waits_for_complete_lines_and_handles_errors() {
    let mut f = Framer::default();
    f.begin("AT+BAD");
    assert!(f.feed(b"+CME ERR").is_none());
    let r = f.feed(b"OR: 100\r\n").unwrap();
    assert!(!r.0);
    assert!(r.1.contains("+CME ERROR: 100"));
    // stale entries expire
    f.begin("AT+X");
    f.abandon(Instant::now() - Duration::from_millis(1));
    f.prune_stale(Instant::now());
    assert_eq!(f.stale_count(), 0);
}

#[test]
fn framer_detects_sms_prompt() {
    let mut f = Framer::default();
    f.begin("AT+CMGS=20");
    assert!(f.feed(b"\r\n> ").is_none());
    assert!(f.take_prompt());
    f.begin_pdu_body("0011");
    let r = f.feed(b"\r\n+CMGS: 12\r\n\r\nOK\r\n").unwrap();
    assert!(r.0 && r.1.contains("+CMGS: 12"));
}

// ---------------- fake modem over a socketpair ----------------

fn socketpair() -> (RawFd, RawFd) {
    let mut fds = [0 as RawFd; 2];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0);
    (fds[0], fds[1])
}

type Script = Box<dyn FnMut(&str) -> Vec<(u64, String)> + Send>;

/// Reads CR-terminated commands from `fd` and answers per `script`
/// (each reply chunk is written after `delay` ms). Runs until EOF.
/// Commands are handled one at a time, like the modem: a reply delay holds
/// back everything written after it. Echo starts as `echo` and follows
/// ATE0/ATE1 unless the script answers them with an ERROR (the script
/// answers them); a bare CR (V.250 abort) is logged as "<CR>" and handed
/// to the script as "".
fn fake_modem(fd: RawFd, echo: bool, script: Script) -> thread::JoinHandle<Vec<String>> {
    fake_modem_shared_echo(fd, Arc::new(AtomicBool::new(echo)), script)
}

/// [`fake_modem`] whose echo setting lives in `echo`, so two ports (a
/// reopen) can talk to the same modem state.
fn fake_modem_shared_echo(fd: RawFd, echo: Arc<AtomicBool>, script: Script) -> thread::JoinHandle<Vec<String>> {
    fake_modem_lossy(fd, echo, Box::new(|_| None), script)
}

/// What the line does to a command on its way to the modem: `None`
/// delivers it intact, `Some(text)` delivers `text` instead (garbled), and
/// `Some("")` loses the line (no echo, no reply; logged as "<LOST:cmd>").
type Mangle = Box<dyn FnMut(&str) -> Option<String> + Send>;

/// [`fake_modem_shared_echo`] behind a lossy line.
fn fake_modem_lossy(fd: RawFd, echo: Arc<AtomicBool>, mut mangle: Mangle, mut script: Script) -> thread::JoinHandle<Vec<String>> {
    thread::spawn(move || {
        let mut seen = Vec::new();
        let mut acc = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n as usize]);
            while let Some(pos) = acc.iter().position(|&b| b == b'\r') {
                let line: Vec<u8> = acc.drain(..=pos).collect();
                let cmd = String::from_utf8_lossy(&line).trim().to_string();
                if acc.first() == Some(&b'\n') {
                    acc.remove(0);
                }
                if cmd.is_empty() {
                    seen.push("<CR>".into());
                    for (delay, out) in script("") {
                        thread::sleep(Duration::from_millis(delay));
                        let _ = write_all_fd(fd, out.as_bytes());
                    }
                    continue;
                }
                let cmd = match mangle(&cmd) {
                    Some(m) if m.is_empty() => {
                        seen.push(format!("<LOST:{cmd}>"));
                        continue;
                    }
                    Some(m) => m,
                    None => cmd,
                };
                seen.push(cmd.clone());
                if echo.load(AtomicOrdering::SeqCst) {
                    let _ = write_all_fd(fd, format!("{cmd}\r\n").as_bytes());
                }
                let replies = script(&cmd);
                let refused = replies.iter().any(|(_, out)| out.contains("ERROR"));
                match cmd.to_ascii_uppercase().as_str() {
                    "ATE1" if !refused => echo.store(true, AtomicOrdering::SeqCst),
                    "ATE0" if !refused => echo.store(false, AtomicOrdering::SeqCst),
                    _ => {}
                }
                for (delay, out) in replies {
                    thread::sleep(Duration::from_millis(delay));
                    let _ = write_all_fd(fd, out.as_bytes());
                }
            }
        }
        unsafe { libc::close(fd) };
        seen
    })
}

fn client_on(fd: RawFd, opens: Arc<AtomicU64>) -> SmdClient {
    let mut fd_slot = Some(fd);
    SmdClient::spawn_with_opener(Box::new(move || {
        opens.fetch_add(1, AtomicOrdering::SeqCst);
        fd_slot.take().ok_or_else(|| "no more fds".to_string())
    }))
}

fn standard_script(slow_ms: u64) -> Script {
    Box::new(move |cmd| match cmd {
        "AT+SLOW" => vec![(slow_ms, "\r\n+SLOW: 1\r\n\r\nOK\r\n".into())],
        "AT+CFUN?" => vec![(5, "\r\n+CFUN: 1\r\n\r\nOK\r\n".into())],
        "AT+QNWINFO" => vec![(5, "\r\n+QNWINFO: \"TDD NR5G\"\r\n\r\nOK\r\n".into())],
        "AT+ITEM" => vec![(400, "\r\nOK\r\n".into())],
        _ => vec![(5, "\r\nOK\r\n".into())],
    })
}

async fn late_reply_not_misattributed(echo: bool) {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, echo, standard_script(400));
    let opens = Arc::new(AtomicU64::new(0));
    let c = client_on(ours, Arc::clone(&opens));
    let r = c.exec("AT+SLOW", Priority::Telemetry, Duration::from_millis(100)).await;
    assert!(r.unwrap_err().contains("timed out"));
    for _ in 0..3 {
        let r = c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(3)).await.expect("cfun");
        assert_eq!(r.body, "+CFUN: 1", "late +SLOW reply leaked into the next command");
    }
    let r = c.exec("AT+QNWINFO", Priority::Telemetry, Duration::from_secs(3)).await.unwrap();
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    assert_eq!(opens.load(AtomicOrdering::SeqCst), 1, "a timeout must not reopen the device");
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn timeout_keeps_channel_and_drops_late_reply_without_echo() {
    late_reply_not_misattributed(false).await;
}

#[tokio::test]
async fn timeout_keeps_channel_and_drops_late_reply_with_echo() {
    late_reply_not_misattributed(true).await;
}

#[tokio::test]
async fn emergency_preempts_long_interactive_command() {
    let (ours, theirs) = socketpair();
    // AT+QSCAN only answers after an abort character (or 30 s).
    let aborted = Arc::new(AtomicBool::new(false));
    let ab = Arc::clone(&aborted);
    let mut scanning = false;
    let modem = fake_modem(theirs, false, Box::new(move |cmd| {
        if cmd == "AT+QSCAN=3,1" {
            scanning = true;
            return vec![];
        }
        if scanning {
            // the scan is aborted by the first character after it (the
            // preemption CR); whatever followed is then answered
            scanning = false;
            ab.store(true, AtomicOrdering::SeqCst);
            let mut out = vec![(5, "\r\nOK\r\n".to_string())];
            if !cmd.is_empty() {
                out.push((5, "\r\n+CFUN: 1\r\n\r\nOK\r\n".into()));
            }
            return out;
        }
        if cmd.is_empty() {
            return vec![];
        }
        vec![(5, "\r\n+CFUN: 1\r\n\r\nOK\r\n".into())]
    }));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    let c2 = c.clone();
    let scan = tokio::spawn(async move {
        c2.exec("AT+QSCAN=3,1", Priority::Interactive, Duration::from_secs(180)).await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t0 = Instant::now();
    let r = c.exec("AT+CFUN?", Priority::Emergency, Duration::from_secs(4)).await.expect("emergency cfun");
    assert_eq!(r.body, "+CFUN: 1");
    assert!(t0.elapsed() < Duration::from_secs(5), "emergency waited {:?}", t0.elapsed());
    let scan_res = scan.await.unwrap();
    assert!(scan_res.unwrap_err().contains("preempted"));
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn emergency_runs_between_batch_items() {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, false, standard_script(10));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    let c2 = c.clone();
    let batch = tokio::spawn(async move {
        let cmds = (0..10).map(|_| ("AT+ITEM".to_string(), Duration::from_secs(2))).collect();
        c2.exec_batch(cmds, Priority::Telemetry).await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t0 = Instant::now();
    let r = c.exec("AT+CFUN?", Priority::Emergency, Duration::from_secs(4)).await.unwrap();
    assert_eq!(r.body, "+CFUN: 1");
    assert!(t0.elapsed() < Duration::from_millis(1500), "emergency waited {:?}", t0.elapsed());
    let results = batch.await.unwrap().unwrap();
    assert_eq!(results.len(), 10);
    assert!(results.iter().all(|r| r.as_ref().is_ok_and(|r| r.ok)));
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn interactive_runs_between_telemetry_batch_items() {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, false, standard_script(80));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    let c2 = c.clone();
    let batch = tokio::spawn(async move {
        let cmds = (0..10).map(|_| ("AT+ITEM".to_string(), Duration::from_secs(2))).collect();
        c2.exec_batch(cmds, Priority::Telemetry).await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    let t0 = Instant::now();
    let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(4)).await.unwrap();
    assert_eq!(r.body, "+CFUN: 1");
    assert!(t0.elapsed() < Duration::from_millis(500), "interactive waited {:?} behind telemetry batch", t0.elapsed());
    let results = batch.await.unwrap().unwrap();
    assert_eq!(results.len(), 10);
    assert!(results.iter().all(|r| r.as_ref().is_ok_and(|r| r.ok)));
    drop(c);
    let _ = modem;
}

#[test]
fn blocked_smd_write_does_not_stall_the_runtime() {
    let (ours, theirs) = socketpair();
    // Fill the socket so the next write blocks (the peer never reads).
    unsafe {
        let fl = libc::fcntl(ours, libc::F_GETFL);
        libc::fcntl(ours, libc::F_SETFL, fl | libc::O_NONBLOCK);
        let junk = [b'x'; 4096];
        while libc::write(ours, junk.as_ptr() as *const libc::c_void, junk.len()) > 0 {}
        libc::fcntl(ours, libc::F_SETFL, fl);
    }
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let out = rt.block_on(async move {
            let ticks = Arc::new(AtomicU64::new(0));
            let t = Arc::clone(&ticks);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    t.fetch_add(1, AtomicOrdering::SeqCst);
                }
            });
            let c = client_on(ours, Arc::new(AtomicU64::new(0)));
            let r = c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_millis(500)).await;
            (r, ticks.load(AtomicOrdering::SeqCst))
        });
        let _ = done_tx.send(out);
    });
    let (r, ticks) = done_rx.recv_timeout(Duration::from_secs(20)).expect("runtime stalled by blocking write");
    assert!(r.unwrap_err().contains("write timed out"));
    assert!(ticks > 100, "runtime starved during blocked write: {ticks} ticks");
    unsafe { libc::close(theirs) };
}

#[test]
fn direct_session_keeps_one_fd_and_skips_late_reply() {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, false, standard_script(400));
    let mut s = DirectSession::from_fd(ours);
    assert!(s.exec("AT+SLOW", Duration::from_millis(100)).is_err());
    let r = s.exec("AT+CFUN?", Duration::from_secs(3)).unwrap();
    assert_eq!(r.body, "+CFUN: 1");
    for _ in 0..5 {
        let r = s.exec("AT+QNWINFO", Duration::from_secs(3)).unwrap();
        assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    }
    drop(s);
    let seen = modem.join().unwrap();
    assert_eq!(seen[0], "AT+SLOW");
}

// ---------------- resync after dropped / stuck / garbled replies (HARD-02) ----------------

#[test]
fn framer_sync_discards_everything_before_the_probe_echo() {
    let mut f = Framer::default();
    f.begin("AT+DROP");
    f.abandon(Instant::now() + Duration::from_secs(60));
    assert!(!f.in_sync());
    f.start_sync("AT+QMRESYNC=42");
    // late replies, an old probe's echo, garbage and the ATE1 answer: all discarded
    assert!(f.feed(b"\r\n+DROP: 1\r\n\r\nOK\r\nAT+QMRESYNC=41\r\nERROR\r\n\xff\xfeOK\r\n").is_none());
    assert!(f.syncing());
    // garbage glued in front of the echo is tolerated; the final code completes the sync
    assert!(f.feed(b"\x00\x1b[2JAT+QMRESYNC=42\r\nERROR\r\n").is_none());
    assert!(f.in_sync());
    assert_eq!(f.echo_state(), Some(true));
    f.begin("AT+CFUN?");
    let r = f.feed(b"AT+CFUN?\r\n+CFUN: 1\r\n\r\nOK\r\n").expect("in sync");
    assert_eq!(clean_at_body("AT+CFUN?", &r.1), "+CFUN: 1");
}

/// Records every command the fake receives, in order.
fn logging(log: Arc<std::sync::Mutex<Vec<String>>>, mut inner: Script) -> Script {
    Box::new(move |cmd| {
        log.lock().unwrap().push(cmd.to_string());
        inner(cmd)
    })
}

fn resync_script(stuck_ms: u64) -> Script {
    let mut std = standard_script(400);
    Box::new(move |cmd| match cmd {
        // the modem swallows the command: no reply, ever
        "AT+DROP" => vec![],
        // the modem hangs (everything written meanwhile waits), then drops it
        "AT+STUCK" => vec![(stuck_ms, String::new())],
        // an unterminated garbage reply
        "AT+QG" => vec![(5, "\r\n\u{0}\u{ff}\u{fe}+CME ERR\x1b[2J\r\n#$%garbage-no-terminator".into())],
        _ => std(cmd),
    })
}

async fn dropped_reply_resyncs(echo: bool) {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, echo, resync_script(0));
    let opens = Arc::new(AtomicU64::new(0));
    let c = client_on(ours, Arc::clone(&opens));
    // learn the echo state first, as the daemon does at start-up
    c.exec("AT+QNWINFO", Priority::Telemetry, Duration::from_secs(3)).await.expect("first");
    let r = c.exec("AT+DROP", Priority::Telemetry, Duration::from_millis(300)).await;
    assert!(r.unwrap_err().contains("timed out"));
    for i in 0..3 {
        let t0 = Instant::now();
        let r = c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await;
        let r = r.unwrap_or_else(|e| panic!("command {i} after one dropped reply failed: {e}"));
        assert_eq!(r.body, "+CFUN: 1");
        assert!(t0.elapsed() < Duration::from_millis(1000), "command {i} took {:?}", t0.elapsed());
    }
    assert_eq!(opens.load(AtomicOrdering::SeqCst), 1, "resync must not reopen the device");
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn one_dropped_reply_does_not_time_out_the_following_commands() {
    dropped_reply_resyncs(false).await;
}

#[tokio::test]
async fn one_dropped_reply_does_not_time_out_the_following_commands_with_echo() {
    dropped_reply_resyncs(true).await;
}

#[tokio::test]
async fn echo_off_is_restored_after_a_resync() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let modem = fake_modem(theirs, false, logging(Arc::clone(&log), resync_script(0)));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.unwrap();
    assert!(c.exec("AT+DROP", Priority::Telemetry, Duration::from_millis(300)).await.is_err());
    let r = c.exec("AT+QNWINFO", Priority::Telemetry, Duration::from_secs(2)).await.unwrap();
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    let seen = log.lock().unwrap().clone();
    let probe = seen.iter().position(|c| c.starts_with(RESYNC_PROBE_PREFIX)).expect("a resync probe was sent");
    assert_eq!(seen[probe - 1], "ATE1");
    assert_eq!(seen[probe + 1], "ATE0", "echo must be switched back off: {seen:?}");
    assert_eq!(seen[probe + 2], "AT+QNWINFO");
    // no further probes once in sync
    let r = c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.unwrap();
    assert_eq!(r.body, "+CFUN: 1");
    assert_eq!(log.lock().unwrap().iter().filter(|c| c.starts_with(RESYNC_PROBE_PREFIX)).count(), 1);
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn stuck_channel_fails_at_the_timeout_and_heals_within_one_command() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let modem = fake_modem(theirs, false, logging(Arc::clone(&log), resync_script(1500)));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    let t0 = Instant::now();
    assert!(c.exec("AT+STUCK", Priority::Interactive, Duration::from_millis(300)).await.is_err());
    // while the modem hangs every command fails at its own timeout
    for _ in 0..2 {
        let t = Instant::now();
        let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_millis(300)).await;
        assert!(r.unwrap_err().contains("timed out"));
        assert!(t.elapsed() < Duration::from_millis(450), "timeout not honoured: {:?}", t.elapsed());
    }
    // the commands that failed were never written: only the resync probe waits in the modem
    assert!(!log.lock().unwrap().iter().any(|c| c == "AT+CFUN?"));
    tokio::time::sleep(Duration::from_millis(1600u64.saturating_sub(t0.elapsed().as_millis() as u64))).await;
    // the line is quiet again: the very next command answers
    let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(2)).await.expect("healed");
    assert_eq!(r.body, "+CFUN: 1");
    for _ in 0..3 {
        let r = c.exec("AT+QNWINFO", Priority::Interactive, Duration::from_secs(2)).await.unwrap();
        assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    }
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn unterminated_garbage_reply_is_survived() {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, false, resync_script(0));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    assert!(c.exec("AT+QG", Priority::Interactive, Duration::from_millis(300)).await.is_err());
    for _ in 0..3 {
        let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(2)).await.expect("after garbage");
        assert_eq!(r.body, "+CFUN: 1");
    }
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn one_dropped_reply_inside_a_batch_keeps_the_rest_of_the_batch() {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, false, resync_script(0));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    let cmds = vec![
        ("AT+CFUN?".to_string(), Duration::from_secs(2)),
        ("AT+DROP".to_string(), Duration::from_millis(300)),
        ("AT+QNWINFO".to_string(), Duration::from_secs(2)),
        ("AT+CFUN?".to_string(), Duration::from_secs(2)),
    ];
    let t0 = Instant::now();
    let res = c.exec_batch(cmds, Priority::Telemetry).await.unwrap();
    assert_eq!(res[0].as_ref().unwrap().body, "+CFUN: 1");
    assert!(res[1].is_err());
    assert_eq!(res[2].as_ref().expect("item after the dropped one").body, "+QNWINFO: \"TDD NR5G\"");
    assert_eq!(res[3].as_ref().unwrap().body, "+CFUN: 1");
    assert!(t0.elapsed() < Duration::from_millis(1500), "batch took {:?}", t0.elapsed());
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn a_hung_modem_fails_a_batch_fast_instead_of_item_by_item() {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, false, resync_script(4000));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    let cmds: Vec<_> = std::iter::once(("AT+STUCK".to_string(), Duration::from_millis(300)))
        .chain((0..8).map(|_| ("AT+CFUN?".to_string(), Duration::from_millis(400))))
        .collect();
    let t0 = Instant::now();
    let res = c.exec_batch(cmds, Priority::Telemetry).await.unwrap();
    assert_eq!(res.len(), 9);
    assert!(res.iter().all(|r| r.is_err()));
    assert!(t0.elapsed() < Duration::from_millis(1500), "every item waited its timeout: {:?}", t0.elapsed());
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn emergency_command_is_still_delivered_exactly_once_when_resync_fails() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let modem = fake_modem(theirs, false, logging(Arc::clone(&log), resync_script(1200)));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    assert!(c.exec("AT+STUCK", Priority::Interactive, Duration::from_millis(200)).await.is_err());
    let r = c.exec("AT+CFUN=1", Priority::Emergency, Duration::from_millis(400)).await;
    assert!(r.unwrap_err().contains("timed out"));
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let r = c.exec("AT+CFUN?", Priority::Emergency, Duration::from_secs(2)).await.expect("healed");
    assert_eq!(r.body, "+CFUN: 1");
    let seen = log.lock().unwrap().clone();
    assert_eq!(seen.iter().filter(|c| *c == "AT+CFUN=1").count(), 1, "{seen:?}");
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn exec_within_counts_time_spent_queued_and_never_sends_a_late_command() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let modem = fake_modem(theirs, false, logging(Arc::clone(&log), standard_script(1200)));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    let c2 = c.clone();
    let slow = tokio::spawn(async move { c2.exec("AT+SLOW", Priority::Interactive, Duration::from_secs(3)).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = Instant::now();
    let r = c.exec_within("AT+QNWINFO", Priority::Interactive, Duration::from_millis(500)).await;
    assert!(r.unwrap_err().contains("timed out"));
    assert!(t0.elapsed() < Duration::from_millis(700), "budget overrun: {:?}", t0.elapsed());
    assert_eq!(slow.await.unwrap().unwrap().body, "+SLOW: 1");
    let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(2)).await.unwrap();
    assert_eq!(r.body, "+CFUN: 1");
    assert!(!log.lock().unwrap().iter().any(|c| c == "AT+QNWINFO"), "expired request was written");
    drop(c);
    let _ = modem;
}

// ---------------- HARD-02 follow-up: the unresponsive flag, echo restore, late probe replies ----------------

/// Hands out the given fds in order, one per (re)open.
fn client_on_fds(fds: Vec<RawFd>) -> SmdClient {
    let mut fds: VecDeque<RawFd> = fds.into();
    SmdClient::spawn_with_opener(Box::new(move || fds.pop_front().ok_or_else(|| "no more fds".to_string())))
}

/// Hang the modem, let one command's resync probe go unanswered (the
/// actor marks the channel unresponsive), then let the modem answer
/// everything while the actor is idle.
async fn probe_answered_while_idle(c: &SmdClient) {
    c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.expect("learn echo");
    assert!(c.exec("AT+STUCK", Priority::Interactive, Duration::from_millis(200)).await.is_err());
    let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_millis(300)).await;
    assert!(r.unwrap_err().contains("did not resync"));
    // the modem un-hangs at 700 ms and answers the probe; nothing is in flight
    tokio::time::sleep(Duration::from_millis(900)).await;
}

#[tokio::test]
async fn a_probe_answered_while_idle_clears_the_unresponsive_flag() {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, false, resync_script(700));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    probe_answered_while_idle(&c).await;
    // one item times out, the rest of the batch must still run
    let cmds = vec![
        ("AT+DROP".to_string(), Duration::from_millis(300)),
        ("AT+CFUN?".to_string(), Duration::from_secs(2)),
        ("AT+QNWINFO".to_string(), Duration::from_secs(2)),
    ];
    let t0 = Instant::now();
    let res = c.exec_batch(cmds, Priority::Telemetry).await.unwrap();
    assert!(res[0].is_err());
    assert_eq!(res[1].as_ref().expect("good item after a timeout").body, "+CFUN: 1");
    assert_eq!(res[2].as_ref().expect("good item after a timeout").body, "+QNWINFO: \"TDD NR5G\"");
    assert!(t0.elapsed() < Duration::from_millis(1500), "batch took {:?}", t0.elapsed());
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn a_successful_command_clears_the_unresponsive_flag() {
    let (ours, theirs) = socketpair();
    let modem = fake_modem(theirs, false, resync_script(700));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    probe_answered_while_idle(&c).await;
    let r = c.exec("AT+QNWINFO", Priority::Telemetry, Duration::from_secs(2)).await.expect("healthy again");
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    let cmds = vec![
        ("AT+CFUN?".to_string(), Duration::from_secs(2)),
        ("AT+DROP".to_string(), Duration::from_millis(300)),
        ("AT+CFUN?".to_string(), Duration::from_secs(2)),
        ("AT+QNWINFO".to_string(), Duration::from_secs(2)),
    ];
    let res = c.exec_batch(cmds, Priority::Telemetry).await.unwrap();
    assert_eq!(res[0].as_ref().unwrap().body, "+CFUN: 1");
    assert!(res[1].is_err());
    assert_eq!(res[2].as_ref().expect("item after the dropped one").body, "+CFUN: 1");
    assert_eq!(res[3].as_ref().expect("item after the dropped one").body, "+QNWINFO: \"TDD NR5G\"");
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn reopening_the_port_clears_the_unresponsive_flag() {
    let (ours1, theirs1) = socketpair();
    let (ours2, theirs2) = socketpair();
    // port 1: a dead line (nothing is ever answered) that then breaks
    let dead = fake_modem(theirs1, false, Box::new(|_| vec![]));
    let good = fake_modem(theirs2, false, standard_script(10));
    let c = client_on_fds(vec![ours1, ours2]);
    assert!(c.exec("AT+DROP", Priority::Telemetry, Duration::from_millis(300)).await.is_err());
    let r = c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_millis(300)).await;
    assert!(r.unwrap_err().contains("did not resync"));
    unsafe { libc::shutdown(theirs1, libc::SHUT_RDWR) };
    let _ = dead.join();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let cmds = vec![
        ("AT+CFUN?".to_string(), Duration::from_secs(2)),
        ("AT+QNWINFO".to_string(), Duration::from_secs(2)),
        ("AT+CFUN?".to_string(), Duration::from_secs(2)),
    ];
    let res = c.exec_batch(cmds, Priority::Telemetry).await.unwrap();
    // the first item notices the broken port; the reopened port serves the rest
    assert!(res[0].as_ref().unwrap_err().contains("Broken"), "{:?}", res[0]);
    assert_eq!(res[1].as_ref().expect("reopened port").body, "+QNWINFO: \"TDD NR5G\"");
    assert_eq!(res[2].as_ref().expect("reopened port").body, "+CFUN: 1");
    drop(c);
    let _ = good;
}

#[tokio::test]
async fn echo_off_is_restored_after_a_failed_resync() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let modem = fake_modem(theirs, false, logging(Arc::clone(&log), resync_script(700)));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    probe_answered_while_idle(&c).await;
    let r = c.exec("AT+QNWINFO", Priority::Telemetry, Duration::from_secs(2)).await.expect("after recovery");
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    assert!(!r.raw.contains("AT+QNWINFO"), "echo still on: {:?}", r.raw);
    let seen = log.lock().unwrap().clone();
    let probe = seen.iter().position(|c| c.starts_with(RESYNC_PROBE_PREFIX)).expect("probe");
    assert_eq!(seen[probe - 1], "ATE1");
    assert_eq!(seen[probe + 1..], ["ATE0".to_string(), "AT+QNWINFO".to_string()], "{seen:?}");
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn echo_off_is_restored_on_a_reopened_port_after_a_failed_resync() {
    let (ours1, theirs1) = socketpair();
    let (ours2, theirs2) = socketpair();
    // one modem behind two ports: echo is modem state and survives the reopen
    let echo = Arc::new(AtomicBool::new(false));
    let drop_probes: Script = Box::new(|cmd| {
        if cmd == "AT+DROP" || cmd.starts_with(RESYNC_PROBE_PREFIX) {
            return vec![];
        }
        vec![(5, "\r\n+CFUN: 1\r\n\r\nOK\r\n".into())]
    });
    let first = fake_modem_shared_echo(theirs1, Arc::clone(&echo), drop_probes);
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let second = fake_modem_shared_echo(theirs2, Arc::clone(&echo), logging(Arc::clone(&log), standard_script(10)));
    let c = client_on_fds(vec![ours1, ours2]);
    c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.expect("learn echo");
    assert!(c.exec("AT+DROP", Priority::Telemetry, Duration::from_millis(300)).await.is_err());
    // ATE1 is answered, the probe is not: the resync fails with echo on
    let r = c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_millis(400)).await;
    assert!(r.unwrap_err().contains("did not resync"));
    assert!(echo.load(AtomicOrdering::SeqCst), "ATE1 should have reached the modem");
    unsafe { libc::shutdown(theirs1, libc::SHUT_RDWR) };
    let _ = first.join();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // this one sees the broken port
    assert!(c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.is_err());
    let r = c.exec("AT+QNWINFO", Priority::Telemetry, Duration::from_secs(2)).await.expect("reopened");
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    assert!(!echo.load(AtomicOrdering::SeqCst), "echo left on after the reopen");
    assert_eq!(log.lock().unwrap().clone(), ["ATE0", "AT+QNWINFO"]);
    drop(c);
    let _ = second;
}

#[tokio::test]
async fn a_late_probe_reply_after_an_emergency_write_is_not_misattributed() {
    let (ours, theirs) = socketpair();
    let late_fd = unsafe { libc::dup(theirs) };
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut std = standard_script(400);
    let script: Script = Box::new(move |cmd| {
        if cmd.starts_with(RESYNC_PROBE_PREFIX) {
            // the probe's echo goes out now, its final result code only
            // after the Emergency command written behind it has answered
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(150));
                let _ = write_all_fd(late_fd, b"\r\nERROR\r\n");
                unsafe { libc::close(late_fd) };
            });
            return vec![];
        }
        match cmd {
            "AT+STUCK" => vec![(600, String::new())],
            "AT+CFUN=1" => vec![(5, "\r\nOK\r\n".into())],
            "AT+SLOWQ" => vec![(300, "\r\n+SLOWQ: 1\r\n\r\nOK\r\n".into())],
            _ => std(cmd),
        }
    });
    let modem = fake_modem(theirs, false, logging(Arc::clone(&log), script));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.expect("learn echo");
    assert!(c.exec("AT+STUCK", Priority::Interactive, Duration::from_millis(200)).await.is_err());
    let r = c.exec("AT+CFUN=1", Priority::Emergency, Duration::from_millis(300)).await;
    assert!(r.unwrap_err().contains("sent without waiting"));
    let r = c.exec("AT+SLOWQ", Priority::Interactive, Duration::from_secs(3)).await.expect("slowq");
    assert!(r.ok, "late probe reply credited to the next command: {:?}", r.raw);
    assert_eq!(r.body, "+SLOWQ: 1");
    for _ in 0..2 {
        let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(2)).await.unwrap();
        assert_eq!(r.body, "+CFUN: 1");
    }
    let seen = log.lock().unwrap().clone();
    assert_eq!(seen.iter().filter(|c| *c == "AT+CFUN=1").count(), 1, "{seen:?}");
    drop(c);
    let _ = modem;
}

#[test]
fn framer_sync_waits_for_replies_owed_by_commands_written_behind_the_probe() {
    let mut f = Framer::default();
    f.begin("AT+DROP");
    f.abandon(Instant::now() + Duration::from_secs(60));
    f.start_sync("AT+QMRESYNC=7");
    f.expect_unawaited_reply("AT+CFUN=1", Instant::now(), Duration::from_secs(60));
    // the command behind the probe answers before the probe does
    assert!(f.feed(b"AT+QMRESYNC=7\r\nAT+CFUN=1\r\nOK\r\n").is_none());
    assert!(f.syncing(), "the probe's own final code is still owed");
    assert!(f.feed(b"ERROR\r\n").is_none());
    assert!(f.in_sync());
    // not syncing: an unawaited write is an abandoned command (forces a resync)
    f.expect_unawaited_reply("AT+CFUN=1", Instant::now(), Duration::from_secs(60));
    assert!(!f.in_sync());
}

// ---------------- HARD-02 round 3: an Emergency command written behind an unanswered probe ----------------

#[test]
fn framer_fences_on_a_command_written_behind_a_lost_probe() {
    let mut f = Framer::default();
    f.begin("AT+DROP");
    f.abandon(Instant::now() + Duration::from_secs(60));
    f.start_sync("AT+QMRESYNC=9");
    f.expect_unawaited_reply("AT+CFUN=1", Instant::now(), Duration::from_secs(60));
    // older output, then no probe echo at all (the probe line was lost):
    // the Emergency command's echo is the fence, its final ends the sync
    assert!(f.feed(b"\r\n+DROP: 1\r\nOK\r\nAT+QMRES\xffNC=9\r\nERROR\r\n").is_none());
    assert!(f.syncing());
    assert!(f.feed(b"AT+CFUN=1\r\n").is_none());
    assert!(f.syncing());
    assert!(f.feed(b"OK\r\n").is_none());
    assert!(f.in_sync(), "the probe's final is not owed when its echo never came");
    assert_eq!(f.echo_state(), Some(true));
}

#[test]
fn framer_sync_turns_overdue_at_the_unawaited_reply_deadline() {
    let mut f = Framer::default();
    let t0 = Instant::now();
    f.start_sync("AT+QMRESYNC=11");
    assert!(!f.sync_overdue(t0 + Duration::from_secs(3600)), "the probe alone is never overdue here (PROBE_RETRY)");
    assert_eq!(f.sync_give_up_at(), None);
    f.expect_unawaited_reply("AT+CFUN=1", t0, Duration::from_millis(500));
    assert_eq!(f.sync_give_up_at(), Some(t0 + Duration::from_millis(500)));
    // the probe answers, the command's reply is lost
    assert!(f.feed(b"AT+QMRESYNC=11\r\nERROR\r\nAT+CFUN=1\r\n").is_none());
    assert!(f.syncing());
    assert!(!f.sync_overdue(t0 + Duration::from_millis(499)));
    assert!(f.sync_overdue(t0 + Duration::from_millis(500)));
    // a fresh probe starts over: nothing is owed for the old one
    f.start_sync("AT+QMRESYNC=12");
    assert!(!f.sync_overdue(t0 + Duration::from_secs(3600)));
    assert!(f.feed(b"OK\r\nAT+QMRESYNC=12\r\nERROR\r\n").is_none());
    assert!(f.in_sync());
}

/// Number of resync probes the modem received (lost lines included).
fn probes_in(log: &[String]) -> usize {
    log.iter().filter(|c| c.contains("QMRESYNC") || c.contains("QMRES")).count()
}

/// DROP leaves the line out of step, then an Emergency `AT+CFUN=1` with a
/// 400 ms budget cannot get the probe answered in time and is written
/// behind it ("sent without waiting"). Its reply deadline is the clamped
/// timeout, 1 s. Returns when the Emergency call has returned.
async fn emergency_written_behind_the_probe(c: &SmdClient) {
    c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.expect("learn echo");
    assert!(c.exec("AT+DROP", Priority::Telemetry, Duration::from_millis(300)).await.is_err());
    let r = c.exec("AT+CFUN=1", Priority::Emergency, Duration::from_millis(400)).await;
    assert!(r.unwrap_err().contains("sent without waiting"));
}

#[tokio::test]
async fn an_emergency_reply_lost_behind_an_answered_probe_stalls_only_until_its_reply_deadline() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut std = resync_script(0);
    let mut first_probe = true;
    let script: Script = Box::new(move |cmd| {
        if cmd.starts_with(RESYNC_PROBE_PREFIX) && first_probe {
            // answered, but only after the Emergency command was written
            first_probe = false;
            return vec![(700, "\r\nERROR\r\n".into())];
        }
        match cmd {
            // the Emergency command's reply is lost
            "AT+CFUN=1" => vec![],
            _ => std(cmd),
        }
    });
    let modem = fake_modem(theirs, false, logging(Arc::clone(&log), script));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    emergency_written_behind_the_probe(&c).await;
    let t0 = Instant::now();
    let r = c.exec("AT+QNWINFO", Priority::Interactive, Duration::from_secs(5)).await;
    let took = t0.elapsed();
    let r = r.unwrap_or_else(|e| panic!("stalled behind a lost Emergency reply: {e} after {took:?}"));
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    // re-probed at the Emergency command's own deadline (1 s after it was
    // written), not at PROBE_RETRY
    assert!(took >= Duration::from_millis(800), "gave up before the reply deadline: {took:?}");
    assert!(took < Duration::from_millis(1600), "stalled past the reply deadline: {took:?}");
    // and the line is in step again: no further probes, no stall
    let t1 = Instant::now();
    let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(2)).await.unwrap();
    assert_eq!(r.body, "+CFUN: 1");
    assert!(t1.elapsed() < Duration::from_millis(300), "{:?}", t1.elapsed());
    let seen = log.lock().unwrap().clone();
    assert_eq!(probes_in(&seen), 2, "{seen:?}");
    assert_eq!(seen.iter().filter(|c| *c == "AT+CFUN=1").count(), 1, "{seen:?}");
    drop(c);
    let _ = modem;
}

async fn lost_probe_line_then_emergency_answered(garble: bool) {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut first_probe = true;
    let mangle: Mangle = Box::new(move |cmd| {
        if cmd.starts_with(RESYNC_PROBE_PREFIX) && first_probe {
            first_probe = false;
            return Some(if garble { cmd.replace("RESYNC", "RES\u{fffd}NC") } else { String::new() });
        }
        None
    });
    let mut std = resync_script(0);
    let script: Script = Box::new(move |cmd| {
        if cmd.contains('\u{fffd}') {
            return vec![(5, "\r\nERROR\r\n".into())];
        }
        match cmd {
            "AT+CFUN=1" => vec![(5, "\r\nOK\r\n".into())],
            _ => std(cmd),
        }
    });
    let modem = fake_modem_lossy(theirs, Arc::new(AtomicBool::new(false)), mangle, logging(Arc::clone(&log), script));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    emergency_written_behind_the_probe(&c).await;
    // the Emergency command is answered right away; nothing else is owed
    let t0 = Instant::now();
    let r = c.exec("AT+QNWINFO", Priority::Interactive, Duration::from_secs(3)).await;
    let took = t0.elapsed();
    let r = r.unwrap_or_else(|e| panic!("sync waited for a probe that never reached the modem: {e} after {took:?}"));
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    // completed by the Emergency final: well before its 1 s reply deadline
    // (and PROBE_RETRY), without a second probe
    assert!(took < Duration::from_millis(500), "{took:?}");
    let seen = log.lock().unwrap().clone();
    assert_eq!(probes_in(&seen), usize::from(garble), "no fresh probe may be needed: {seen:?}");
    assert_eq!(seen.iter().filter(|c| *c == "AT+CFUN=1").count(), 1, "{seen:?}");
    assert!(!r.raw.contains("AT+QNWINFO"), "echo not restored: {:?}", r.raw);
    for _ in 0..2 {
        let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(2)).await.unwrap();
        assert_eq!(r.body, "+CFUN: 1");
    }
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn a_lost_probe_line_completes_the_sync_at_the_emergency_final() {
    lost_probe_line_then_emergency_answered(false).await;
}

#[tokio::test]
async fn a_garbled_probe_line_completes_the_sync_at_the_emergency_final() {
    lost_probe_line_then_emergency_answered(true).await;
}

#[tokio::test]
async fn emergency_behind_the_probe_probe_answers_first_ends_the_sync_at_the_second_final() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let echo = Arc::new(AtomicBool::new(false));
    let mut std = resync_script(0);
    let mut first_probe = true;
    let script: Script = Box::new(move |cmd| {
        if cmd.starts_with(RESYNC_PROBE_PREFIX) && first_probe {
            first_probe = false;
            // answered 500 ms after it was read; the modem holds back the
            // Emergency command meanwhile and answers it after
            return vec![(500, "\r\nERROR\r\n".into())];
        }
        match cmd {
            "AT+CFUN=1" => vec![(5, "\r\nOK\r\n".into())],
            _ => std(cmd),
        }
    });
    let modem = fake_modem_shared_echo(theirs, Arc::clone(&echo), logging(Arc::clone(&log), script));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    emergency_written_behind_the_probe(&c).await;
    let t0 = Instant::now();
    let r = c.exec("AT+QNWINFO", Priority::Interactive, Duration::from_secs(3)).await.expect("after both finals");
    let took = t0.elapsed();
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    // the probe answers ~100 ms after the Emergency write, the command right
    // after it: done then, not at the 1 s reply deadline
    assert!(took < Duration::from_millis(600), "{took:?}");
    assert!(!r.raw.contains("AT+QNWINFO"), "echo not restored: {:?}", r.raw);
    assert!(!echo.load(AtomicOrdering::SeqCst));
    let seen = log.lock().unwrap().clone();
    assert_eq!(probes_in(&seen), 1, "{seen:?}");
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn emergency_behind_the_probe_emergency_answers_first_waits_for_the_late_probe_final() {
    let (ours, theirs) = socketpair();
    let late_fd = unsafe { libc::dup(theirs) };
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let echo = Arc::new(AtomicBool::new(false));
    let mut std = resync_script(0);
    let mut first_probe = true;
    let script: Script = Box::new(move |cmd| {
        if cmd.starts_with(RESYNC_PROBE_PREFIX) && first_probe {
            first_probe = false;
            // the probe's echo now, its final 400 ms later: after the
            // Emergency command written behind it has answered
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(400));
                let _ = write_all_fd(late_fd, b"\r\nERROR\r\n");
                unsafe { libc::close(late_fd) };
            });
            return vec![(200, String::new())];
        }
        match cmd {
            "AT+CFUN=1" => vec![(5, "\r\nOK\r\n".into())],
            _ => std(cmd),
        }
    });
    let modem = fake_modem_shared_echo(theirs, Arc::clone(&echo), logging(Arc::clone(&log), script));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    emergency_written_behind_the_probe(&c).await;
    let t0 = Instant::now();
    let r = c.exec("AT+QNWINFO", Priority::Interactive, Duration::from_secs(3)).await.expect("after both finals");
    let took = t0.elapsed();
    assert!(r.ok, "the late probe final was credited: {:?}", r.raw);
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    // ended by the late probe final (~0.4 s), not by giving up at the
    // Emergency command's 1 s reply deadline (that would send a 2nd probe)
    assert!(took < Duration::from_millis(800), "{took:?}");
    assert!(!echo.load(AtomicOrdering::SeqCst), "the late ERROR was credited to ATE0");
    let seen = log.lock().unwrap().clone();
    assert_eq!(probes_in(&seen), 1, "{seen:?}");
    assert_eq!(seen.iter().filter(|c| *c == "ATE0").count(), 1, "{seen:?}");
    let r = c.exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(2)).await.unwrap();
    assert_eq!(r.body, "+CFUN: 1");
    drop(c);
    let _ = modem;
}

// ---------------- HARD-02 round 3: a refused ATE0 ----------------

/// Echo starts off; `ATE0` is refused for the first `refusals` attempts.
fn refusing_ate0(refusals: usize) -> Script {
    let mut std = resync_script(0);
    let mut ate0 = 0;
    Box::new(move |cmd| {
        if cmd == "ATE0" {
            ate0 += 1;
            if ate0 <= refusals {
                return vec![(5, "\r\nERROR\r\n".into())];
            }
        }
        std(cmd)
    })
}

async fn drop_then_command(c: &SmdClient) -> AtResponse {
    assert!(c.exec("AT+DROP", Priority::Telemetry, Duration::from_millis(300)).await.is_err());
    let r = c.exec("AT+QNWINFO", Priority::Telemetry, Duration::from_secs(2)).await.expect("after resync");
    assert_eq!(r.body, "+QNWINFO: \"TDD NR5G\"");
    r
}

fn ate0_count(log: &Arc<std::sync::Mutex<Vec<String>>>) -> usize {
    log.lock().unwrap().iter().filter(|c| *c == "ATE0").count()
}

#[tokio::test]
async fn a_refused_ate0_is_retried_after_the_next_resync_and_restores_echo_off() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let echo = Arc::new(AtomicBool::new(false));
    let modem = fake_modem_shared_echo(theirs, Arc::clone(&echo), logging(Arc::clone(&log), refusing_ate0(1)));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.expect("learn echo");
    drop_then_command(&c).await;
    assert_eq!(ate0_count(&log), 1);
    assert!(echo.load(AtomicOrdering::SeqCst), "the modem refused ATE0");
    // not retried before every command ...
    for _ in 0..2 {
        let r = c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.unwrap();
        assert_eq!(r.body, "+CFUN: 1");
    }
    assert_eq!(ate0_count(&log), 1, "ATE0 retried before every command");
    // ... but after the next resync, where the modem accepts it
    let r = drop_then_command(&c).await;
    assert_eq!(ate0_count(&log), 2);
    assert!(!echo.load(AtomicOrdering::SeqCst), "echo left on after a refused ATE0");
    assert!(!r.raw.contains("AT+QNWINFO"), "echo still on: {:?}", r.raw);
    // done: no further ATE0 on an in-sync line
    for _ in 0..2 {
        let r = c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.unwrap();
        assert_eq!(r.raw, "+CFUN: 1\r\nOK\r\n");
    }
    assert_eq!(ate0_count(&log), 2);
    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn a_refused_ate0_is_given_up_after_a_bounded_number_of_resyncs() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let echo = Arc::new(AtomicBool::new(false));
    let modem = fake_modem_shared_echo(theirs, Arc::clone(&echo), logging(Arc::clone(&log), refusing_ate0(usize::MAX)));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));
    c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.expect("learn echo");
    for i in 1..=ECHO_RESTORE_ATTEMPTS as usize {
        drop_then_command(&c).await;
        assert_eq!(ate0_count(&log), i);
    }
    for _ in 0..2 {
        drop_then_command(&c).await;
    }
    assert_eq!(ate0_count(&log), ECHO_RESTORE_ATTEMPTS as usize, "ATE0 retried without bound");
    assert!(echo.load(AtomicOrdering::SeqCst));
    drop(c);
    let _ = modem;
}

#[test]
fn qcmap_dependent_at_cmd_matches_qcmap_family_only() {
    for matched in [
        r#"AT+QMAP="WWAN""#,
        r#"at+qmap="sfe""#,
        "AT+QMAP?",
        "AT+QMAPWAC?",
        r#"AT+QDMZ=1,4,"192.168.1.2""#,
        "AT+QIP6CFG?",
        r#"AT+CFUN?;+QMAP="SFE""#,
        r#"AT+CFUN?; AT+QMAP="WWAN""#,
    ] {
        assert!(is_qcmap_dependent_at_cmd(matched), "expected match for {matched:?}");
    }
    for unmatched in [
        "AT+CFUN?",
        "AT+QTEMP",
        "AT+CGCONTRDP",
        r#"AT+QNWCFG="foo;+QMAP""#,
        "AT+QMAPPING?",
    ] {
        assert!(!is_qcmap_dependent_at_cmd(unmatched), "unexpected match for {unmatched:?}");
    }
}

#[tokio::test]
async fn native_mode_short_circuits_qcmap_single_and_preserves_batch_indices() {
    let (ours, theirs) = socketpair();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let echo = Arc::new(AtomicBool::new(false));
    let modem = fake_modem_shared_echo(theirs, echo, logging(Arc::clone(&log), resync_script(0)));
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));

    let err = c
        .exec_single_inner(
            r#"AT+QMAP="WWAN""#.into(),
            Priority::Interactive,
            Duration::from_secs(2),
            None,
            true,
        )
        .await
        .unwrap_err();
    assert!(err.contains("unavailable while QCMAP is stopped in Native mode"), "{err}");
    assert!(log.lock().unwrap().is_empty(), "QMAP command reached modem: {:?}", *log.lock().unwrap());

    let batch = c
        .exec_batch_inner(
            vec![
                ("AT+CFUN?".into(), Duration::from_secs(2)),
                (r#"AT+QMAP="SFE""#.into(), Duration::from_secs(2)),
                ("AT+QNWINFO".into(), Duration::from_secs(2)),
            ],
            Priority::Interactive,
            true,
        )
        .await
        .expect("batch result");
    assert_eq!(batch.len(), 3);
    assert_eq!(batch[0].as_ref().unwrap().body, "+CFUN: 1");
    assert!(batch[1].as_ref().unwrap_err().contains("Native mode"));
    assert_eq!(batch[2].as_ref().unwrap().body, r#"+QNWINFO: "TDD NR5G""#);
    assert_eq!(*log.lock().unwrap(), vec!["AT+CFUN?".to_string(), "AT+QNWINFO".to_string()]);

    let all_qmap = c
        .exec_batch_inner(
            vec![
                (r#"AT+QMAP="LANIP""#.into(), Duration::from_secs(2)),
                ("AT+QDMZ?".into(), Duration::from_secs(2)),
            ],
            Priority::Interactive,
            true,
        )
        .await
        .expect("all-qcmap batch");
    assert_eq!(all_qmap.len(), 2);
    assert!(all_qmap[0].as_ref().unwrap_err().contains("Native mode"));
    assert!(all_qmap[1].as_ref().unwrap_err().contains("Native mode"));
    assert_eq!(*log.lock().unwrap(), vec!["AT+CFUN?".to_string(), "AT+QNWINFO".to_string()]);

    drop(c);
    let _ = modem;
}

#[tokio::test]
async fn three_consecutive_failed_qmresync_probes_reopen_serial_fd() {
    use std::io::{Read, Write};
    use std::os::unix::io::IntoRawFd;
    use std::os::unix::net::UnixStream;

    let (a1, mut b1) = UnixStream::pair().unwrap();
    let (a2, mut b2) = UnixStream::pair().unwrap();

    // Port 1 swallows every command and every QMRESYNC probe silently (wedged /dev/smd11).
    let _t1 = std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        while let Ok(n) = b1.read(&mut buf) {
            if n == 0 {
                break;
            }
        }
    });
    // Port 2 responds normally once Actor marks port 1 broken and reopens.
    let _t2 = std::thread::spawn(move || {
        let mut acc = Vec::new();
        let mut buf = [0u8; 256];
        while let Ok(n) = b2.read(&mut buf) {
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                let line: Vec<u8> = acc.drain(..=pos).collect();
                if acc.first() == Some(&b'\n') {
                    acc.remove(0);
                }
                let cmd = String::from_utf8_lossy(&line).trim().to_string();
                if cmd.is_empty() {
                    continue;
                }
                let _ = b2.write_all(format!("{cmd}\r\r\n+CFUN: 1\r\nOK\r\n").as_bytes());
            }
        }
    });

    let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let opens_cl = opens.clone();
    let fds = std::sync::Mutex::new(VecDeque::from([a1.into_raw_fd(), a2.into_raw_fd()]));
    let client = SmdClient::spawn_with_opener(Box::new(move || {
        opens_cl.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        fds.lock().unwrap().pop_front().ok_or_else(|| "no more fds".into())
    }));

    // 1st command times out and leaves stale owed final -> next commands trigger QMRESYNC.
    let _ = client
        .exec("AT+CFUN?", Priority::Interactive, Duration::from_millis(30))
        .await;
    // Drive 3 consecutive failed QMRESYNC probes; the 3rd marks port 1 broken.
    for _ in 0..MAX_CONSECUTIVE_RESYNC_FAILURES {
        let _ = client
            .exec("AT+CFUN?", Priority::Interactive, Duration::from_millis(80))
            .await;
    }
    assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 1);
    // The wedge is remembered beyond the dropped fd (at_recovery reads it).
    let st = client.stats();
    let silent_since = st.silent_since_ms.load(AtomicOrdering::Relaxed);
    assert_ne!(silent_since, 0, "silence starts at the first unanswered command");
    assert_eq!(st.failed_cycles.load(AtomicOrdering::Relaxed), 1);

    // Next call reopens onto port 2 and succeeds cleanly!
    let recovered = client
        .exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(1))
        .await
        .expect("reopened port 2 should answer");
    assert!(recovered.ok);
    assert!(recovered.body.contains("+CFUN: 1"));
    assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 2);
    // An answer ends the silence.
    assert_eq!(st.silent_since_ms.load(AtomicOrdering::Relaxed), 0);
    assert_eq!(st.failed_cycles.load(AtomicOrdering::Relaxed), 0);
}

#[tokio::test]
async fn silence_is_counted_across_reopens_until_the_modem_answers() {
    // A port that cannot be opened at all, then one that swallows
    // everything: neither resets the silence the way a reopen resets the
    // per-fd counters.
    use std::io::Read;
    use std::os::unix::io::IntoRawFd;
    use std::os::unix::net::UnixStream;
    let (a, mut b) = UnixStream::pair().unwrap();
    let _t = std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        while let Ok(n) = b.read(&mut buf) {
            if n == 0 {
                break;
            }
        }
    });
    let fds = std::sync::Mutex::new(VecDeque::from([Err("ENOENT".to_string()), Ok(a.into_raw_fd())]));
    let client = SmdClient::spawn_with_opener(Box::new(move || {
        fds.lock().unwrap().pop_front().unwrap_or_else(|| Err("no more fds".into()))
    }));
    let st = client.stats();
    assert!(client.exec("AT", Priority::Interactive, Duration::from_millis(50)).await.is_err());
    let first = st.silent_since_ms.load(AtomicOrdering::Relaxed);
    assert_ne!(first, 0);
    assert_eq!(st.failed_cycles.load(AtomicOrdering::Relaxed), 1);
    for _ in 0..(MAX_CONSECUTIVE_RESYNC_FAILURES + 1) {
        let _ = client.exec("AT", Priority::Interactive, Duration::from_millis(40)).await;
    }
    assert_eq!(st.port_opens.load(AtomicOrdering::Relaxed), 1);
    assert_eq!(st.silent_since_ms.load(AtomicOrdering::Relaxed), first, "a reopen does not end the silence");
    assert!(st.failed_cycles.load(AtomicOrdering::Relaxed) >= 2);
    assert!(st.last_failure_ms.load(AtomicOrdering::Relaxed) >= first);
}

#[test]
fn framer_caps_pending_at_64kib_and_cursor_scans_cleanly() {
    let mut f = Framer::default();
    f.begin("AT+TEST");
    // Feed many lines in one chunk to exercise cursor scanning
    let mut chunk = Vec::new();
    chunk.extend_from_slice(b"AT+TEST\r\n");
    for i in 0..200 {
        chunk.extend_from_slice(format!("+DATA: {i}\r\n").as_bytes());
    }
    chunk.extend_from_slice(b"OK\r\n");
    let (ok, raw) = f.feed(&chunk).expect("response parsed");
    assert!(ok);
    assert!(raw.contains("+DATA: 199"));
    assert_eq!(f.pending_len(), 0);
    assert!(f.in_sync());

    // Overflow (> 64 KiB without line terminator) drops buffer and forces resync
    let noise = vec![b'X'; MAX_FRAMER_PENDING + 128];
    assert!(f.feed(&noise).is_none());
    assert_eq!(f.pending_len(), 0);
    assert!(!f.in_sync(), "overflow must force resync");

    // Starting and completing a sync probe clears the overflow flag
    f.start_sync("AT+QMRESYNC=42");
    let _ = f.feed(b"AT+QMRESYNC=42\r\nERROR\r\n");
    assert!(f.in_sync());
}

#[test]
fn smd_device_candidates_rotate_between_smd11_and_smd7() {
    let c0 = smd_device_candidates(DEFAULT_SMD_DEVICE, 0);
    assert_eq!(c0, vec![DEFAULT_SMD_DEVICE.to_string(), FALLBACK_SMD_DEVICE.to_string()]);
    let c1 = smd_device_candidates(DEFAULT_SMD_DEVICE, 1);
    assert_eq!(c1, vec![FALLBACK_SMD_DEVICE.to_string(), DEFAULT_SMD_DEVICE.to_string()]);
    let c2 = smd_device_candidates(DEFAULT_SMD_DEVICE, 2);
    assert_eq!(c2, vec![DEFAULT_SMD_DEVICE.to_string(), FALLBACK_SMD_DEVICE.to_string()]);
}

#[tokio::test]
async fn write_failure_marks_port_broken_and_reopens() {
    let (a1, b1) = socketpair();
    let (a2, b2) = socketpair();
    // Close peer b1 immediately so writes to a1 fail with EPIPE/ECONNRESET
    unsafe { libc::close(b1) };
    let _t2 = fake_modem(b2, true, Box::new(|_| vec![(0, "+CFUN: 1\r\nOK\r\n".into())]));

    let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let opens_cl = opens.clone();
    let fds = std::sync::Mutex::new(VecDeque::from([a1, a2]));
    let client = SmdClient::spawn_with_opener(Box::new(move || {
        opens_cl.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        fds.lock().unwrap().pop_front().ok_or_else(|| "no more fds".into())
    }));

    let err = client
        .exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(err.contains("Broken"), "write/read failure must mark broken: {err}");

    let ok = client
        .exec("AT+CFUN?", Priority::Interactive, Duration::from_secs(1))
        .await
        .expect("second call must reopen onto healthy port");
    assert!(ok.ok);
    assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn non_ascii_at_input_is_rejected_without_panicking() {
    for bad in [
        "ATé",
        "éAT",
        "€",
        "AT+€€€",
        "AT+QMAP=é",
        "aé;AT+QMAP?",
        "AT+CSQ;€+QMAP?",
        "AT+QÉ",
        "AT+CSQ\x07",
    ] {
        assert!(sanitize_at_command(bad).is_err(), "expected error for {bad:?}");
        // Must never panic on byte-index slicing regardless of UTF-8 boundaries.
        let _ = is_qcmap_dependent_at_cmd(bad);
    }
    assert!(is_qcmap_dependent_at_cmd("é;AT+QMAP?"));
    assert!(!is_qcmap_dependent_at_cmd("€€€"));
    assert!(sanitize_at_command("AT+CSQ").is_ok());
}

#[tokio::test]
async fn emergency_preempts_slow_console_command_even_when_launched_inside_telemetry_batch() {
    let (ours, theirs) = socketpair();
    let aborted = Arc::new(AtomicBool::new(false));
    let ab = Arc::clone(&aborted);
    let mut scanning = false;
    let modem = fake_modem(
        theirs,
        false,
        Box::new(move |cmd| {
            if cmd == "AT+ITEM" {
                return vec![(150, "\r\nOK\r\n".into())];
            }
            if cmd == "AT+COPS=?" {
                scanning = true;
                return vec![];
            }
            if scanning {
                scanning = false;
                ab.store(true, AtomicOrdering::SeqCst);
                let mut out = vec![(5, "\r\nOK\r\n".to_string())];
                if !cmd.is_empty() {
                    out.push((5, "\r\n+CFUN: 1\r\n\r\nOK\r\n".into()));
                }
                return out;
            }
            if cmd.is_empty() {
                return vec![];
            }
            vec![(5, "\r\n+CFUN: 1\r\n\r\nOK\r\n".into())]
        }),
    );
    let c = client_on(ours, Arc::new(AtomicU64::new(0)));

    // 1. Start a Telemetry batch; item 0 takes 150 ms.
    let c_batch = c.clone();
    let batch = tokio::spawn(async move {
        let cmds = vec![
            ("AT+ITEM".to_string(), Duration::from_secs(2)),
            ("AT+ITEM".to_string(), Duration::from_secs(2)),
            ("AT+ITEM".to_string(), Duration::from_secs(2)),
        ];
        c_batch.exec_batch(cmds, Priority::Telemetry).await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 2. Enqueue a slow Interactive console command (AT+COPS=?) while item 0 is running.
    //    It will be popped inside `run_batch_preemptors(Telemetry)` between item 0 and item 1!
    let c_console = c.clone();
    let console = tokio::spawn(async move {
        c_console
            .exec("AT+COPS=?", Priority::Interactive, Duration::from_secs(60))
            .await
    });
    tokio::time::sleep(Duration::from_millis(250)).await;

    // 3. Enqueue an Emergency AT+CFUN? while AT+COPS=? is running inside run_batch_preemptors.
    //    Previously run_batch_preemptors passed allow_yield=false, blocking Emergency for 60-180s!
    let t0 = Instant::now();
    let em = c
        .exec("AT+CFUN?", Priority::Emergency, Duration::from_secs(5))
        .await
        .expect("emergency command must preempt slow console command inside telemetry batch");
    assert_eq!(em.body, "+CFUN: 1");
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "emergency waited {:?} behind mid-batch console AT+COPS=?",
        t0.elapsed()
    );
    assert!(aborted.load(AtomicOrdering::SeqCst), "slow console scan should have been aborted");
    let console_err = console.await.unwrap().unwrap_err();
    assert!(console_err.contains("preempted"), "{console_err}");

    // Telemetry batch finishes cleanly after preemption.
    let results = batch.await.unwrap().unwrap();
    assert_eq!(results.len(), 3);
    assert!(results.iter().all(|r| r.as_ref().is_ok_and(|r| r.ok)));
    drop(c);
    let _ = modem;
}

#[test]
fn reader_wait_ends_on_data_or_on_the_stop_signal_without_a_timeout() {
    let (a, b) = socketpair();
    let stop = StopFd::new().unwrap();
    // Nothing to read and no stop: a bounded wait reports the timeout.
    assert_eq!(poll_readable_or_stop(a, stop.0, 20), Some(ReadWake::TimedOut));
    assert_eq!(unsafe { libc::write(b, b"x".as_ptr().cast(), 1) }, 1);
    assert_eq!(poll_readable_or_stop(a, stop.0, -1), Some(ReadWake::Readable));
    // The stop signal wins and needs no timeout to be noticed.
    stop.signal();
    assert_eq!(poll_readable_or_stop(a, stop.0, -1), Some(ReadWake::Stop));
    unsafe {
        libc::close(a);
        libc::close(b);
    }
}

#[tokio::test]
async fn dropping_the_port_stops_the_blocked_reader_at_once() {
    let (a, b) = socketpair();
    // Count the descriptors the reader holds through its dup of `a`: the
    // peer sees EOF only when every copy is closed.
    let port = Port::start(a).unwrap();
    let t0 = Instant::now();
    drop(port);
    // Reader (blocked in poll with no timeout) and writer both close
    // their descriptors: the peer reads EOF promptly.
    let mut buf = [0u8; 8];
    let n = tokio::task::spawn_blocking(move || {
        let mut pfd = libc::pollfd { fd: b, events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 3000) };
        let n = if rc > 0 { unsafe { libc::read(b, buf.as_mut_ptr().cast(), buf.len()) } } else { -2 };
        unsafe { libc::close(b) };
        n
    })
    .await
    .unwrap();
    assert_eq!(n, 0, "reader did not release the device after the port was dropped");
    assert!(t0.elapsed() < Duration::from_millis(1500), "took {:?}", t0.elapsed());
}

#[test]
fn per_command_table_counts_times_and_stays_bounded() {
    let st = SmdStats::default();
    st.observe_command("AT+QENG=\"servingcell\"", 30_000, true);
    st.observe_command("AT+QENG=\"servingcell\"", 50_000, true);
    st.observe_command("AT+CFUN?", 400, false);
    let rows = st.per_command_snapshot();
    assert_eq!(rows[0].command, "AT+QENG=\"servingcell\"");
    assert_eq!((rows[0].count, rows[0].total_us, rows[0].max_us, rows[0].failed), (2, 80_000, 50_000, 0));
    assert_eq!((rows[1].count, rows[1].failed), (1, 1));
    // Console users can send anything: the table never grows past its cap.
    for i in 0..500 {
        st.observe_command(&format!("AT+QCFG=\"x{i}\""), 100, true);
    }
    let rows = st.per_command_snapshot();
    assert!(rows.len() <= PER_COMMAND_MAX + 1, "{}", rows.len());
    assert_eq!(rows.iter().map(|r| r.count).sum::<u64>(), 503);
    assert!(rows.iter().any(|r| r.command == PER_COMMAND_OTHER));
    // Long lines are keyed by a prefix, cut on a character boundary.
    st.observe_command(&"é".repeat(100), 1, true);
    st.observe_command(&format!("AT+QENG=\"servingcell\";{}", "+QCFG=\"é\";".repeat(30)), 1, true);
}

#[test]
fn per_command_keys_never_hold_argument_values() {
    for (line, key) in [
        ("AT+CFUN?", "AT+CFUN?"),
        ("AT+QCAINFO", "AT+QCAINFO"),
        ("AT+CGDCONT=?", "AT+CGDCONT=?"),
        ("AT+QENG=\"servingcell\"", "AT+QENG=\"servingcell\""),
        ("at+qnwprefcfg=\"lte_band\",2:66", "AT+QNWPREFCFG=\"lte_band\",…"),
        ("AT+QNWLOCK=\"common/4g\",1,66786,371", "AT+QNWLOCK=\"common/4g\",…"),
        ("AT+CPIN=\"1234\"", "AT+CPIN=…"),
        ("AT+CPIN=1234", "AT+CPIN=…"),
        ("AT+CLCK=\"SC\",1,\"1234\"", "AT+CLCK=…"),
        ("AT+QICSGP=1,1,\"apn\",\"user\",\"hunter2\"", "AT+QICSGP=…"),
        ("AT+CGDCONT=1,\"IPV4V6\",\"secret.apn\"", "AT+CGDCONT=…"),
        ("ATD5551234;", "ATD…;"),
        ("ATE0", "ATE…"),
        ("AT+CSQ;+CPIN=\"1234\";+C5GREG?", "AT+CSQ;+CPIN=…;+C5GREG?"),
        // a selector that is not a plain word is data
        ("AT+QCFG=\"my secret\",1", "AT+QCFG=…"),
        // a ';' inside quotes does not start a new command
        ("AT+CPIN=\"12;34\"", "AT+CPIN=…"),
        ("1234 sms body", "(other)"),
        ("", "(other)"),
    ] {
        assert_eq!(stat_key(line), key, "{line}");
    }
    let st = SmdStats::default();
    for line in ["AT+CPIN=\"4321\"", "AT+CLCK=\"SC\",1,\"4321\"", "AT+QICSGP=1,1,\"a\",\"u\",\"pw4321\""] {
        st.observe_command(line, 10, true);
    }
    assert!(st.per_command_snapshot().iter().all(|r| !r.command.contains("4321")));
}

#[tokio::test]
async fn completed_commands_land_in_the_per_command_table() {
    let (a, b) = socketpair();
    let modem = fake_modem(b, false, standard_script(0));
    let opens = Arc::new(AtomicU64::new(0));
    let c = client_on(a, opens);
    let r = c.exec("AT+CFUN?", Priority::Telemetry, Duration::from_secs(2)).await.unwrap();
    assert!(r.ok);
    let rows = c.stats().per_command_snapshot();
    assert!(rows.iter().any(|r| r.command == "AT+CFUN?" && r.count == 1 && r.failed == 0), "{rows:?}");
    drop(c);
    let _ = modem;
}
