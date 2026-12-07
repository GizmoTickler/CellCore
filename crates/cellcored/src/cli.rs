use std::{
    env,
    fs,
    io::{BufRead, BufReader, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::Path,
    process,
    time::{Duration, Instant},
};

use crate::{
    ipc::{IpcRequest, IpcResponse, detect_first_up_rmnet, format_r10_status_lines, ipc_socket_path, read_proc_uptime_secs},
    reconcile::run_boot_reconcile,
    smd::DirectSession,
    uci::{run_cmd_blocking, run_cmd_blocking_timeout},
};

pub const DAEMON_LOCK_PATH: &str = "/var/run/cellcored.lock";

/// Route10 kills its SSH session after 25 s; everything the CLI does for a
/// Route10 command must finish before this.
const R10_CLI_BUDGET: Duration = Duration::from_secs(23);
/// IPC read timeout for `status` (daemon answers within 18 s).
const IPC_STATUS_TIMEOUT: Duration = Duration::from_secs(20);
/// IPC read timeout for recovery actions (daemon answers within 20 s).
const IPC_ACTION_TIMEOUT: Duration = Duration::from_secs(22);
/// `metrics` and `role` are answered from memory; never block Route10 long.
const IPC_QUICK_TIMEOUT: Duration = Duration::from_secs(8);

pub fn daemon_lock_path() -> String {
    env::var("QM_LOCK_PATH").unwrap_or_else(|_| crate::paths::p(DAEMON_LOCK_PATH))
}

fn smd_device() -> String {
    crate::paths::smd_device()
}

/// Exclusive ownership of the AT device. The daemon holds it for its whole
/// lifetime; the CLI may only open the device directly while holding it.
/// The kernel drops the lock when the holder dies, so it can never go stale.
pub struct DeviceLock {
    _file: fs::File,
}

fn flock_file(path: &str, blocking: bool) -> Result<Option<DeviceLock>, String> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = Path::new(path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open {path}: {e}"))?;
    let op = if blocking { libc::LOCK_EX } else { libc::LOCK_EX | libc::LOCK_NB };
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(Some(DeviceLock { _file: file }));
        }
        let err = std::io::Error::last_os_error();
        match err.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => return Ok(None),
            _ => return Err(format!("flock {path}: {err}")),
        }
    }
}

/// Daemon side: block until the device lock is ours (a CLI fallback that is
/// mid-sequence finishes first).
#[cfg_attr(not(test), allow(dead_code))]
pub fn acquire_daemon_lock(path: &str) -> Result<DeviceLock, String> {
    flock_file(path, true)?.ok_or_else(|| "lock unavailable".to_string())
}

/// Daemon start: take the device lock, waiting at most `wait` for a holder
/// to let go (a CLI fallback finishing its sequence, or the previous daemon
/// still shutting down during a restart). `Ok(None)` means another process
/// still holds it: the caller must not touch the modem, reconcile or the IPC
/// socket.
pub fn acquire_daemon_lock_within(path: &str, wait: Duration) -> Result<Option<DeviceLock>, String> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(lock) = flock_file(path, false)? {
            return Ok(Some(lock));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Any other process running as `cellcored` (covers daemons from older
/// builds that do not take the lock).
fn other_daemon_process_alive() -> bool {
    let me = process::id().to_string();
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    entries.flatten().any(|e| {
        let name = e.file_name().to_string_lossy().to_string();
        name.bytes().all(|b| b.is_ascii_digit())
            && name != me
            && fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == "cellcored")
    })
}

/// How long a refused non-blocking lock attempt is retried before the lock
/// counts as held. `flock` belongs to the open file description, so a child
/// forked by the previous holder (or by any thread of it) carries a duplicate
/// of the lock fd from `fork` until its `exec` closes it (the fd is
/// `O_CLOEXEC`). During that window the lock outlives its owner by a few
/// hundred microseconds; a real holder keeps it far longer than this.
const LOCK_HANDOVER_GRACE: Duration = Duration::from_millis(300);
const LOCK_HANDOVER_STEP: Duration = Duration::from_millis(10);

/// Non-blocking lock that tolerates the fork-to-exec handover window.
fn try_lock_with_handover_grace(lock_path: &str) -> Option<DeviceLock> {
    let deadline = Instant::now() + LOCK_HANDOVER_GRACE;
    loop {
        match flock_file(lock_path, false) {
            Ok(Some(lock)) => return Some(lock),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(LOCK_HANDOVER_STEP),
            Ok(None) | Err(_) => return None,
        }
    }
}

/// Direct /dev/smd access is allowed only when no daemon is alive: we must
/// get the lock *and* see no cellcored process. Holding the returned lock
/// also serialises concurrent CLI fallbacks.
pub fn try_direct_access(lock_path: &str, check_procs: bool) -> Option<DeviceLock> {
    if check_procs && other_daemon_process_alive() {
        return None;
    }
    let lock = try_lock_with_handover_grace(lock_path)?;
    if check_procs && other_daemon_process_alive() {
        return None;
    }
    Some(lock)
}

/// Write to stdout without panicking if Route10 already hung up (panic=abort
/// would otherwise kill us mid recovery sequence).
fn out(text: &str) {
    let mut so = std::io::stdout();
    let _ = so.write_all(text.as_bytes());
    let _ = so.flush();
}

pub fn call_daemon_sync(req: &IpcRequest) -> Result<IpcResponse, String> {
    call_daemon_sync_timeout(req, IPC_ACTION_TIMEOUT)
}

pub fn call_daemon_sync_timeout(req: &IpcRequest, read_timeout: Duration) -> Result<IpcResponse, String> {
    call_daemon_with_peer_pid(req, read_timeout).map(|(resp, _)| resp)
}

/// Pid of the process on the other end of a connected Unix socket, from the
/// kernel (`SO_PEERCRED`), not from anything the peer says.
fn peer_pid(stream: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for the duration of the call and
    // `len` holds the size of `cred`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    (rc == 0 && cred.pid > 0).then_some(cred.pid as u32)
}

/// Like [`call_daemon_sync_timeout`], also returning the daemon's pid.
fn call_daemon_with_peer_pid(req: &IpcRequest, read_timeout: Duration) -> Result<(IpcResponse, Option<u32>), String> {
    let sock_path = ipc_socket_path();
    let mut stream = UnixStream::connect(&sock_path)
        .map_err(|e| format!("connect {sock_path}: {e}"))?;
    let pid = peer_pid(&stream);
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut payload = serde_json::to_string(req).map_err(|e| e.to_string())?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("write ipc: {e}"))?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader
        .read_line(&mut line)
        .map_err(|e| format!("read ipc: {e}"))?;
    let resp = serde_json::from_str::<IpcResponse>(line.trim()).map_err(|e| format!("parse ipc: {e}"))?;
    Ok((resp, pid))
}

fn resolve_r10_command(ssh_orig: Option<&str>, args: &[String]) -> Option<String> {
    if let Some(cmd) = ssh_orig.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(cmd.to_string());
    }
    if args.is_empty() || args.iter().any(|a| a.trim().is_empty()) {
        return None;
    }
    Some(args.join(" ").trim().to_string())
}

pub fn run_r10_modem_ctl(args: &[String]) -> i32 {
    let ssh_orig = env::var("SSH_ORIGINAL_COMMAND").ok();
    let Some(cmd) = resolve_r10_command(ssh_orig.as_deref(), args) else {
        out("error=rejected_command\n");
        return 2;
    };
    let cmd = cmd.as_str();
    let started = Instant::now();

    match cmd {
        "status" => {
            if let Ok(resp) = call_daemon_sync_timeout(&IpcRequest::R10Status, IPC_STATUS_TIMEOUT)
                && resp.ok
            {
                out(&resp.output);
                return 0;
            }
            // Never open the device while a daemon is alive: if it is up but
            // did not answer, report the AT channel as not OK.
            let text = match try_direct_access(&daemon_lock_path(), true) {
                Some(_lock) => direct_r10_status_fallback(started),
                None => r10_status_without_at(started),
            };
            out(&text);
            0
        }
        "wan-restart" | "modem-reset" => {
            let req = if cmd == "wan-restart" { IpcRequest::R10WanRestart } else { IpcRequest::R10ModemReset };
            if let Ok(resp) = call_daemon_sync_timeout(&req, IPC_ACTION_TIMEOUT)
                && resp.ok
            {
                out(&resp.output);
                return 0;
            }
            match try_direct_access(&daemon_lock_path(), true) {
                Some(_lock) => {
                    // Daemon not running. Finish the sequence even if Route10
                    // hangs up: a CFUN=0 must always be followed by CFUN=1.
                    unsafe {
                        libc::signal(libc::SIGHUP, libc::SIG_IGN);
                        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                    }
                    if cmd == "wan-restart" {
                        direct_wan_restart();
                    } else {
                        direct_modem_reset();
                    }
                    out(&format!("result=ok action={cmd}\n"));
                    0
                }
                None => {
                    // Daemon alive (or another fallback running): it owns the
                    // sequence; do not run it a second time.
                    out(&format!("result=ok action={cmd} state=in_progress running=daemon\n"));
                    0
                }
            }
        }
        "reboot" => {
            if let Ok(resp) = call_daemon_sync(&IpcRequest::R10Reboot)
                && resp.ok
            {
                out(&resp.output);
                return 0;
            }
            let _ = run_cmd_blocking("sync", &[]);
            let _ = run_cmd_blocking("/sbin/reboot", &[]);
            out("result=ok action=reboot\n");
            0
        }
        "metrics" => match call_daemon_sync_timeout(&IpcRequest::Metrics, IPC_QUICK_TIMEOUT) {
            Ok(resp) if resp.ok => {
                out(&resp.output);
                0
            }
            // Nothing on stdout: a caller writing a .prom file must not get
            // an error string as exposition text.
            Ok(resp) => err_line(&format!("error=metrics_failed {}", resp.error.unwrap_or_default())),
            Err(e) => err_line(&format!("error=daemon_unavailable {e}")),
        },
        c if c.split_whitespace().next() == Some("role") => {
            let words: Vec<&str> = c.split_whitespace().collect();
            let Some(role) = words.get(1).filter(|_| words.len() == 2).filter(|r| matches!(**r, "active" | "standby")) else {
                out("error=rejected_command\n");
                return 2;
            };
            match call_daemon_sync_timeout(&IpcRequest::Role { role: (*role).to_string() }, IPC_QUICK_TIMEOUT) {
                Ok(resp) if resp.ok => {
                    out(&resp.output);
                    0
                }
                Ok(resp) => {
                    out(&format!("error=role_failed {}\n", resp.error.unwrap_or_default()));
                    1
                }
                Err(_) => {
                    out("error=daemon_unavailable\n");
                    1
                }
            }
        }
        _ => {
            out("error=rejected_command\n");
            2
        }
    }
}

fn err_line(text: &str) -> i32 {
    let mut se = std::io::stderr();
    let _ = writeln!(se, "{text}");
    1
}

fn remaining(started: Instant, cap: Duration) -> Duration {
    R10_CLI_BUDGET.saturating_sub(started.elapsed()).min(cap)
}

fn wan_status_blocking(started: Instant) -> (u8, u64, String) {
    let (mut wan_up, mut wan_uptime, mut l3_device) = (0u8, 0u64, String::from("none"));
    for iface in ["network.interface.wan", "network.interface.wan_v6"] {
        let budget = remaining(started, Duration::from_secs(2));
        if budget.is_zero() {
            break;
        }
        if let Ok(out) = run_cmd_blocking_timeout("ubus", &["call", iface, "status"], budget)
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&out)
            && v.get("up").and_then(|x| x.as_bool()) == Some(true)
        {
            wan_up = 1;
            if wan_uptime == 0 {
                wan_uptime = v.get("uptime").and_then(|x| x.as_u64()).unwrap_or(0);
            }
            if l3_device == "none"
                && let Some(dev) = v.get("l3_device").and_then(|x| x.as_str())
                && !dev.is_empty()
            {
                l3_device = dev.to_string();
            }
        }
    }
    if wan_up == 0
        && let Some(dev) = crate::netlink::detect_active_rmnet_wan_live()
    {
        wan_up = 1;
        l3_device = dev;
        wan_uptime = read_proc_uptime_secs().max(1);
    }
    if l3_device == "none" {
        l3_device = detect_first_up_rmnet();
    }
    (wan_up, wan_uptime, l3_device)
}

/// Same 17 keys, AT fields empty (at_token_ok=0, cfun=-1).
fn r10_status_without_at(started: Instant) -> String {
    let (wan_up, wan_uptime, l3_device) = wan_status_blocking(started);
    format_r10_status_lines(wan_up, wan_uptime, &l3_device, read_proc_uptime_secs(), "", "", "", "")
}

fn run_direct_r10_queries<F>(mut opener: F, started: Instant) -> [String; 4]
where
    F: FnMut() -> Result<DirectSession, String>,
{
    const CMDS: [&str; 4] = [
        "AT+CFUN?",
        "AT+QENG=\"servingcell\"",
        "AT+QRSRP",
        "AT+QNWINFO",
    ];
    let mut bodies: [String; 4] = Default::default();
    let Ok(mut session) = opener() else {
        return bodies;
    };
    for (i, cmd) in CMDS.iter().enumerate() {
        let budget = remaining(started, Duration::from_secs(4));
        if budget.is_zero() {
            break;
        }
        match session.exec(cmd, budget) {
            Ok(r) => {
                if i == 0
                    && crate::parsers::parse_scalar_at_value(&r.body, "+CFUN:")
                        .parse::<i32>()
                        .is_err()
                {
                    let retry_budget = remaining(started, Duration::from_secs(4));
                    if !retry_budget.is_zero()
                        && let Ok(r2) = session.exec(cmd, retry_budget)
                    {
                        bodies[i] = r2.body;
                        continue;
                    }
                }
                bodies[i] = r.body;
            }
            Err(e) if i == 0 && !e.starts_with("Direct SMD AT timed out") => {
                let retry_budget = remaining(started, Duration::from_secs(4));
                if !retry_budget.is_zero()
                    && let Ok(mut reopened) = opener()
                {
                    if let Ok(r2) = reopened.exec(cmd, retry_budget) {
                        bodies[i] = r2.body;
                    }
                    session = reopened;
                }
            }
            Err(_) => {}
        }
    }
    bodies
}

fn direct_r10_status_fallback(started: Instant) -> String {
    let (wan_up, wan_uptime, l3_device) = wan_status_blocking(started);
    let modem_uptime_s = read_proc_uptime_secs();
    let bodies = run_direct_r10_queries(|| DirectSession::open(&smd_device()), started);
    format_r10_status_lines(
        wan_up,
        wan_uptime,
        &l3_device,
        modem_uptime_s,
        &bodies[0],
        &bodies[1],
        &bodies[2],
        &bodies[3],
    )
}

fn restore_native_dataplane_if_needed() {
    if crate::dataplane::load_persisted_native_state().is_some_and(|st| st.native_active)
        && let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build()
    {
        let _ = rt.block_on(crate::dataplane::restore_from_persisted_state());
    }
}

fn direct_wan_restart() {
    restore_native_dataplane_if_needed();
    if let Ok(mut s) = DirectSession::open(&smd_device()) {
        let cfun = s.exec("AT+CFUN?", Duration::from_secs(5)).map(|r| r.body).unwrap_or_default();
        if crate::parsers::parse_scalar_at_value(&cfun, "+CFUN:").trim() != "1" {
            let _ = s.exec("AT+CFUN=1", Duration::from_secs(10));
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    let _ = run_cmd_blocking_timeout("ubus", &["call", "network.interface.wan", "down"], Duration::from_secs(3));
    std::thread::sleep(Duration::from_secs(2));
    let _ = run_cmd_blocking_timeout("ubus", &["call", "network.interface.wan", "up"], Duration::from_secs(3));
    let _ = run_cmd_blocking_timeout("ubus", &["call", "network.interface.wan_v6", "up"], Duration::from_secs(3));
}

fn direct_modem_reset() {
    restore_native_dataplane_if_needed();
    if let Ok(mut s) = DirectSession::open(&smd_device()) {
        let _ = s.exec("AT+CFUN=0", Duration::from_secs(10));
        std::thread::sleep(Duration::from_secs(3));
        let _ = s.exec("AT+CFUN=1", Duration::from_secs(15));
    }
    std::thread::sleep(Duration::from_secs(5));
    let _ = run_cmd_blocking_timeout("ubus", &["call", "network.interface.wan", "up"], Duration::from_secs(3));
    let _ = run_cmd_blocking_timeout("ubus", &["call", "network.interface.wan_v6", "up"], Duration::from_secs(3));
}

/// Direct AT only when no daemon is alive; `None` = refused.
fn direct_exec(cmd: &str, timeout: Duration) -> Option<Result<crate::smd::AtResponse, String>> {
    let _lock = try_direct_access(&daemon_lock_path(), true)?;
    Some(DirectSession::open(&smd_device()).and_then(|mut s| s.exec(cmd, timeout)))
}

/// One contiguous, self-delimiting string in the binary that names the
/// version it was built from. `scripts/lib/release-lib.sh` reads it out of
/// the cross-compiled file (which cannot be executed on the build host) and
/// refuses to package a binary whose version is not the one being released.
pub const VERSION_MARKER: &str = concat!("CELLCORE_PKG_VERSION=", env!("CARGO_PKG_VERSION"), ";");

/// The version, read back out of [`VERSION_MARKER`] so the marker is live
/// data that the linker keeps.
fn marker_version() -> &'static str {
    std::hint::black_box(VERSION_MARKER)
        .trim_start_matches("CELLCORE_PKG_VERSION=")
        .trim_end_matches(';')
}

pub fn run_cellctl(args: &[String]) -> i32 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "version" | "--version" | "-V" => {
            println!("cellcored {} (RM551E-GL SDX75)", marker_version());
            0
        }
        "overlay" => crate::overlay::run_cli(&args[1..]),
        "firmware-flash" => crate::firmware_ab::run_cli(&args[1..]),
        "reconcile" => {
            if let Ok(resp) = call_daemon_sync(&IpcRequest::Reconcile)
                && resp.ok
            {
                println!("{}", resp.output);
                return 0;
            }
            let r = run_boot_reconcile(false);
            println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
            0
        }
        "status" => match call_daemon_sync(&IpcRequest::QuectelStatus) {
            Ok(resp) if resp.ok => {
                print!("{}", resp.output);
                0
            }
            Ok(resp) => {
                eprintln!("{}", resp.error.unwrap_or_else(|| "status failed".into()));
                1
            }
            Err(_) => {
                let started = Instant::now();
                let text = match try_direct_access(&daemon_lock_path(), true) {
                    Some(_lock) => direct_r10_status_fallback(started),
                    None => r10_status_without_at(started),
                };
                print!("{text}");
                0
            }
        },
        "at" => {
            let cmd = args[1..].join(" ");
            if cmd.trim().is_empty() {
                eprintln!("Usage: cellctl at <AT_COMMAND>");
                return 2;
            }
            match call_daemon_sync(&IpcRequest::QuectelAt {
                command: cmd.clone(),
                timeout_secs: Some(12),
            }) {
                Ok(resp) => {
                    println!("{}", resp.output);
                    if resp.ok { 0 } else { 1 }
                }
                Err(ipc_err) => match direct_exec(&cmd, Duration::from_secs(12)) {
                    Some(Ok(r)) => {
                        println!("{}", r.body);
                        if r.ok { 0 } else { 1 }
                    }
                    Some(Err(e)) => {
                        eprintln!("AT error: {e}");
                        1
                    }
                    None => {
                        eprintln!("cellcored is running but did not answer ({ipc_err}); not opening the AT device directly");
                        1
                    }
                },
            }
        }
        // Prometheus text of the running daemon; `--at` prints the AT channel
        // counters and the per-command table instead. Always through IPC: a
        // daemon that is not running is an error, never started from here.
        "metrics" => {
            let req = match args.get(1).map(String::as_str) {
                None => IpcRequest::Metrics,
                Some("--at") => IpcRequest::AtStats,
                Some(_) => {
                    eprintln!("Usage: cellctl metrics [--at]");
                    return 2;
                }
            };
            print_ipc_output(&req, IPC_QUICK_TIMEOUT)
        }
        // Development aid (scripts/dev/bench-modem.sh): serialisation timings
        // measured inside the running daemon. Not listed in the usage text.
        "bench" if args.get(1).map(String::as_str) == Some("speedtest") => {
            print_ipc_output(&IpcRequest::BenchSpeedtest, IPC_ACTION_TIMEOUT)
        }
        "bench" => {
            let iters = match args.get(1).map(|s| s.parse::<u32>()) {
                None => None,
                Some(Ok(n)) => Some(n),
                Some(Err(_)) => {
                    eprintln!("Usage: cellctl bench [ITERATIONS | speedtest]");
                    return 2;
                }
            };
            print_ipc_output(&IpcRequest::Bench { iters }, IPC_ACTION_TIMEOUT)
        }
        "speedtest" => speedtest_cmd(&args[1..]),
        "lan" => {
            let req = IpcRequest::QuectelAt {
                command: "AT+QMAP=\"LANIP\"".into(),
                timeout_secs: Some(4),
            };
            let lanip = match call_daemon_sync(&req) {
                Ok(resp) => resp.output,
                Err(_) => direct_exec("AT+QMAP=\"LANIP\"", Duration::from_secs(4))
                    .and_then(|r| r.ok())
                    .map(|r| r.body)
                    .unwrap_or_default(),
            };
            println!("{lanip}");
            0
        }
        "verify" => run_verify(&args[1..]),
        "upgrade" => run_upgrade(&args[1..]),
        "acme" => crate::acme::run_cli(&args[1..]),
        "security" => crate::hardening::run_cli(&args[1..]),
        "dataplane-restore" => crate::dataplane::run_dataplane_restore_cli(),
        _ => {
            eprintln!("Usage: cellctl <status|metrics [--at]|at <CMD>|reconcile|dataplane-restore|verify [--expect-wan 0|1] [--expect-version V] [--timeout SECS]|upgrade [--check | --yes [--allow-downgrade] [--version V]]|acme <status|config|issue|reset>|security <audit|harden>|overlay <status|pivot|remount-rw|revert>|firmware-flash <status|inspect|flash|switch|rollback|confirm>|speedtest [cloudflare|ookla] [--server ID] [--json]|speedtest servers [--refresh]|speedtest stop|lan>");
            2
        }
    }
}

/// Send one read-only request to the running daemon and print its output.
/// Nothing goes to stdout on failure (a caller writing a `.prom` file must
/// not get an error string as exposition text).
const SPEEDTEST_USAGE: &str = "Usage: cellctl speedtest [cloudflare|ookla] [--server ID] [--json]
       cellctl speedtest servers [--refresh]   nearby Ookla servers
       cellctl speedtest stop
Runs the daemon's built-in speed test (the console's Speed test page) and prints the result.
--server picks an Ookla server by number (implies ookla); Ctrl-C stops the run.";

/// A whole run can take ~30 s; give up (and stop it) well after that.
const SPEEDTEST_CLI_DEADLINE: Duration = Duration::from_secs(180);

static SPEEDTEST_INTERRUPTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn speedtest_on_sigint(_: libc::c_int) {
    SPEEDTEST_INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Parsed `cellctl speedtest` run arguments: (engine, server, json).
fn parse_speedtest_args(args: &[String]) -> Result<(Option<String>, Option<i64>, bool), String> {
    let mut engine: Option<String> = None;
    let mut server_id = None;
    let mut json = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "cloudflare" | "ookla" if engine.is_none() => engine = Some(a.clone()),
            "--server" => match it.next().and_then(|v| v.parse::<i64>().ok()).filter(|id| *id > 0) {
                Some(id) => server_id = Some(id),
                None => return Err("--server needs a positive server number".into()),
            },
            "--json" => json = true,
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }
    if server_id.is_some() && engine.is_none() {
        engine = Some("ookla".into());
    }
    Ok((engine, server_id, json))
}

/// Daemon-relayed text (partly from remote servers) with control
/// characters dropped, so it cannot move the terminal or add output lines.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// One progress line for a phase of a running test (stderr).
fn speedtest_phase_line(phase: &str, live: &serde_json::Value) -> Option<String> {
    let server = || {
        let name = live["serverName"].as_str().unwrap_or("");
        match live["serverLocation"].as_str().filter(|l| !l.is_empty()) {
            Some(loc) => format!("{name} ({loc})"),
            None => name.to_string(),
        }
    };
    Some(match phase {
        "starting" => "starting…".into(),
        "servers" => "choosing the nearest Ookla server…".into(),
        "ping" => format!("server: {}; measuring latency…", clean(&server())),
        "download" => "measuring download…".into(),
        "upload" => "measuring upload…".into(),
        _ => return None,
    })
}

/// The finished run as `key=value` lines; fields the run did not produce
/// are left out.
fn format_speedtest_result(live: &serde_json::Value) -> String {
    let mut out = String::new();
    let mut line = |k: &str, v: Option<String>| {
        if let Some(v) = v.map(|v| clean(&v)).filter(|v| !v.is_empty()) {
            out.push_str(&format!("{k}={v}\n"));
        }
    };
    let s = |k: &str| live[k].as_str().map(str::to_string);
    let n = |k: &str| live[k].as_f64().map(|v| format!("{v}"));
    line("engine", s("engine").map(|e| if e == "native" { "cloudflare".into() } else { e }));
    line("server", s("serverName"));
    line("server_location", s("serverLocation"));
    line("download_mbps", n("downloadMbps"));
    line("upload_mbps", n("uploadMbps"));
    line("ping_ms", n("pingMs"));
    line("jitter_ms", n("jitterMs"));
    line("download_latency_ms", n("dlLatencyIqm"));
    line("upload_latency_ms", n("ulLatencyIqm"));
    line("packet_loss_pct", n("packetLoss"));
    line("bufferbloat", s("bufferbloatGrade"));
    line("external_ip", s("externalIp"));
    out
}

fn speedtest_cmd(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("-h" | "--help" | "help") => {
            println!("{SPEEDTEST_USAGE}");
            return 0;
        }
        Some("servers") => {
            let refresh = match args.get(1).map(String::as_str) {
                None => false,
                Some("--refresh") => true,
                Some(_) => {
                    eprintln!("{SPEEDTEST_USAGE}");
                    return 2;
                }
            };
            return print_ipc_output(&IpcRequest::SpeedtestServers { refresh }, IPC_STATUS_TIMEOUT);
        }
        Some("stop") => return print_ipc_output(&IpcRequest::SpeedtestStop, IPC_QUICK_TIMEOUT),
        _ => {}
    }
    let (engine, server_id, json) = match parse_speedtest_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("cellctl speedtest: {e}\n{SPEEDTEST_USAGE}");
            return 2;
        }
    };
    match call_daemon_sync_timeout(&IpcRequest::SpeedtestStart { engine, server_id }, IPC_ACTION_TIMEOUT) {
        Ok(r) if r.ok => {}
        Ok(r) => return err_line(&format!("error=request_failed {}", r.error.unwrap_or_default())),
        Err(e) => return err_line(&format!("error=daemon_unavailable {e}")),
    }
    // SAFETY: the handler only stores to an atomic (async-signal-safe).
    unsafe {
        libc::signal(libc::SIGINT, speedtest_on_sigint as *const () as libc::sighandler_t);
    }
    let stop = || {
        let _ = call_daemon_sync_timeout(&IpcRequest::SpeedtestStop, IPC_QUICK_TIMEOUT);
    };
    let started = Instant::now();
    let mut last_phase = String::new();
    loop {
        if SPEEDTEST_INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst) {
            stop();
            eprintln!("stopped");
            return 130;
        }
        let live: serde_json::Value = match call_daemon_sync_timeout(&IpcRequest::SpeedtestStatus, IPC_QUICK_TIMEOUT) {
            Ok(r) if r.ok => serde_json::from_str(&r.output).unwrap_or_default(),
            Ok(r) => return err_line(&format!("error=request_failed {}", r.error.unwrap_or_default())),
            Err(e) => return err_line(&format!("error=daemon_unavailable {e}")),
        };
        let phase = live["phase"].as_str().unwrap_or("").to_string();
        if phase != last_phase {
            if !json && let Some(l) = speedtest_phase_line(&phase, &live) {
                eprintln!("{l}");
            }
            last_phase.clone_from(&phase);
        }
        match phase.as_str() {
            "complete" => {
                if json {
                    out(&format!("{live}\n"));
                } else {
                    out(&format_speedtest_result(&live));
                }
                return 0;
            }
            "error" | "stopped" | "idle" => {
                if json {
                    out(&format!("{live}\n"));
                }
                return err_line(&format!("error=speedtest_{} {}", clean(&phase), clean(live["error"].as_str().unwrap_or(""))));
            }
            _ => {}
        }
        if started.elapsed() > SPEEDTEST_CLI_DEADLINE {
            stop();
            return err_line("error=speedtest_timeout the run did not finish in 180 s; stopped");
        }
        for _ in 0..5 {
            if SPEEDTEST_INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

fn print_ipc_output(req: &IpcRequest, timeout: Duration) -> i32 {
    match call_daemon_sync_timeout(req, timeout) {
        Ok(resp) if resp.ok => {
            out(&resp.output);
            0
        }
        Ok(resp) => err_line(&format!("error=request_failed {}", resp.error.unwrap_or_default())),
        Err(e) => err_line(&format!("error=daemon_unavailable {e}")),
    }
}

/// Default IPC timeout for `verify` when `--timeout` is not given.
const VERIFY_DEFAULT_TIMEOUT_SECS: u64 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifyArgs {
    expect_wan: bool,
    /// Version the running daemon must report (a package version such as
    /// `2.1.1-1` or a bare daemon version such as `2.1.1`).
    expect_version: Option<String>,
    timeout_secs: u64,
}

fn parse_bool_flag(flag: &str, val: &str) -> Result<bool, String> {
    match val {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        _ => Err(format!("invalid {flag} value {val:?} (expected 0 or 1)")),
    }
}

fn parse_verify_args(args: &[String]) -> Result<VerifyArgs, String> {
    let mut out = VerifyArgs {
        expect_wan: false,
        expect_version: None,
        timeout_secs: VERIFY_DEFAULT_TIMEOUT_SECS,
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        // `--flag value` and `--flag=value` are both accepted.
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        if !matches!(flag, "--expect-wan" | "--expect-version" | "--timeout") {
            return Err(format!("unknown verify flag: {a}"));
        }
        let val = match inline {
            Some(v) => v,
            None => {
                i += 1;
                args.get(i).cloned().ok_or_else(|| format!("{flag} requires a value"))?
            }
        };
        match flag {
            "--expect-wan" => out.expect_wan = parse_bool_flag(flag, &val)?,
            "--expect-version" => {
                let v = val.trim();
                if v.is_empty() || v.len() > 64 || !v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'~' | b':')) {
                    return Err(format!("invalid --expect-version value {val:?}"));
                }
                out.expect_version = Some(v.to_string());
            }
            _ => {
                out.timeout_secs = val
                    .parse::<u64>()
                    .ok()
                    .filter(|t| (1..=20).contains(t))
                    .ok_or_else(|| format!("invalid --timeout value {val:?} (expected 1..20 seconds)"))?;
            }
        }
        i += 1;
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct UpgradeArgs {
    check: bool,
    yes: bool,
    allow_downgrade: bool,
    /// `--version V`: install exactly this version from the verified index
    /// (with `--allow-downgrade`, any older version the index lists).
    version: Option<String>,
}

fn parse_upgrade_args(args: &[String]) -> Result<UpgradeArgs, String> {
    let mut out = UpgradeArgs::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--check" => out.check = true,
            "--yes" | "-y" => out.yes = true,
            "--allow-downgrade" => out.allow_downgrade = true,
            "--version" => {
                let v = it.next().ok_or("--version needs a value")?;
                if v.is_empty() || v.len() > 64 || !v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'~' | b':')) {
                    return Err(format!("invalid --version value {v:?}"));
                }
                out.version = Some(v.clone());
            }
            other => return Err(format!("unknown upgrade flag: {other}")),
        }
    }
    if out.check && (out.allow_downgrade || out.version.is_some()) {
        return Err("--allow-downgrade and --version only apply to an install (--yes)".into());
    }
    Ok(out)
}

/// Judge one status answer. `Err` carries the `error=...` line to print.
fn verify_verdict(status_json: &str, args: &VerifyArgs) -> Result<String, String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(status_json) else {
        return Err("error=invalid_status_json".into());
    };
    let version = v.get("version").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    if version.is_empty() {
        return Err("error=missing_version".into());
    }
    if let Some(want) = args.expect_version.as_deref()
        && !crate::ota::run_version_matches(want, &version)
    {
        return Err(format!("error=version_mismatch version={version} expected={want}"));
    }
    Ok(version)
}

/// `cellctl verify`: the daemon answers IPC and (optionally) runs the
/// expected version and has WAN. Prints `pid=`, taken from the socket peer
/// credentials, so a caller polling repeatedly can tell a restart apart from
/// a daemon that stayed up. Exit 2 = bad arguments, 1 = not healthy.
fn run_verify(args: &[String]) -> i32 {
    let parsed = match parse_verify_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error=invalid_args detail={e}");
            return 2;
        }
    };
    let timeout = Duration::from_secs(parsed.timeout_secs);
    let (status_resp, pid) = match call_daemon_with_peer_pid(&IpcRequest::QuectelStatus, timeout) {
        Ok((r, pid)) if r.ok => (r, pid),
        Ok((r, _)) => {
            eprintln!("error=ipc_failed detail={}", r.error.unwrap_or_default());
            return 1;
        }
        Err(e) => {
            eprintln!("error=daemon_unavailable detail={e}");
            return 1;
        }
    };
    let version = match verify_verdict(&status_resp.output, &parsed) {
        Ok(v) => v,
        Err(line) => {
            eprintln!("{line}");
            return 1;
        }
    };
    let active_rmnet = crate::netlink::detect_active_rmnet_wan_live();
    let wan_up = if active_rmnet.is_some() { 1 } else { 0 };
    if parsed.expect_wan && wan_up == 0 {
        eprintln!("error=wan_down version={version} wan_up=0");
        return 1;
    }
    println!(
        "ok=1 version={version} pid={} wan_up={wan_up} iface={}",
        pid.map(|p| p.to_string()).unwrap_or_else(|| "unknown".into()),
        active_rmnet.as_deref().unwrap_or("none")
    );
    0
}

fn run_upgrade(args: &[String]) -> i32 {
    let parsed = match parse_upgrade_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error=invalid_args detail={e}");
            return 2;
        }
    };
    crate::ota::run_verified_cli_upgrade(parsed.check, parsed.yes, parsed.allow_downgrade, parsed.version.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speedtest_cli_arguments() {
        let a = |v: &[&str]| parse_speedtest_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&[]), Ok((None, None, false)));
        assert_eq!(a(&["ookla"]), Ok((Some("ookla".into()), None, false)));
        assert_eq!(a(&["cloudflare", "--json"]), Ok((Some("cloudflare".into()), None, true)));
        // --server implies Ookla; the daemon refuses it with Cloudflare.
        assert_eq!(a(&["--server", "1834"]), Ok((Some("ookla".into()), Some(1834), false)));
        assert_eq!(a(&["cloudflare", "--server", "1834"]), Ok((Some("cloudflare".into()), Some(1834), false)));
        for bad in [&["--server"][..], &["--server", "x"], &["--server", "0"], &["fast"], &["ookla", "ookla"]] {
            assert!(a(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn speedtest_cli_result_lines() {
        let live = serde_json::json!({
            "phase": "complete", "engine": "ookla", "serverName": "T-Mobile", "serverLocation": "Elgin, IL",
            "downloadMbps": 1021.84, "uploadMbps": 152.72, "pingMs": 32.99, "jitterMs": 4.37,
            "dlLatencyIqm": 202.47, "ulLatencyIqm": null, "packetLoss": 0.0, "bufferbloatGrade": "F",
            "externalIp": null
        });
        assert_eq!(
            format_speedtest_result(&live),
            "engine=ookla\nserver=T-Mobile\nserver_location=Elgin, IL\ndownload_mbps=1021.84\nupload_mbps=152.72\nping_ms=32.99\njitter_ms=4.37\ndownload_latency_ms=202.47\npacket_loss_pct=0\nbufferbloat=F\n"
        );
        let evil = serde_json::json!({ "serverName": "A\u{1b}[31m\nengine=fake" });
        assert_eq!(format_speedtest_result(&evil), "server=A[31mengine=fake\n");
        let cf = serde_json::json!({ "engine": "native", "downloadMbps": 900.0 });
        assert_eq!(format_speedtest_result(&cf), "engine=cloudflare\ndownload_mbps=900\n");
        assert_eq!(
            speedtest_phase_line("ping", &live).as_deref(),
            Some("server: T-Mobile (Elgin, IL); measuring latency…")
        );
        assert_eq!(speedtest_phase_line("complete", &live), None);
    }

    #[test]
    fn direct_access_refused_while_lock_is_held() {
        let path = std::env::temp_dir().join(format!("qm-lock-{}", process::id()));
        let path = path.to_str().unwrap().to_string();
        // The "daemon" holds the device lock (flock is per open file
        // description, so a second open in this process contends as a
        // separate process would).
        let daemon = acquire_daemon_lock(&path).expect("daemon lock");
        assert!(try_direct_access(&path, false).is_none(), "CLI must not open smd while the daemon is alive");
        drop(daemon);
        let cli = try_direct_access(&path, false).expect("daemon gone: direct allowed");
        // a second concurrent CLI fallback is refused too
        assert!(try_direct_access(&path, false).is_none());
        drop(cli);
        let _ = fs::remove_file(&path);
    }

    /// The lock fd is close-on-exec, so no executed child keeps it.
    #[test]
    fn version_marker_carries_the_crate_version() {
        assert_eq!(VERSION_MARKER, format!("CELLCORE_PKG_VERSION={};", env!("CARGO_PKG_VERSION")));
        assert_eq!(marker_version(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn lock_fd_is_close_on_exec() {
        let path = std::env::temp_dir().join(format!("qm-lock-cloexec-{}", process::id()));
        let path = path.to_str().unwrap().to_string();
        let lock = acquire_daemon_lock(&path).expect("lock");
        let flags = unsafe { libc::fcntl(lock._file.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "lock fd must be O_CLOEXEC");
        drop(lock);
        let _ = fs::remove_file(&path);
    }

    /// A forked child holds a duplicate of the lock fd until it execs (that is
    /// what makes a just-released lock look held for a moment). The handover
    /// grace must ride that out, and must still refuse a lock that stays held.
    #[test]
    fn lock_survives_the_fork_to_exec_window_of_other_threads() {
        use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
        let path = std::env::temp_dir().join(format!("qm-lock-fork-{}", process::id()));
        let path = path.to_str().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let spawners: Vec<_> = (0..8)
            .map(|_| {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = process::Command::new("/bin/true").status();
                    }
                })
            })
            .collect();
        for round in 0..300 {
            let daemon = acquire_daemon_lock(&path).expect("daemon lock");
            drop(daemon);
            let cli = try_direct_access(&path, false);
            assert!(cli.is_some(), "round {round}: a released lock must be obtainable despite forking threads");
        }
        stop.store(true, Ordering::Relaxed);
        for t in spawners {
            let _ = t.join();
        }
        // Still refused when genuinely held, after the full grace period.
        let held = acquire_daemon_lock(&path).expect("lock");
        let t0 = Instant::now();
        assert!(try_direct_access(&path, false).is_none());
        assert!(t0.elapsed() >= LOCK_HANDOVER_GRACE);
        assert!(t0.elapsed() < Duration::from_secs(3));
        drop(held);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn r10_command_resolution_accepts_multi_arg_argv_and_rejects_empty() {
        assert_eq!(
            resolve_r10_command(None, &["role".into(), "active".into()]),
            Some("role active".into())
        );
        assert_eq!(
            resolve_r10_command(None, &["status".into()]),
            Some("status".into())
        );
        assert_eq!(
            resolve_r10_command(Some("role standby"), &["status".into()]),
            Some("role standby".into())
        );
        assert_eq!(resolve_r10_command(None, &[]), None);
        assert_eq!(resolve_r10_command(None, &["role".into(), " ".into()]), None);
        assert_eq!(run_r10_modem_ctl(&[]), 2);
        assert_eq!(run_r10_modem_ctl(&["role".into(), "".into()]), 2);
    }

    fn spawn_mock_smd<F>(handler: F) -> DirectSession
    where
        F: FnOnce(UnixStream) + Send + 'static,
    {
        use std::os::fd::FromRawFd;
        let mut fds = [-1i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) }, 0);
        let peer = unsafe { UnixStream::from_raw_fd(fds[1]) };
        std::thread::spawn(move || handler(peer));
        DirectSession::from_fd(fds[0])
    }

    #[test]
    fn direct_r10_queries_reopen_once_on_eof_and_recover_cfun() {
        let mut attempt = 0u32;
        let bodies = run_direct_r10_queries(
            || {
                attempt += 1;
                if attempt == 1 {
                    Ok(spawn_mock_smd(|peer| {
                        // Drop immediately on read/write -> EOF on first session
                        drop(peer);
                    }))
                } else {
                    Ok(spawn_mock_smd(|mut peer| {
                        let mut reader = BufReader::new(peer.try_clone().unwrap());
                        let mut line = String::new();
                        while reader.read_line(&mut line).unwrap_or(0) > 0 {
                            let reply = if line.contains("CFUN?") {
                                "+CFUN: 1\r\nOK\r\n"
                            } else {
                                "OK\r\n"
                            };
                            let _ = peer.write_all(reply.as_bytes());
                            line.clear();
                        }
                    }))
                }
            },
            Instant::now(),
        );
        assert_eq!(attempt, 2);
        assert!(bodies[0].contains("+CFUN: 1"), "{:?}", bodies);
    }

    #[test]
    fn direct_r10_queries_retry_stale_cfun_terminator_and_report_error_cleanly() {
        // Case A: first AT+CFUN? receives stale "OK\r\n" without "+CFUN:", second returns "+CFUN: 1\r\nOK\r\n"
        let bodies_stale = run_direct_r10_queries(
            || {
                Ok(spawn_mock_smd(|mut peer| {
                    let mut reader = BufReader::new(peer.try_clone().unwrap());
                    let mut line = String::new();
                    let mut cfun_calls = 0;
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        if line.contains("CFUN?") {
                            cfun_calls += 1;
                            if cfun_calls == 1 {
                                let _ = peer.write_all(b"OK\r\n");
                            } else {
                                let _ = peer.write_all(b"+CFUN: 1\r\nOK\r\n");
                            }
                        } else {
                            let _ = peer.write_all(b"OK\r\n");
                        }
                        line.clear();
                    }
                }))
            },
            Instant::now(),
        );
        assert!(bodies_stale[0].contains("+CFUN: 1"), "{:?}", bodies_stale);

        // Case B: modem answers ERROR to both -> formatted status reports at_token_ok=0 without hanging
        let bodies_err = run_direct_r10_queries(
            || {
                Ok(spawn_mock_smd(|mut peer| {
                    let mut reader = BufReader::new(peer.try_clone().unwrap());
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let _ = peer.write_all(b"ERROR\r\n");
                        line.clear();
                    }
                }))
            },
            Instant::now(),
        );
        let formatted = format_r10_status_lines(1, 10, "rmnet_data0", 20, &bodies_err[0], &bodies_err[1], &bodies_err[2], &bodies_err[3]);
        assert!(formatted.contains("at_token_ok=0\n"), "{formatted}");
    }

    #[test]
    fn parses_verify_and_upgrade_cli_args() {
        let base = VerifyArgs { expect_wan: false, expect_version: None, timeout_secs: VERIFY_DEFAULT_TIMEOUT_SECS };
        let sv = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_verify_args(&[]).unwrap(), base);
        assert_eq!(
            parse_verify_args(&sv(&["--expect-wan", "1"])).unwrap(),
            VerifyArgs { expect_wan: true, ..base.clone() }
        );
        assert_eq!(parse_verify_args(&sv(&["--expect-wan=0"])).unwrap(), base);
        assert!(parse_verify_args(&sv(&["--expect-wan", "maybe"])).is_err());
        assert!(parse_verify_args(&sv(&["--expect-wan"])).is_err());
        assert!(parse_verify_args(&sv(&["--bogus"])).is_err());
        assert_eq!(
            parse_verify_args(&sv(&["--expect-wan", "0", "--timeout", "3", "--expect-version", "2.1.1-1"])).unwrap(),
            VerifyArgs { expect_wan: false, expect_version: Some("2.1.1-1".into()), timeout_secs: 3 }
        );
        assert_eq!(
            parse_verify_args(&sv(&["--expect-version=2.1.1", "--timeout=20"])).unwrap(),
            VerifyArgs { expect_wan: false, expect_version: Some("2.1.1".into()), timeout_secs: 20 }
        );
        for bad in [&["--timeout", "0"][..], &["--timeout", "21"], &["--timeout", "x"], &["--expect-version", ""], &["--expect-version", "2.1;rm"], &["--expect-version"]] {
            assert!(parse_verify_args(&sv(bad)).is_err(), "{bad:?}");
        }

        assert_eq!(
            parse_upgrade_args(&sv(&["--check"])).unwrap(),
            UpgradeArgs { check: true, ..Default::default() }
        );
        assert_eq!(
            parse_upgrade_args(&sv(&["--yes"])).unwrap(),
            UpgradeArgs { yes: true, ..Default::default() }
        );
        assert_eq!(
            parse_upgrade_args(&sv(&["--yes", "--allow-downgrade"])).unwrap(),
            UpgradeArgs { yes: true, allow_downgrade: true, ..Default::default() }
        );
        assert_eq!(
            parse_upgrade_args(&sv(&["--yes", "--allow-downgrade", "--version", "2.1.1-0"])).unwrap(),
            UpgradeArgs { yes: true, allow_downgrade: true, version: Some("2.1.1-0".into()), ..Default::default() }
        );
        assert!(parse_upgrade_args(&sv(&["--yes", "--version"])).is_err());
        assert!(parse_upgrade_args(&sv(&["--yes", "--version", "2.1.1;reboot"])).is_err());
        assert!(parse_upgrade_args(&sv(&["--check", "--version", "2.1.1-0"])).is_err());
        assert!(parse_upgrade_args(&sv(&["--check", "--allow-downgrade"])).is_err());
        assert!(parse_upgrade_args(&sv(&["--unknown"])).is_err());
    }

    #[test]
    fn verify_requires_the_expected_running_version() {
        let args = |v: Option<&str>| VerifyArgs { expect_wan: false, expect_version: v.map(str::to_string), timeout_secs: 3 };
        let status = r#"{"version":"3.1.0","operator":"x"}"#;
        assert_eq!(verify_verdict(status, &args(None)).unwrap(), "3.1.0");
        // The upgrade target is a package version; the daemon reports it
        // without the package revision.
        assert_eq!(verify_verdict(status, &args(Some("3.1.0-1"))).unwrap(), "3.1.0");
        assert_eq!(verify_verdict(status, &args(Some("3.1.0"))).unwrap(), "3.1.0");
        // The old daemon still answering after an "upgrade" is not a pass.
        let err = verify_verdict(status, &args(Some("3.2.0-1"))).unwrap_err();
        assert!(err.starts_with("error=version_mismatch") && err.contains("expected=3.2.0-1"), "{err}");
        assert_eq!(verify_verdict(r#"{"version":""}"#, &args(None)).unwrap_err(), "error=missing_version");
        assert_eq!(verify_verdict("not json", &args(None)).unwrap_err(), "error=invalid_status_json");
    }

    #[test]
    fn peer_pid_comes_from_the_socket_credentials() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_pid(&a), Some(process::id()));
    }
}
