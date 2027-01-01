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
    proc_exec::{run_cmd_blocking, run_cmd_blocking_timeout},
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
            match call_daemon_sync_timeout(&req, IPC_ACTION_TIMEOUT) {
                Ok(resp) if resp.ok => {
                    out(&resp.output);
                    return 0;
                }
                Ok(resp) => {
                    return err_line(&format!(
                        "error=action_refused action={cmd} {}",
                        resp.error.unwrap_or_else(|| "refused".into())
                    ));
                }
                Err(_) => {}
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
    if let Some(dev) = crate::netlink::detect_active_rmnet_wan_live() {
        return (1, read_proc_uptime_secs().max(1), dev);
    }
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

/// Canonical list of the 28 operational CLI domains supported by `cellctl`.
/// Kept in lockstep with `parse_cellctl_args`, `run_cellctl`, help output, and
/// the `cli_domain_parity` integration test.
pub const CLI_DOMAINS: &[&str] = &[
    "status",
    "phy-capacity",
    "rrc-wake",
    "dataplane",
    "bands",
    "mode",
    "tuning",
    "lock",
    "revert",
    "scan",
    "profiles",
    "sim",
    "tunnels",
    "events",
    "failover",
    "tokens",
    "totp",
    "sms",
    "backup",
    "safe-mode",
    "esim",
    "gnss",
    "ussd",
    "shaper",
    "clat",
    "slices",
    "wg",
    "usb",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedCellctl {
    pub command: String,
    pub args: Vec<String>,
    pub json: bool,
}

/// Parse `cellctl` CLI arguments, accepting global `--json` in any position
/// (e.g. `cellctl --json status` or `cellctl status --json`) and validating
/// domain-level subcommands.
pub(crate) fn parse_cellctl_args(raw: &[String]) -> Result<ParsedCellctl, String> {
    let mut json = false;
    let mut rest = Vec::with_capacity(raw.len());
    for a in raw {
        if a == "--json" {
            json = true;
        } else {
            rest.push(a.clone());
        }
    }
    let (command, args) = match rest.split_first() {
        Some((first, tail)) => (first.clone(), tail.to_vec()),
        None => ("status".to_string(), Vec::new()),
    };
    validate_domain_args(&command, &args)?;
    Ok(ParsedCellctl { command, args, json })
}

fn validate_domain_args(command: &str, args: &[String]) -> Result<(), String> {
    let first = args.first().map(String::as_str);
    match command {
        "phy-capacity" => {
            for a in args {
                if a != "--watch" {
                    return Err(format!("unknown phy-capacity flag: {a}"));
                }
            }
        }
        "rrc-wake" => {
            if !args.is_empty() {
                return Err(format!("unexpected rrc-wake argument: {}", args[0]));
            }
        }
        "dataplane" => {
            if let Some(act) = first
                && !matches!(act, "status" | "profiles" | "config" | "reconnect")
            {
                return Err(format!("unknown dataplane action: {act} (expected status|profiles|config|reconnect)"));
            }
        }
        "bands" => {
            if let Some(act) = first
                && !matches!(act, "get" | "set" | "reset")
            {
                return Err(format!("unknown bands action: {act} (expected get|set|reset)"));
            }
        }
        "mode" => {
            if let Some(act) = first
                && !matches!(act, "get" | "set")
            {
                return Err(format!("unknown mode action: {act} (expected get|set)"));
            }
        }
        "tuning" => {
            if let Some(act) = first
                && !matches!(act, "get" | "set")
            {
                return Err(format!("unknown tuning action: {act} (expected get|set)"));
            }
        }
        "lock" => {
            if let Some(act) = first
                && !matches!(act, "status" | "set" | "clear" | "bypass")
            {
                return Err(format!("unknown lock action: {act} (expected status|set|clear|bypass)"));
            }
        }
        "revert" => {
            if let Some(act) = first
                && !matches!(act, "status" | "keep" | "revert")
            {
                return Err(format!("unknown revert action: {act} (expected status|keep|revert)"));
            }
        }
        "scan" => {
            if let Some(act) = first
                && !matches!(act, "start" | "status")
            {
                return Err(format!("unknown scan action: {act} (expected start|status)"));
            }
        }
        "profiles" => {
            if let Some(act) = first
                && !matches!(act, "list" | "apply" | "save" | "delete")
            {
                return Err(format!("unknown profiles action: {act} (expected list|apply|save|delete)"));
            }
        }
        "sim" => {
            if let Some(act) = first
                && !matches!(act, "status" | "switch")
            {
                return Err(format!("unknown sim action: {act} (expected status|switch)"));
            }
        }
        "tunnels" => {
            if let Some(tunnel) = first {
                if !matches!(tunnel, "warp" | "cloudflared" | "tailscale") {
                    return Err(format!("unknown tunnel: {tunnel} (expected warp|cloudflared|tailscale)"));
                }
                if let Some(act) = args.get(1).map(String::as_str)
                    && !matches!(act, "status" | "start" | "stop" | "restart")
                {
                    return Err(format!("unknown tunnel action: {act} (expected status|start|stop|restart)"));
                }
            }
        }
        "events" => {
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--limit" => {
                        let Some(val) = args.get(i + 1) else {
                            return Err("--limit requires a positive integer".into());
                        };
                        val.parse::<usize>()
                            .ok()
                            .filter(|&n| n > 0)
                            .ok_or_else(|| format!("invalid --limit value {val:?}"))?;
                        i += 2;
                    }
                    s if s.starts_with("--limit=") => {
                        let val = &s["--limit=".len()..];
                        val.parse::<usize>()
                            .ok()
                            .filter(|&n| n > 0)
                            .ok_or_else(|| format!("invalid --limit value {val:?}"))?;
                        i += 1;
                    }
                    other => return Err(format!("unknown events flag: {other}")),
                }
            }
        }
        "failover" => {
            if let Some(act) = first
                && !matches!(act, "status" | "role" | "config")
            {
                return Err(format!("unknown failover action: {act} (expected status|role|config)"));
            }
        }
        "tokens" => {
            if let Some(act) = first
                && !matches!(act, "list" | "create" | "revoke")
            {
                return Err(format!("unknown tokens action: {act} (expected list|create|revoke)"));
            }
        }
        "totp" => {
            if let Some(act) = first
                && !matches!(act, "status" | "disable")
            {
                return Err(format!("unknown totp action: {act} (expected status|disable)"));
            }
        }
        "sms" => {
            if let Some(act) = first
                && !matches!(act, "list" | "send" | "delete")
            {
                return Err(format!("unknown sms action: {act} (expected list|send|delete)"));
            }
        }
        "backup" => {
            if let Some(act) = first
                && !matches!(act, "export" | "import")
            {
                return Err(format!("unknown backup action: {act} (expected export|import)"));
            }
        }
        "safe-mode" => {
            if let Some(act) = first
                && !matches!(act, "status" | "exit")
            {
                return Err(format!("unknown safe-mode action: {act} (expected status|exit)"));
            }
        }
        "esim" => {
            if let Some(act) = first
                && !matches!(
                    act,
                    "status" | "list" | "download" | "enable" | "disable" | "nickname" | "delete" | "notifications"
                )
            {
                return Err(format!(
                    "unknown esim action: {act} (expected status|list|download|enable|disable|nickname|delete|notifications)"
                ));
            }
        }
        "gnss" => {
            if let Some(act) = first
                && !matches!(act, "status" | "enable" | "disable")
            {
                return Err(format!("unknown gnss action: {act} (expected status|enable|disable)"));
            }
        }
        "ussd" => {
            if let Some(act) = first
                && !matches!(act, "status" | "send" | "reply" | "cancel")
            {
                return Err(format!("unknown ussd action: {act} (expected status|send|reply|cancel)"));
            }
        }
        "shaper" => {
            if let Some(act) = first
                && !matches!(act, "status" | "set" | "off" | "probe" | "detach")
            {
                return Err(format!(
                    "unknown shaper action: {act} (expected status|set|off|probe|detach)"
                ));
            }
        }
        "clat" => {
            if let Some(act) = first
                && !matches!(act, "status" | "set" | "off" | "selftest")
            {
                return Err(format!(
                    "unknown clat action: {act} (expected status|set|off|selftest)"
                ));
            }
        }
        "slices" => {
            if let Some(act) = first
                && !matches!(act, "status" | "list" | "delete" | "reconcile")
            {
                return Err(format!(
                    "unknown slices action: {act} (expected status|list|delete|reconcile)"
                ));
            }
        }
        "wg" => {
            if let Some(act) = first
                && !matches!(act, "status" | "list" | "keygen" | "import" | "toggle" | "delete")
            {
                return Err(format!(
                    "unknown wg action: {act} (expected status|list|keygen|import|toggle|delete)"
                ));
            }
        }
        "usb" => {
            if let Some(act) = first
                && !matches!(act, "status" | "set-mode")
            {
                return Err(format!("unknown usb action: {act} (expected status|set-mode)"));
            }
        }
        _ => {}
    }
    Ok(())
}

fn cellctl_usage() -> String {
    format!(
        "Usage: cellctl [--json] <command> [args...]\n\
         Operational domains ({}): {}\n\
         Legacy & utility commands: version | metrics [--at] | at <CMD> | reconcile | \
         dataplane-restore | verify | upgrade | acme | security | overlay | firmware-flash | \
         speedtest [cloudflare|mlab|stop] | lan | wan-restart | modem-reset | reboot",
        CLI_DOMAINS.len(),
        CLI_DOMAINS.join(" | "),
    )
}

pub fn run_cellctl(args: &[String]) -> i32 {
    let parsed = match parse_cellctl_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cellctl: {e}\n{}", cellctl_usage());
            return 2;
        }
    };
    let sub = parsed.command.as_str();
    let rest = &parsed.args;
    let json = parsed.json;

    match sub {
        "help" | "-h" | "--help" => {
            println!("{}", cellctl_usage());
            0
        }
        "version" | "--version" | "-V" => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "version": marker_version(),
                        "hardware": "RM551E-GL SDX75",
                    })
                );
            } else {
                println!("cellcored {} (RM551E-GL SDX75)", marker_version());
            }
            0
        }
        "overlay" => crate::overlay::run_cli(rest),
        "firmware-flash" | "firmware-ab" => crate::firmware_ab::run_cli(rest),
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
                emit_cli_error(json, &resp.error.unwrap_or_else(|| "status failed".into()));
                1
            }
            Err(_) => {
                let started = Instant::now();
                let text = match try_direct_access(&daemon_lock_path(), true) {
                    Some(_lock) => direct_r10_status_fallback(started),
                    None => r10_status_without_at(started),
                };
                if json {
                    let mut map = serde_json::Map::new();
                    for line in text.lines() {
                        if let Some((k, v)) = line.split_once('=') {
                            map.insert(k.to_string(), serde_json::Value::String(v.to_string()));
                        }
                    }
                    println!("{}", serde_json::Value::Object(map));
                } else {
                    print!("{text}");
                }
                0
            }
        },
        "phy-capacity" => run_phy_capacity_cmd(rest, json),
        "rrc-wake" => call_domain_ipc(&IpcRequest::RrcWake, IPC_ACTION_TIMEOUT, json),
        "dataplane" => run_dataplane_cmd(rest, json),
        "bands" => run_bands_cmd(rest, json),
        "mode" => run_mode_cmd(rest, json),
        "tuning" => run_tuning_cmd(rest, json),
        "lock" => run_lock_cmd(rest, json),
        "revert" => run_revert_cmd(rest, json),
        "scan" => run_scan_cmd(rest, json),
        "profiles" => run_profiles_cmd(rest, json),
        "sim" => run_sim_cmd(rest, json),
        "tunnels" => run_tunnels_cmd(rest, json),
        "events" => run_events_cmd(rest, json),
        "failover" => run_failover_cmd(rest, json),
        "tokens" => run_tokens_cmd(rest, json),
        "totp" => run_totp_cmd(rest, json),
        "sms" => run_sms_cmd(rest, json),
        "backup" => run_backup_cmd(rest, json),
        "firewall" => run_firewall_cmd(rest, json),
        "dhcp" => run_dhcp_cmd(rest, json),
        "safe-mode" => run_safe_mode_cmd(rest, json),
        "esim" => run_esim_cmd(rest, json),
        "gnss" => run_gnss_cmd(rest, json),
        "ussd" => run_ussd_cmd(rest, json),
        "shaper" => run_shaper_cmd(rest, json),
        "clat" => run_clat_cmd(rest, json),
        "slices" => run_slices_cmd(rest, json),
        "wg" => run_wg_cmd(rest, json),
        "usb" => run_usb_cmd(rest, json),
        "wan-restart" => print_ipc_output(&IpcRequest::R10WanRestart, IPC_ACTION_TIMEOUT),
        "modem-reset" => print_ipc_output(&IpcRequest::R10ModemReset, IPC_ACTION_TIMEOUT),
        "reboot" => print_ipc_output(&IpcRequest::R10Reboot, IPC_ACTION_TIMEOUT),
        "at" => {
            let cmd = rest.join(" ");
            if cmd.trim().is_empty() {
                eprintln!("Usage: cellctl at <AT_COMMAND>");
                return 2;
            }
            match call_daemon_sync(&IpcRequest::QuectelAt {
                command: cmd.clone(),
                timeout_secs: Some(12),
            }) {
                Ok(resp) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": resp.ok,
                                "command": cmd,
                                "output": resp.output,
                                "error": resp.error,
                            })
                        );
                    } else {
                        println!("{}", resp.output);
                    }
                    if resp.ok { 0 } else { 1 }
                }
                Err(ipc_err) => match direct_exec(&cmd, Duration::from_secs(12)) {
                    Some(Ok(r)) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "ok": r.ok,
                                    "command": cmd,
                                    "output": r.body,
                                })
                            );
                        } else {
                            println!("{}", r.body);
                        }
                        if r.ok { 0 } else { 1 }
                    }
                    Some(Err(e)) => {
                        emit_cli_error(json, &format!("AT error: {e}"));
                        1
                    }
                    None => {
                        emit_cli_error(
                            json,
                            &format!("cellcored is running but did not answer ({ipc_err}); not opening the AT device directly"),
                        );
                        1
                    }
                },
            }
        }
        // Prometheus text of the running daemon; `--at` prints the AT channel
        // counters and the per-command table instead. Always through IPC: a
        // daemon that is not running is an error, never started from here.
        "metrics" => {
            let req = match rest.first().map(String::as_str) {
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
        "bench" if rest.first().map(String::as_str) == Some("speedtest") => {
            print_ipc_output(&IpcRequest::BenchSpeedtest, IPC_ACTION_TIMEOUT)
        }
        "bench" => {
            let iters = match rest.first().map(|s| s.parse::<u32>()) {
                None => None,
                Some(Ok(n)) => Some(n),
                Some(Err(_)) => {
                    eprintln!("Usage: cellctl bench [ITERATIONS | speedtest]");
                    return 2;
                }
            };
            print_ipc_output(&IpcRequest::Bench { iters }, IPC_ACTION_TIMEOUT)
        }
        "speedtest" => {
            let mut st_args = rest.to_vec();
            if json && !st_args.iter().any(|a| a == "--json") {
                st_args.push("--json".into());
            }
            speedtest_cmd(&st_args)
        }
        "lan" => run_lan_cmd(rest, json),
        "verify" => run_verify(rest),
        "upgrade" => run_upgrade(rest),
        "acme" => crate::acme::run_cli(rest),
        "security" => crate::hardening::run_cli(rest),
        "dataplane-restore" => crate::dataplane::run_dataplane_restore_cli(),
        _ => {
            eprintln!("{}", cellctl_usage());
            2
        }
    }
}

fn emit_cli_error(json: bool, msg: &str) {
    if json {
        println!("{}", serde_json::json!({ "ok": false, "error": msg }));
    } else {
        eprintln!("{msg}");
    }
}

fn call_domain_ipc(req: &IpcRequest, timeout: Duration, json: bool) -> i32 {
    match call_daemon_sync_timeout(req, timeout) {
        Ok(resp) if resp.ok => {
            out(&resp.output);
            0
        }
        Ok(resp) => {
            let err = resp.error.unwrap_or_else(|| "request failed".into());
            emit_cli_error(json, &err);
            1
        }
        Err(e) => {
            emit_cli_error(json, &format!("daemon unavailable: {e}"));
            1
        }
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(v) = args[i].strip_prefix(&prefix) {
            return Some(v.to_string());
        }
        i += 1;
    }
    None
}

fn split_csv_opt(raw: Option<String>) -> Option<Vec<String>> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect()
    })
}

fn run_phy_capacity_cmd(args: &[String], json: bool) -> i32 {
    let watch = args.iter().any(|a| a == "--watch");
    if !watch {
        return call_domain_ipc(&IpcRequest::PhyCapacity, IPC_QUICK_TIMEOUT, json);
    }
    SPEEDTEST_INTERRUPTED.store(false, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: handler only writes to an AtomicBool (async-signal-safe).
    unsafe {
        libc::signal(libc::SIGINT, speedtest_on_sigint as *const () as libc::sighandler_t);
    }
    loop {
        if SPEEDTEST_INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        match call_daemon_sync_timeout(&IpcRequest::PhyCapacity, IPC_QUICK_TIMEOUT) {
            Ok(resp) if resp.ok => {
                if json {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp.output) {
                        out(&format!("{v}\n"));
                    } else {
                        out(&resp.output);
                    }
                } else {
                    out(&resp.output);
                }
            }
            Ok(resp) => {
                emit_cli_error(json, &resp.error.unwrap_or_else(|| "phy-capacity failed".into()));
                return 1;
            }
            Err(e) => {
                emit_cli_error(json, &format!("daemon unavailable: {e}"));
                return 1;
            }
        }
        for _ in 0..10 {
            if SPEEDTEST_INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst) {
                return 0;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn run_dataplane_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::DataplaneStatus, IPC_QUICK_TIMEOUT, json),
        "profiles" => call_domain_ipc(&IpcRequest::DataplaneProfiles, IPC_QUICK_TIMEOUT, json),
        "config" => {
            let mode = flag_value(tail, "--mode");
            let iface = flag_value(tail, "--iface");
            let profile_index = match flag_value(tail, "--profile") {
                Some(s) => match s.parse::<u8>() {
                    Ok(n) => Some(n),
                    Err(_) => {
                        emit_cli_error(json, "invalid --profile value (expected 1..255)");
                        return 2;
                    }
                },
                None => None,
            };
            let req = if mode.is_none() && iface.is_none() && profile_index.is_none() {
                IpcRequest::DataplaneConfigGet
            } else {
                IpcRequest::DataplaneConfigSet { mode, iface, profile_index }
            };
            call_domain_ipc(&req, IPC_ACTION_TIMEOUT, json)
        }
        "reconnect" => call_domain_ipc(&IpcRequest::DataplaneReconnect, IPC_ACTION_TIMEOUT, json),
        _ => {
            emit_cli_error(json, "Usage: cellctl dataplane <status|profiles|config|reconnect> [--json]");
            2
        }
    }
}

fn run_bands_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("get");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "get" => call_domain_ipc(&IpcRequest::BandsGet, IPC_STATUS_TIMEOUT, json),
        "reset" => call_domain_ipc(
            &IpcRequest::BandsSet { lte: None, nsa: None, sa: None, reset: true },
            IPC_ACTION_TIMEOUT,
            json,
        ),
        "set" => {
            let lte = split_csv_opt(flag_value(tail, "--lte"));
            let nsa = split_csv_opt(flag_value(tail, "--nsa"));
            let sa = split_csv_opt(flag_value(tail, "--sa"));
            if lte.is_none() && nsa.is_none() && sa.is_none() {
                emit_cli_error(json, "Usage: cellctl bands set [--lte 2,4,12] [--nsa 41,71] [--sa 41,71]");
                return 2;
            }
            call_domain_ipc(&IpcRequest::BandsSet { lte, nsa, sa, reset: false }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl bands <get|set|reset> [--json]");
            2
        }
    }
}

fn run_mode_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("get");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "get" => call_domain_ipc(&IpcRequest::ModeGet, IPC_STATUS_TIMEOUT, json),
        "set" => {
            let mode_pref = flag_value(tail, "--mode-pref").or_else(|| tail.first().filter(|s| !s.starts_with('-')).cloned());
            let nr5g_disable = match flag_value(tail, "--nr5g-disable") {
                Some(s) => match s.parse::<i32>() {
                    Ok(n) => Some(n),
                    Err(_) => {
                        emit_cli_error(json, "invalid --nr5g-disable value (expected 0..3)");
                        return 2;
                    }
                },
                None => None,
            };
            call_domain_ipc(&IpcRequest::ModeSet { mode_pref, nr5g_disable }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl mode <get|set> [--mode-pref M] [--nr5g-disable 0..3] [--json]");
            2
        }
    }
}

fn run_tuning_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("get");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "get" => call_domain_ipc(&IpcRequest::TuningGet, IPC_STATUS_TIMEOUT, json),
        "set" => {
            let raw = tail.join(" ");
            let patch: serde_json::Value = match serde_json::from_str(raw.trim()) {
                Ok(v) => v,
                Err(e) => {
                    emit_cli_error(json, &format!("Usage: cellctl tuning set '<JSON_PATCH>': {e}"));
                    return 2;
                }
            };
            call_domain_ipc(&IpcRequest::TuningSet { patch }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl tuning <get|set> [--json]");
            2
        }
    }
}

fn run_lock_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::LockStatus, IPC_STATUS_TIMEOUT, json),
        "set" => {
            let rat = flag_value(tail, "--rat").unwrap_or_else(|| "nr5g".into());
            let pci = match flag_value(tail, "--pci").and_then(|s| s.parse::<i64>().ok()) {
                Some(v) => v,
                None => {
                    emit_cli_error(json, "Usage: cellctl lock set --rat lte|nr5g --pci N --arfcn N [--scs N] [--band N] [--persist]");
                    return 2;
                }
            };
            let arfcn = match flag_value(tail, "--arfcn").and_then(|s| s.parse::<i64>().ok()) {
                Some(v) => v,
                None => {
                    emit_cli_error(json, "missing or invalid --arfcn");
                    return 2;
                }
            };
            let scs = flag_value(tail, "--scs").and_then(|s| s.parse::<i64>().ok());
            let band = flag_value(tail, "--band").and_then(|s| s.parse::<i64>().ok());
            let persist = tail.iter().any(|a| a == "--persist");
            call_domain_ipc(
                &IpcRequest::LockSet { rat, pci, arfcn, scs, band, persist },
                IPC_ACTION_TIMEOUT,
                json,
            )
        }
        "clear" => {
            let rat = flag_value(tail, "--rat").or_else(|| tail.first().cloned());
            call_domain_ipc(&IpcRequest::LockClear { rat }, IPC_ACTION_TIMEOUT, json)
        }
        "bypass" => {
            let enabled = if tail.iter().any(|a| a == "--enable" || a == "on" || a == "1") {
                Some(true)
            } else if tail.iter().any(|a| a == "--disable" || a == "off" || a == "0") {
                Some(false)
            } else {
                None
            };
            call_domain_ipc(&IpcRequest::LockBypass { enabled }, IPC_QUICK_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl lock <status|set|clear|bypass> [--json]");
            2
        }
    }
}

fn run_revert_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    match act {
        "status" => call_domain_ipc(&IpcRequest::RevertStatus, IPC_QUICK_TIMEOUT, json),
        "keep" => call_domain_ipc(&IpcRequest::RevertKeep, IPC_ACTION_TIMEOUT, json),
        "revert" => call_domain_ipc(&IpcRequest::RevertNow, IPC_ACTION_TIMEOUT, json),
        _ => {
            emit_cli_error(json, "Usage: cellctl revert <status|keep|revert> [--json]");
            2
        }
    }
}

fn run_scan_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::ScanStatus, IPC_QUICK_TIMEOUT, json),
        "start" => {
            let mode = flag_value(tail, "--mode").or_else(|| tail.first().cloned());
            call_domain_ipc(&IpcRequest::ScanStart { mode }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl scan <start|status> [--mode all|nr5g|lte] [--json]");
            2
        }
    }
}

fn run_profiles_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("list");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "list" => call_domain_ipc(&IpcRequest::ProfilesList, IPC_QUICK_TIMEOUT, json),
        "apply" => {
            let index = flag_value(tail, "--index")
                .or_else(|| tail.first().cloned())
                .and_then(|s| s.parse::<usize>().ok());
            call_domain_ipc(&IpcRequest::ProfilesApply { index }, IPC_ACTION_TIMEOUT, json)
        }
        "save" => {
            let edit_index = flag_value(tail, "--index").and_then(|s| s.parse::<usize>().ok());
            let raw = flag_value(tail, "--profile").unwrap_or_else(|| tail.join(" "));
            let profile: serde_json::Value = match serde_json::from_str(raw.trim()) {
                Ok(v) => v,
                Err(e) => {
                    emit_cli_error(json, &format!("Usage: cellctl profiles save '<JSON_PROFILE>': {e}"));
                    return 2;
                }
            };
            call_domain_ipc(&IpcRequest::ProfilesSave { profile, edit_index }, IPC_ACTION_TIMEOUT, json)
        }
        "delete" => {
            let Some(index) = flag_value(tail, "--index")
                .or_else(|| tail.first().cloned())
                .and_then(|s| s.parse::<usize>().ok())
            else {
                emit_cli_error(json, "Usage: cellctl profiles delete <INDEX>");
                return 2;
            };
            call_domain_ipc(&IpcRequest::ProfilesDelete { index }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl profiles <list|apply|save|delete> [--json]");
            2
        }
    }
}

fn run_sim_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::SimStatus, IPC_QUICK_TIMEOUT, json),
        "switch" => {
            let Some(slot) = flag_value(tail, "--slot")
                .or_else(|| tail.first().cloned())
                .and_then(|s| s.parse::<u8>().ok())
                .filter(|&s| s == 1 || s == 2)
            else {
                emit_cli_error(json, "Usage: cellctl sim switch <1|2>");
                return 2;
            };
            call_domain_ipc(&IpcRequest::SimSwitch { slot }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl sim <status|switch> [--json]");
            2
        }
    }
}

fn run_tunnels_cmd(args: &[String], json: bool) -> i32 {
    let tunnel = args.first().map(String::as_str).unwrap_or("warp");
    let action = args.get(1).map(String::as_str).unwrap_or("status");
    let req = if action == "status" {
        IpcRequest::TunnelStatus { tunnel: tunnel.to_string() }
    } else {
        IpcRequest::TunnelAction {
            tunnel: tunnel.to_string(),
            action: action.to_string(),
        }
    };
    call_domain_ipc(&req, IPC_ACTION_TIMEOUT, json)
}

fn run_events_cmd(args: &[String], json: bool) -> i32 {
    let limit = flag_value(args, "--limit").and_then(|s| s.parse::<usize>().ok());
    call_domain_ipc(&IpcRequest::Events { limit }, IPC_QUICK_TIMEOUT, json)
}

fn run_failover_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::FailoverStatus, IPC_QUICK_TIMEOUT, json),
        "role" => {
            let Some(role) = tail.first().cloned() else {
                emit_cli_error(json, "Usage: cellctl failover role <active|standby>");
                return 2;
            };
            call_domain_ipc(&IpcRequest::Role { role }, IPC_QUICK_TIMEOUT, json)
        }
        "config" => {
            let throughput_detect = flag_value(tail, "--throughput-detect")
                .and_then(|v| parse_bool_flag("--throughput-detect", &v).ok());
            let baseline_bps = flag_value(tail, "--baseline-bps").and_then(|s| s.parse::<u64>().ok());
            let sustain_secs = flag_value(tail, "--sustain-secs").and_then(|s| s.parse::<u64>().ok());
            let release_secs = flag_value(tail, "--release-secs").and_then(|s| s.parse::<u64>().ok());
            let hint_ttl_secs = flag_value(tail, "--hint-ttl-secs").and_then(|s| s.parse::<u64>().ok());
            let req = if throughput_detect.is_none()
                && baseline_bps.is_none()
                && sustain_secs.is_none()
                && release_secs.is_none()
                && hint_ttl_secs.is_none()
            {
                IpcRequest::FailoverConfigGet
            } else {
                IpcRequest::FailoverConfigSet {
                    throughput_detect,
                    baseline_bps,
                    sustain_secs,
                    release_secs,
                    hint_ttl_secs,
                }
            };
            call_domain_ipc(&req, IPC_QUICK_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl failover <status|role|config> [--json]");
            2
        }
    }
}

fn run_tokens_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("list");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "list" => call_domain_ipc(&IpcRequest::TokensList, IPC_QUICK_TIMEOUT, json),
        "create" => {
            let Some(name) = flag_value(tail, "--name").or_else(|| tail.first().cloned()) else {
                emit_cli_error(json, "Usage: cellctl tokens create --name <NAME> [--kind read|rw] [--expires-days N]");
                return 2;
            };
            let kind = flag_value(tail, "--kind").unwrap_or_else(|| "read".into());
            let expires_in_days = flag_value(tail, "--expires-days").and_then(|s| s.parse::<u32>().ok());
            call_domain_ipc(
                &IpcRequest::TokensCreate { name, kind, expires_in_days },
                IPC_QUICK_TIMEOUT,
                json,
            )
        }
        "revoke" => {
            let Some(id) = flag_value(tail, "--id").or_else(|| tail.first().cloned()) else {
                emit_cli_error(json, "Usage: cellctl tokens revoke <ID>");
                return 2;
            };
            call_domain_ipc(&IpcRequest::TokensRevoke { id }, IPC_QUICK_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl tokens <list|create|revoke> [--json]");
            2
        }
    }
}

fn run_totp_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::TotpStatus, IPC_QUICK_TIMEOUT, json),
        "disable" => {
            let code = flag_value(tail, "--code").or_else(|| tail.first().cloned());
            call_domain_ipc(&IpcRequest::TotpDisable { code }, IPC_QUICK_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl totp <status|disable> [--code CODE] [--json]");
            2
        }
    }
}

fn run_sms_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("list");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "list" => call_domain_ipc(&IpcRequest::SmsList, IPC_STATUS_TIMEOUT, json),
        "send" => {
            let phone = flag_value(tail, "--to").or_else(|| tail.first().cloned());
            let message = flag_value(tail, "--message").or_else(|| tail.get(1).cloned());
            match (phone, message) {
                (Some(phone), Some(message)) => {
                    call_domain_ipc(&IpcRequest::SmsSend { phone, message }, IPC_ACTION_TIMEOUT, json)
                }
                _ => {
                    emit_cli_error(json, "Usage: cellctl sms send --to <PHONE> --message <TEXT>");
                    2
                }
            }
        }
        "delete" => {
            let indices: Vec<i32> = tail
                .iter()
                .filter(|a| *a != "--index")
                .filter_map(|s| s.parse::<i32>().ok())
                .collect();
            if indices.is_empty() {
                emit_cli_error(json, "Usage: cellctl sms delete <INDEX...>");
                return 2;
            }
            call_domain_ipc(&IpcRequest::SmsDelete { indices }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl sms <list|send|delete> [--json]");
            2
        }
    }
}

fn run_backup_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("export");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "export" => {
            let include_identifiers = tail.iter().any(|a| a == "--include-identifiers");
            let with_radio = tail.iter().any(|a| a == "--with-radio");
            call_domain_ipc(
                &IpcRequest::BackupExport { include_identifiers, with_radio },
                IPC_ACTION_TIMEOUT,
                json,
            )
        }
        "import" => {
            let dry_run = tail.iter().any(|a| a == "--dry-run");
            let Some(path) = flag_value(tail, "--file").or_else(|| tail.iter().find(|a| !a.starts_with('-')).cloned()) else {
                emit_cli_error(json, "Usage: cellctl backup import --file <PATH> [--dry-run]");
                return 2;
            };
            let bundle_json = match fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    emit_cli_error(json, &format!("read {path}: {e}"));
                    return 1;
                }
            };
            call_domain_ipc(&IpcRequest::BackupImport { bundle_json, dry_run }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl backup <export|import> [--json]");
            2
        }
    }
}

fn run_safe_mode_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    match act {
        "status" => call_domain_ipc(&IpcRequest::SafeModeStatus, IPC_QUICK_TIMEOUT, json),
        "exit" => call_domain_ipc(&IpcRequest::SafeModeExit, IPC_QUICK_TIMEOUT, json),
        _ => {
            emit_cli_error(json, "Usage: cellctl safe-mode <status|exit> [--json]");
            2
        }
    }
}

fn positional_args(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if value_flags.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

fn parse_slot_flag(args: &[String]) -> Result<Option<u8>, String> {
    let present = args
        .iter()
        .any(|a| a == "--slot" || a.starts_with("--slot="));
    if !present {
        return Ok(None);
    }
    let raw = flag_value(args, "--slot").ok_or_else(|| "--slot requires 1 or 2".to_string())?;
    raw.parse::<u8>()
        .ok()
        .filter(|&s| s == 1 || s == 2)
        .map(Some)
        .ok_or_else(|| format!("invalid --slot value {raw:?} (expected 1 or 2)"))
}

fn parse_f64_flag(args: &[String], flag: &str) -> Result<Option<f64>, String> {
    let prefix = format!("{flag}=");
    let present = args
        .iter()
        .any(|a| a == flag || a.starts_with(&prefix));
    if !present {
        return Ok(None);
    }
    let raw = flag_value(args, flag).ok_or_else(|| format!("{flag} requires a numeric value"))?;
    raw.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .map(Some)
        .ok_or_else(|| format!("invalid {flag} value {raw:?}"))
}

fn run_esim_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    let slot = match parse_slot_flag(tail) {
        Ok(s) => s,
        Err(e) => {
            emit_cli_error(json, &e);
            return 2;
        }
    };
    match act {
        "status" | "list" => call_domain_ipc(&IpcRequest::EsimStatus { slot }, IPC_ACTION_TIMEOUT, json),
        "download" => {
            let pos = positional_args(tail, &["--slot", "--cc", "--confirmation-code"]);
            let Some(activation_code) = pos.first().cloned() else {
                emit_cli_error(
                    json,
                    "Usage: cellctl esim download <ACTIVATION_CODE> [--cc <CODE>] [--slot 1|2] [--json]",
                );
                return 2;
            };
            let confirmation_code =
                flag_value(tail, "--cc").or_else(|| flag_value(tail, "--confirmation-code"));
            call_domain_ipc(
                &IpcRequest::EsimDownload {
                    activation_code,
                    confirmation_code,
                    slot,
                },
                Duration::from_secs(180),
                json,
            )
        }
        "enable" => {
            let pos = positional_args(tail, &["--slot"]);
            let Some(iccid) = pos.first().cloned() else {
                emit_cli_error(json, "Usage: cellctl esim enable <ICCID> [--slot 1|2] [--json]");
                return 2;
            };
            call_domain_ipc(&IpcRequest::EsimEnable { iccid, slot }, IPC_ACTION_TIMEOUT, json)
        }
        "disable" => {
            let pos = positional_args(tail, &["--slot"]);
            let Some(iccid) = pos.first().cloned() else {
                emit_cli_error(json, "Usage: cellctl esim disable <ICCID> [--slot 1|2] [--json]");
                return 2;
            };
            call_domain_ipc(&IpcRequest::EsimDisable { iccid, slot }, IPC_ACTION_TIMEOUT, json)
        }
        "nickname" => {
            let pos = positional_args(tail, &["--slot"]);
            if pos.len() < 2 {
                emit_cli_error(
                    json,
                    "Usage: cellctl esim nickname <ICCID> <NICKNAME> [--slot 1|2] [--json]",
                );
                return 2;
            }
            let iccid = pos[0].clone();
            let nickname = pos[1..].join(" ");
            call_domain_ipc(
                &IpcRequest::EsimNickname { iccid, nickname, slot },
                IPC_ACTION_TIMEOUT,
                json,
            )
        }
        "delete" => {
            let pos = positional_args(tail, &["--slot"]);
            let Some(iccid) = pos.first().cloned() else {
                emit_cli_error(json, "Usage: cellctl esim delete <ICCID> [--slot 1|2] [--json]");
                return 2;
            };
            call_domain_ipc(&IpcRequest::EsimDelete { iccid, slot }, IPC_ACTION_TIMEOUT, json)
        }
        "notifications" => {
            call_domain_ipc(&IpcRequest::EsimNotifications { slot }, Duration::from_secs(60), json)
        }
        _ => {
            emit_cli_error(
                json,
                "Usage: cellctl esim <status|list|download|enable|disable|nickname|delete|notifications> [--slot 1|2] [--json]",
            );
            2
        }
    }
}

fn run_gnss_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::GnssStatus, IPC_QUICK_TIMEOUT, json),
        "enable" => {
            let auto_sync = if let Some(raw) = tail.iter().find_map(|a| a.strip_prefix("--auto-sync=")) {
                match parse_bool_flag("--auto-sync", raw) {
                    Ok(b) => Some(b),
                    Err(e) => {
                        emit_cli_error(json, &e);
                        return 2;
                    }
                }
            } else if tail.iter().any(|a| a == "--auto-sync") {
                Some(true)
            } else if tail.iter().any(|a| a == "--no-auto-sync") {
                Some(false)
            } else {
                None
            };
            call_domain_ipc(
                &IpcRequest::GnssSet {
                    enabled: true,
                    auto_sync,
                },
                IPC_ACTION_TIMEOUT,
                json,
            )
        }
        "disable" => call_domain_ipc(
            &IpcRequest::GnssSet {
                enabled: false,
                auto_sync: None,
            },
            IPC_ACTION_TIMEOUT,
            json,
        ),
        _ => {
            emit_cli_error(json, "Usage: cellctl gnss <status|enable [--auto-sync]|disable> [--json]");
            2
        }
    }
}

fn run_ussd_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::UssdStatus, IPC_QUICK_TIMEOUT, json),
        "send" => {
            let code = tail.join(" ").trim().to_string();
            if code.is_empty() {
                emit_cli_error(json, "Usage: cellctl ussd send <CODE> [--json]");
                return 2;
            }
            call_domain_ipc(&IpcRequest::UssdSend { code }, IPC_ACTION_TIMEOUT, json)
        }
        "reply" => {
            let text = tail.join(" ").trim().to_string();
            if text.is_empty() {
                emit_cli_error(json, "Usage: cellctl ussd reply <TEXT> [--json]");
                return 2;
            }
            call_domain_ipc(&IpcRequest::UssdReply { text }, IPC_ACTION_TIMEOUT, json)
        }
        "cancel" => call_domain_ipc(&IpcRequest::UssdCancel, IPC_QUICK_TIMEOUT, json),
        _ => {
            emit_cli_error(json, "Usage: cellctl ussd <status|send|reply|cancel> [--json]");
            2
        }
    }
}

fn run_shaper_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::ShaperStatus, IPC_QUICK_TIMEOUT, json),
        "off" => call_domain_ipc(
            &IpcRequest::ShaperSet {
                mode: Some("off".into()),
                iface: None,
                static_ul_mbps: None,
                min_ul_mbps: None,
                max_ul_mbps: None,
            },
            IPC_ACTION_TIMEOUT,
            json,
        ),
        "set" => {
            let mode = flag_value(tail, "--mode");
            let iface = flag_value(tail, "--iface");
            let static_ul_mbps = match parse_f64_flag(tail, "--static-mbps") {
                Ok(v) => v,
                Err(e) => {
                    emit_cli_error(json, &e);
                    return 2;
                }
            };
            let min_ul_mbps = match parse_f64_flag(tail, "--min-mbps") {
                Ok(v) => v,
                Err(e) => {
                    emit_cli_error(json, &e);
                    return 2;
                }
            };
            let max_ul_mbps = match parse_f64_flag(tail, "--max-mbps") {
                Ok(v) => v,
                Err(e) => {
                    emit_cli_error(json, &e);
                    return 2;
                }
            };
            if mode.is_none()
                && iface.is_none()
                && static_ul_mbps.is_none()
                && min_ul_mbps.is_none()
                && max_ul_mbps.is_none()
            {
                emit_cli_error(
                    json,
                    "Usage: cellctl shaper set --mode <off|static|phy_coupled> [--iface <IF>] [--static-mbps <F>] [--min-mbps <F>] [--max-mbps <F>]",
                );
                return 2;
            }
            call_domain_ipc(
                &IpcRequest::ShaperSet {
                    mode,
                    iface,
                    static_ul_mbps,
                    min_ul_mbps,
                    max_ul_mbps,
                },
                IPC_ACTION_TIMEOUT,
                json,
            )
        }
        "probe" => {
            let pos = positional_args(tail, &[]);
            if pos.len() < 2 {
                emit_cli_error(json, "Usage: cellctl shaper probe <IFACE> <MBPS> [--json]");
                return 2;
            }
            let iface = pos[0].clone();
            let Ok(rate_mbps) = pos[1].parse::<f64>() else {
                emit_cli_error(json, &format!("invalid mbps value {:?}", pos[1]));
                return 2;
            };
            call_domain_ipc(
                &IpcRequest::ShaperProbe { iface, rate_mbps },
                IPC_ACTION_TIMEOUT,
                json,
            )
        }
        "detach" => {
            let pos = positional_args(tail, &["--iface"]);
            let Some(iface) = flag_value(tail, "--iface").or_else(|| pos.first().cloned()) else {
                emit_cli_error(json, "Usage: cellctl shaper detach <IFACE> [--json]");
                return 2;
            };
            call_domain_ipc(&IpcRequest::ShaperDetach { iface }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(
                json,
                "Usage: cellctl shaper <status|set|off|probe|detach> [--json]",
            );
            2
        }
    }
}

fn run_clat_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::ClatStatus, IPC_QUICK_TIMEOUT, json),
        "off" => call_domain_ipc(
            &IpcRequest::ClatSet {
                mode: Some("off".into()),
                fallback_nat64_prefix: None,
                iface: None,
            },
            IPC_ACTION_TIMEOUT,
            json,
        ),
        "set" => {
            let mode = flag_value(tail, "--mode");
            let fallback_nat64_prefix = flag_value(tail, "--prefix");
            let iface = flag_value(tail, "--iface");
            if mode.is_none() && fallback_nat64_prefix.is_none() && iface.is_none() {
                emit_cli_error(
                    json,
                    "Usage: cellctl clat set --mode <off|auto|forced> [--prefix <CIDR>] [--json]",
                );
                return 2;
            }
            call_domain_ipc(
                &IpcRequest::ClatSet {
                    mode,
                    fallback_nat64_prefix,
                    iface,
                },
                IPC_ACTION_TIMEOUT,
                json,
            )
        }
        "selftest" => call_domain_ipc(&IpcRequest::ClatSelftest, IPC_ACTION_TIMEOUT, json),
        _ => {
            emit_cli_error(json, "Usage: cellctl clat <status|set|off|selftest> [--json]");
            2
        }
    }
}

fn run_slices_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" | "list" => call_domain_ipc(&IpcRequest::SlicesStatus, IPC_QUICK_TIMEOUT, json),
        "delete" => {
            let pos = positional_args(tail, &["--id"]);
            let Some(id) = flag_value(tail, "--id").or_else(|| pos.first().cloned()) else {
                emit_cli_error(json, "Usage: cellctl slices delete <ID> [--json]");
                return 2;
            };
            call_domain_ipc(&IpcRequest::SlicesDelete { id }, IPC_ACTION_TIMEOUT, json)
        }
        "reconcile" => call_domain_ipc(&IpcRequest::SlicesReconcile, IPC_ACTION_TIMEOUT, json),
        _ => {
            emit_cli_error(json, "Usage: cellctl slices <status|list|delete|reconcile> [--json]");
            2
        }
    }
}

fn run_wg_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" | "list" => call_domain_ipc(&IpcRequest::WgList, IPC_QUICK_TIMEOUT, json),
        "keygen" => call_domain_ipc(&IpcRequest::WgKeygen, IPC_QUICK_TIMEOUT, json),
        "import" => {
            let name = flag_value(tail, "--name");
            let enabled = tail.iter().any(|a| a == "--enable");
            let pos = positional_args(tail, &["--name"]);
            if pos.len() < 2 {
                emit_cli_error(
                    json,
                    "Usage: cellctl wg import <ID> <CONF_PATH_OR_STRING> [--name <NAME>] [--json]",
                );
                return 2;
            }
            let id = Some(pos[0].clone());
            let raw_conf = &pos[1];
            let conf = if Path::new(raw_conf).is_file() {
                match fs::read_to_string(raw_conf) {
                    Ok(s) => s,
                    Err(e) => {
                        emit_cli_error(json, &format!("read {raw_conf}: {e}"));
                        return 1;
                    }
                }
            } else {
                raw_conf.clone()
            };
            call_domain_ipc(
                &IpcRequest::WgImport {
                    id,
                    name,
                    conf,
                    enabled,
                },
                IPC_ACTION_TIMEOUT,
                json,
            )
        }
        "toggle" => {
            let pos = positional_args(tail, &[]);
            if pos.len() < 2 {
                emit_cli_error(json, "Usage: cellctl wg toggle <ID> <on|off> [--json]");
                return 2;
            }
            let id = pos[0].clone();
            let enabled = match pos[1].to_ascii_lowercase().as_str() {
                "on" | "1" | "true" | "enable" => true,
                "off" | "0" | "false" | "disable" => false,
                other => {
                    emit_cli_error(json, &format!("invalid toggle state {other:?} (expected on|off)"));
                    return 2;
                }
            };
            call_domain_ipc(&IpcRequest::WgToggle { id, enabled }, IPC_ACTION_TIMEOUT, json)
        }
        "delete" => {
            let pos = positional_args(tail, &["--id"]);
            let Some(id) = flag_value(tail, "--id").or_else(|| pos.first().cloned()) else {
                emit_cli_error(json, "Usage: cellctl wg delete <ID> [--json]");
                return 2;
            };
            call_domain_ipc(&IpcRequest::WgDelete { id }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(
                json,
                "Usage: cellctl wg <status|list|keygen|import|toggle|delete> [--json]",
            );
            2
        }
    }
}

fn run_usb_cmd(args: &[String], json: bool) -> i32 {
    let act = args.first().map(String::as_str).unwrap_or("status");
    let tail = args.get(1..).unwrap_or(&[]);
    match act {
        "status" => call_domain_ipc(&IpcRequest::UsbStatus, IPC_QUICK_TIMEOUT, json),
        "set-mode" => {
            let pos = positional_args(tail, &["--mode"]);
            let Some(mode) = flag_value(tail, "--mode").or_else(|| pos.first().cloned()) else {
                emit_cli_error(
                    json,
                    "Usage: cellctl usb set-mode <gsi.ecm|gsi.mbim|gsi.rndis> [--json]",
                );
                return 2;
            };
            if !crate::dataplane::usb_gadget::SWITCHABLE_MODES.contains(&mode.as_str()) {
                emit_cli_error(
                    json,
                    &format!(
                        "invalid USB gadget mode {mode:?} (expected one of {})",
                        crate::dataplane::usb_gadget::SWITCHABLE_MODES.join("|")
                    ),
                );
                return 2;
            }
            call_domain_ipc(&IpcRequest::UsbSetMode { mode }, IPC_ACTION_TIMEOUT, json)
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl usb <status|set-mode> [--json]");
            2
        }
    }
}

/// Send one read-only request to the running daemon and print its output.
/// Nothing goes to stdout on failure (a caller writing a `.prom` file must
/// not get an error string as exposition text).
const SPEEDTEST_USAGE: &str = "Usage: cellctl speedtest [cloudflare|mlab] [--json]
       cellctl speedtest stop
Runs the daemon's built-in speed test (the console's Speed test page) and prints the result.
cloudflare (default): Cloudflare's edge, eight connections. mlab: the nearest M-Lab NDT7
server, one connection per direction; M-Lab publishes each test's results, including your
public IP address, and allows 40 tests a day. Ctrl-C stops the run.";

/// A whole run can take ~30 s; give up (and stop it) well after that.
const SPEEDTEST_CLI_DEADLINE: Duration = Duration::from_secs(180);

static SPEEDTEST_INTERRUPTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn speedtest_on_sigint(_: libc::c_int) {
    SPEEDTEST_INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Parsed `cellctl speedtest` run arguments: (engine, json).
fn parse_speedtest_args(args: &[String]) -> Result<(Option<String>, bool), String> {
    let mut engine: Option<String> = None;
    let mut json = false;
    for a in args {
        match a.as_str() {
            "cloudflare" | "mlab" if engine.is_none() => engine = Some(a.clone()),
            "--json" => json = true,
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }
    Ok((engine, json))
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
        "servers" => "finding the nearest M-Lab server…".into(),
        "ping" => format!("server: {}; measuring latency…", clean(&server())),
        "download" => match live["serverLocation"].as_str().filter(|l| !l.is_empty()) {
            Some(_) if live["engine"] == "mlab" => format!("server: {}; measuring download…", clean(&server())),
            _ => "measuring download…".into(),
        },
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
    line("download_low_mbps", n("downloadLowMbps"));
    line("download_high_mbps", n("downloadHighMbps"));
    line("upload_low_mbps", n("uploadLowMbps"));
    line("upload_high_mbps", n("uploadHighMbps"));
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
        Some("stop") => return print_ipc_output(&IpcRequest::SpeedtestStop, IPC_QUICK_TIMEOUT),
        _ => {}
    }
    let (engine, json) = match parse_speedtest_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("cellctl speedtest: {e}\n{SPEEDTEST_USAGE}");
            return 2;
        }
    };
    match call_daemon_sync_timeout(&IpcRequest::SpeedtestStart { engine, server_id: None }, IPC_ACTION_TIMEOUT) {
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
    /// `--bundle PATH`: install from a local signed `.tar.gz` standalone bundle.
    bundle: Option<String>,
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
            "--bundle" => {
                let p = it.next().ok_or("--bundle needs a file path")?;
                if p.is_empty() || p.len() > 512 {
                    return Err(format!("invalid --bundle path {p:?}"));
                }
                out.bundle = Some(p.clone());
            }
            other => return Err(format!("unknown upgrade flag: {other}")),
        }
    }
    if out.check && (out.allow_downgrade || out.version.is_some() || out.bundle.is_some()) {
        return Err("--allow-downgrade, --version, and --bundle only apply to an install (--yes)".into());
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

fn run_firewall_cmd(args: &[String], json: bool) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let cfg = crate::dataplane::firewall_nft::load_firewall_config();
    let revert = crate::dataplane::firewall_nft::pending_revert_status();
    match sub {
        "status" => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "table": "inet cellcore",
                        "config": cfg,
                        "pendingRevert": revert,
                    })
                );
            } else {
                println!(
                    "table=inet cellcore enabled={} forwards={} rules={} dmz={} pending_revert={}",
                    cfg.enabled,
                    cfg.port_forwards.len(),
                    cfg.rules.len(),
                    cfg.dmz_ip.as_deref().unwrap_or("none"),
                    revert.pending
                );
            }
            0
        }
        "render" => {
            let script = crate::dataplane::firewall_nft::render_nft_ruleset(
                &cfg,
                crate::dataplane::firewall_nft::current_runtime_context(),
            );
            if json {
                println!("{}", serde_json::json!({ "ok": true, "ruleset": script }));
            } else {
                print!("{script}");
            }
            0
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl firewall [status|render] [--json]");
            2
        }
    }
}

fn run_lan_cmd(args: &[String], json: bool) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let cfg = crate::dataplane::dhcp_lan::load_network_config();
    match sub {
        "status" => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "lanIface": cfg.lan_iface,
                        "lanIp": cfg.lan_ip,
                        "lanPrefix": cfg.lan_prefix,
                        "dnsServers": cfg.dns_servers,
                        "staticRoutes": cfg.static_routes,
                        "ippt": cfg.ippt,
                        "learnedIpptMac": crate::dataplane::dhcp_lan::learned_ippt_mac(),
                    })
                );
            } else {
                println!(
                    "iface={} ip={}/{} routes={} dhcp_enabled={} ippt_mac={}",
                    cfg.lan_iface,
                    cfg.lan_ip,
                    cfg.lan_prefix,
                    cfg.static_routes.len(),
                    cfg.dhcp.enabled,
                    crate::dataplane::dhcp_lan::learned_ippt_mac().as_deref().unwrap_or("none"),
                );
            }
            0
        }
        "routes" => {
            if json {
                println!("{}", serde_json::json!({ "ok": true, "staticRoutes": cfg.static_routes }));
            } else {
                for r in &cfg.static_routes {
                    println!(
                        "{} via {} dev {} metric {}",
                        r.target,
                        r.gateway.as_deref().unwrap_or("direct"),
                        r.interface.as_deref().unwrap_or(&cfg.lan_iface),
                        r.metric.unwrap_or(0)
                    );
                }
            }
            0
        }
        "ippt-reset" => {
            let prev = crate::dataplane::dhcp_lan::reset_learned_ippt_mac();
            if json {
                println!("{}", serde_json::json!({ "ok": true, "clearedMac": prev }));
            } else {
                println!("cleared_ippt_mac={}", prev.as_deref().unwrap_or("none"));
            }
            0
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl lan [status|routes|ippt-reset] [--json]");
            2
        }
    }
}

fn run_dhcp_cmd(args: &[String], json: bool) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let cfg = crate::dataplane::dhcp_lan::load_network_config();
    let leases: Vec<serde_json::Value> =
        crate::state::load_json_or_default("/tmp/cellcore/dhcp_leases.json");
    match sub {
        "status" | "leases" => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "dhcp": cfg.dhcp,
                        "leases": leases,
                    })
                );
            } else {
                println!(
                    "enabled={} pool={}..{} lease_secs={} reservations={} active_leases={}",
                    cfg.dhcp.enabled,
                    cfg.dhcp.start_ip,
                    cfg.dhcp.end_ip,
                    cfg.dhcp.lease_secs,
                    cfg.dhcp.reservations.len(),
                    leases.len()
                );
            }
            0
        }
        "reservations" => {
            if json {
                println!("{}", serde_json::json!({ "ok": true, "reservations": cfg.dhcp.reservations }));
            } else {
                for r in &cfg.dhcp.reservations {
                    println!("{} {} {}", r.mac, r.ip, r.hostname);
                }
            }
            0
        }
        _ => {
            emit_cli_error(json, "Usage: cellctl dhcp [status|leases|reservations] [--json]");
            2
        }
    }
}

fn run_upgrade(args: &[String]) -> i32 {
    let parsed = match parse_upgrade_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error=invalid_args detail={e}");
            return 2;
        }
    };
    if let Some(bundle_path) = parsed.bundle.as_deref() {
        return crate::ota::run_verified_bundle_upgrade(bundle_path, parsed.yes, parsed.allow_downgrade);
    }
    crate::ota::run_verified_cli_upgrade(parsed.check, parsed.yes, parsed.allow_downgrade, parsed.version.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speedtest_cli_arguments() {
        let a = |v: &[&str]| parse_speedtest_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&[]), Ok((None, false)));
        assert_eq!(a(&["mlab"]), Ok((Some("mlab".into()), false)));
        assert_eq!(a(&["cloudflare", "--json"]), Ok((Some("cloudflare".into()), true)));
        for bad in [&["--server", "1"][..], &["ookla"], &["fast"], &["mlab", "mlab"], &["servers"]] {
            assert!(a(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn speedtest_cli_result_lines() {
        let live = serde_json::json!({
            "phase": "complete", "engine": "mlab", "serverName": "M-Lab", "serverLocation": "Columbus, US",
            "downloadMbps": 1021.84, "uploadMbps": 152.72, "pingMs": 32.99, "jitterMs": 4.37,
            "dlLatencyIqm": 202.47, "ulLatencyIqm": null, "packetLoss": 0.0, "bufferbloatGrade": "F",
            "externalIp": null
        });
        assert_eq!(
            format_speedtest_result(&live),
            "engine=mlab\nserver=M-Lab\nserver_location=Columbus, US\ndownload_mbps=1021.84\nupload_mbps=152.72\nping_ms=32.99\njitter_ms=4.37\ndownload_latency_ms=202.47\npacket_loss_pct=0\nbufferbloat=F\n"
        );
        let evil = serde_json::json!({ "serverName": "A\u{1b}[31m\nengine=fake" });
        assert_eq!(format_speedtest_result(&evil), "server=A[31mengine=fake\n");
        let cf = serde_json::json!({ "engine": "native", "downloadMbps": 900.0, "downloadLowMbps": 690.5, "downloadHighMbps": 1110.0 });
        assert_eq!(format_speedtest_result(&cf), "engine=cloudflare\ndownload_mbps=900\ndownload_low_mbps=690.5\ndownload_high_mbps=1110\n");
        assert_eq!(
            speedtest_phase_line("ping", &live).as_deref(),
            Some("server: M-Lab (Columbus, US); measuring latency…")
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

    #[test]
    fn r10_explicit_ipc_refusal_never_falls_back_to_direct_at() {
        use std::os::unix::net::UnixListener;

        let sbx = crate::paths::TestSandbox::new("r10_refusal");
        let sock_path = sbx.root.join("var/run/cellcored.sock");
        fs::create_dir_all(sock_path.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let _ = reader.read_line(&mut line);
                    let resp = serde_json::json!({
                        "ok": false,
                        "output": "",
                        "error": "recovery_blocked"
                    });
                    let _ = writeln!(stream, "{resp}");
                }
            }
        });

        let rc1 = crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            run_r10_modem_ctl(&["wan-restart".into()])
        });
        let rc2 = crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            run_r10_modem_ctl(&["modem-reset".into()])
        });
        assert_ne!(rc1, 0, "explicit IPC refusal for wan-restart must fail nonzero");
        assert_ne!(rc2, 0, "explicit IPC refusal for modem-reset must fail nonzero");
        let _ = srv.join();
    }

    fn domain_probe_ipc_request(domain: &str) -> IpcRequest {
        match domain {
            "status" => IpcRequest::QuectelStatus,
            "phy-capacity" => IpcRequest::PhyCapacity,
            "rrc-wake" => IpcRequest::RrcWake,
            "dataplane" => IpcRequest::DataplaneStatus,
            "bands" => IpcRequest::BandsGet,
            "mode" => IpcRequest::ModeGet,
            "tuning" => IpcRequest::TuningGet,
            "lock" => IpcRequest::LockStatus,
            "revert" => IpcRequest::RevertStatus,
            "scan" => IpcRequest::ScanStatus,
            "profiles" => IpcRequest::ProfilesList,
            "sim" => IpcRequest::SimStatus,
            "tunnels" => IpcRequest::TunnelStatus { tunnel: "warp".into() },
            "events" => IpcRequest::Events { limit: Some(10) },
            "failover" => IpcRequest::FailoverStatus,
            "tokens" => IpcRequest::TokensList,
            "totp" => IpcRequest::TotpStatus,
            "sms" => IpcRequest::SmsList,
            "backup" => IpcRequest::BackupExport {
                include_identifiers: false,
                with_radio: false,
            },
            "safe-mode" => IpcRequest::SafeModeStatus,
            "esim" => IpcRequest::EsimStatus { slot: None },
            "gnss" => IpcRequest::GnssStatus,
            "ussd" => IpcRequest::UssdStatus,
            "shaper" => IpcRequest::ShaperStatus,
            "clat" => IpcRequest::ClatStatus,
            "slices" => IpcRequest::SlicesStatus,
            "wg" => IpcRequest::WgList,
            "usb" => IpcRequest::UsbStatus,
            other => panic!("unmapped CLI domain in cli_domain_parity: {other}"),
        }
    }

    #[tokio::test]
    async fn cli_domain_parity() {
        assert_eq!(CLI_DOMAINS.len(), 28, "CLI_DOMAINS must cover all 28 operational domains");

        // 1. Verify every domain parses cleanly without --json, with leading --json, and trailing --json.
        for &domain in CLI_DOMAINS {
            let plain = parse_cellctl_args(&[domain.to_string()])
                .unwrap_or_else(|e| panic!("domain {domain} failed to parse without --json: {e}"));
            assert_eq!(plain.command, domain);
            assert!(!plain.json);

            let leading = parse_cellctl_args(&["--json".to_string(), domain.to_string()])
                .unwrap_or_else(|e| panic!("domain {domain} failed with leading --json: {e}"));
            assert_eq!(leading.command, domain);
            assert!(leading.json);

            let trailing = parse_cellctl_args(&[domain.to_string(), "--json".to_string()])
                .unwrap_or_else(|e| panic!("domain {domain} failed with trailing --json: {e}"));
            assert_eq!(trailing.command, domain);
            assert!(trailing.json);
        }

        // Verify v4.3.0 domain subcommand validation accepts valid actions and rejects unknown ones.
        for (domain, ok_sub, bad_sub) in [
            ("esim", "list", "bogus"),
            ("gnss", "enable", "bogus"),
            ("ussd", "cancel", "bogus"),
            ("shaper", "off", "bogus"),
            ("clat", "selftest", "bogus"),
            ("slices", "reconcile", "bogus"),
            ("wg", "keygen", "bogus"),
            ("usb", "set-mode", "bogus"),
        ] {
            assert!(parse_cellctl_args(&[domain.into(), ok_sub.into(), "--json".into()]).is_ok());
            assert!(parse_cellctl_args(&[domain.into(), bad_sub.into()]).is_err());
        }

        // 2. Dispatch representative read-only / status IPC requests for every domain
        //    against an in-process AppState::for_tests and assert resp.ok + valid JSON schema.
        let sbx = crate::paths::TestSandbox::new("cli-domain-parity");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = crate::state::AppState::for_tests(sbx.root.clone(), auth);

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                for &domain in CLI_DOMAINS {
                    let req = domain_probe_ipc_request(domain);
                    let resp = crate::ipc::dispatch_ipc(app.clone(), req, false).await;
                    assert!(
                        resp.ok,
                        "domain {domain} IPC dispatch failed: {:?}",
                        resp.error
                    );
                    let parsed: Result<serde_json::Value, _> = serde_json::from_str(&resp.output);
                    assert!(
                        parsed.is_ok(),
                        "domain {domain} IPC output is not valid JSON: {:?} (output={:?})",
                        parsed.err(),
                        resp.output
                    );
                }

                // Also verify secondary tunnel targets, dataplane/failover config, and v4.3.0 safe probes.
                for extra in [
                    IpcRequest::TunnelStatus { tunnel: "cloudflared".into() },
                    IpcRequest::TunnelStatus { tunnel: "tailscale".into() },
                    IpcRequest::DataplaneProfiles,
                    IpcRequest::DataplaneConfigGet,
                    IpcRequest::FailoverConfigGet,
                    IpcRequest::WgKeygen,
                    IpcRequest::UssdCancel,
                    IpcRequest::SlicesReconcile,
                    IpcRequest::GnssSet { enabled: false, auto_sync: Some(false) },
                    IpcRequest::ShaperSet {
                        mode: Some("off".into()),
                        iface: None,
                        static_ul_mbps: None,
                        min_ul_mbps: None,
                        max_ul_mbps: None,
                    },
                    IpcRequest::ClatSet {
                        mode: Some("off".into()),
                        fallback_nat64_prefix: None,
                        iface: None,
                    },
                ] {
                    let resp = crate::ipc::dispatch_ipc(app.clone(), extra, false).await;
                    assert!(resp.ok, "extra IPC probe failed: {:?}", resp.error);
                    assert!(serde_json::from_str::<serde_json::Value>(&resp.output).is_ok());
                }
            })
            .await;
    }
}
