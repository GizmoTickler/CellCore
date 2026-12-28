//! Keeps the cellular data session up while the daemon is replaced.
//!
//! The modem ends a data session when the QRTR socket that started it closes,
//! so a restart used to cost several seconds of cellular traffic. Forwarding
//! itself needs no daemon. `cellcored hold-session` copies the old daemon's
//! modem sockets (`pidfd_getfd`), outlives it, and is released once the new
//! daemon has its own session open, which the modem serves as the same call.
//!
//! The holder keeps nothing that is not a live session, stops when the modem
//! reports the session gone, and never lasts longer than [`HOLD_LIMIT`].

use std::{
    fs,
    io::{Read, Write},
    mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    path::Path,
    time::{Duration, Instant},
};

use crate::qmi::{
    SVC_WDS,
    codec::{check_result_tlv, parse_tlvs, read_u8},
    qrtr::{CMD_NEW_SERVER, QrtrCtrlPkt, SockAddrQrtr},
    wds::WDS_GET_PKT_SRVC_STATUS,
};

/// Locked for as long as a holder lives; contains its pid.
const HOLD_LOCK: &str = "/var/run/cellcore-session-hold.lock";
/// How long the old daemon may take to exit (its stop timeout is 30 s).
const EXIT_WAIT_MS: i32 = 60_000;
/// How long a session is kept for a new daemon after the old one exited.
const HOLD_LIMIT: Duration = Duration::from_secs(90);
/// Extra time after the main session is taken over, for additional PDNs.
pub(super) const RELEASE_DELAY: Duration = Duration::from_secs(20);
const QRTR_PORT_CTRL: u32 = 0xffff_fffe;
const AF_QIPCRTR: libc::c_int = 42;
const SYS_PIDFD_OPEN: libc::c_long = 434;
const SYS_PIDFD_GETFD: libc::c_long = 438;
const PKT_DISCONNECTED: u8 = 1;
const PKT_CONNECTED: u8 = 2;

fn flock(f: &fs::File, op: libc::c_int) -> bool {
    unsafe { libc::flock(f.as_raw_fd(), op | libc::LOCK_NB) == 0 }
}

/// Pid of the running holder, if there is one.
pub(super) fn active() -> Option<i32> {
    holder_for_file(fs::File::open(crate::paths::p(HOLD_LOCK)).ok()?)
}

fn holder_for_file(mut f: fs::File) -> Option<i32> {
    if flock(&f, libc::LOCK_SH) {
        // Closing this descriptor alone leaves the shared lock alive
        // across a concurrent fork, blocking a new exclusive holder.
        flock(&f, libc::LOCK_UN);
        return None;
    }
    let mut s = String::new();
    f.read_to_string(&mut s).ok()?;
    s.trim().parse().ok().filter(|p| *p > 1)
}

/// Let go of a held session. The lock proves the pid is still the holder's.
pub(super) fn release() -> bool {
    active().is_some_and(|pid| unsafe { libc::kill(pid, libc::SIGTERM) == 0 })
}

/// Start a holder for this process's sockets. Returns once it has them.
pub(super) fn start_for_self() -> bool {
    if cfg!(test) {
        return false;
    }
    // Not the installed path: during an upgrade that is already another build.
    std::process::Command::new("/proc/self/exe")
        .args(["hold-session", &std::process::id().to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn is_daemon_cmdline(raw: &[u8]) -> bool {
    let mut args = raw.split(|b| *b == 0).filter(|a| !a.is_empty());
    let first = args.next().and_then(|a| std::str::from_utf8(a).ok());
    first.is_some_and(|a| Path::new(a).file_name().is_some_and(|n| n == "cellcored")) && args.next().is_none()
}

fn find_daemon() -> Option<i32> {
    fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
        let pid = e.file_name().to_str()?.parse::<i32>().ok()?;
        is_daemon_cmdline(&fs::read(e.path().join("cmdline")).ok()?).then_some(pid)
    })
}

/// `cellcored hold-session [pid]`: exits 0 once a background holder has the
/// sockets, or one already runs. Any failure only means a normal reconnect.
pub fn run_cli(args: &[String]) -> i32 {
    match hold(args.first().map(String::as_str)) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("hold-session: {e}");
            1
        }
    }
}

fn hold(pid_arg: Option<&str>) -> Result<(), String> {
    let teardown = Path::new(&crate::paths::p(super::HITLESS_TEARDOWN_MARKER)).exists();
    if teardown || !super::load_persisted_native_state().is_some_and(|s| s.native_active) {
        return Err("no native data session to keep".into());
    }
    let pid = match pid_arg {
        Some(p) => p.parse().map_err(|_| "bad pid".to_string())?,
        None => find_daemon().ok_or("the daemon is not running")?,
    };
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(crate::paths::p(HOLD_LOCK))
        .map_err(|e| format!("lock file: {e}"))?;
    if !flock(&lock, libc::LOCK_EX) {
        return Ok(());
    }
    let pidfd = own_fd(unsafe { libc::syscall(SYS_PIDFD_OPEN, pid, 0) }).map_err(|e| format!("pidfd_open: {e}"))?;
    let socks = copy_qrtr_sockets(pid, &pidfd)?;
    if socks.is_empty() {
        return Err("the daemon has no modem sockets".into());
    }
    let servers = wds_servers()?;

    let (mut ready_rx, ready_tx) = std::io::pipe().map_err(|e| e.to_string())?;
    // The process is still single-threaded here (called first thing in `main`).
    match unsafe { libc::fork() } {
        -1 => Err(format!("fork: {}", std::io::Error::last_os_error())),
        0 => {
            detach();
            let mut f = &lock;
            let _ = lock.set_len(0);
            let _ = writeln!(f, "{}", std::process::id());
            drop(ready_rx);
            let mut tx = ready_tx;
            let _ = tx.write_all(b"1");
            drop(tx);
            hold_until_done(&pidfd, socks, &servers);
            std::process::exit(0);
        }
        _ => {
            drop(ready_tx);
            let mut b = [0u8; 1];
            ready_rx.read_exact(&mut b).map_err(|_| "the holder did not start".to_string())
        }
    }
}

fn own_fd(rc: libc::c_long) -> std::io::Result<OwnedFd> {
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
}

/// Leave the daemon's session, stdio and service cgroup, so stopping the
/// service does not take the holder with it.
fn detach() {
    unsafe {
        libc::setsid();
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null >= 0 {
            for fd in 0..3 {
                libc::dup2(null, fd);
            }
            if null > 2 {
                libc::close(null);
            }
        }
    }
    let _ = fs::write("/sys/fs/cgroup/cgroup.procs", std::process::id().to_string());
}

fn qrtr_name(fd: RawFd) -> Option<SockAddrQrtr> {
    let mut a = SockAddrQrtr::default();
    let mut len = mem::size_of::<SockAddrQrtr>() as libc::socklen_t;
    let rc = unsafe { libc::getsockname(fd, (&raw mut a).cast(), &mut len) };
    (rc == 0 && libc::c_int::from(a.sq_family) == AF_QIPCRTR).then_some(a)
}

fn copy_qrtr_sockets(pid: i32, pidfd: &OwnedFd) -> Result<Vec<OwnedFd>, String> {
    let dir = fs::read_dir(format!("/proc/{pid}/fd")).map_err(|e| format!("daemon fds: {e}"))?;
    let mut ports = Vec::new();
    let mut out = Vec::new();
    for e in dir.flatten() {
        let is_socket = fs::read_link(e.path()).is_ok_and(|l| l.to_string_lossy().starts_with("socket:"));
        let Some(n) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()).filter(|_| is_socket) else {
            continue;
        };
        let Ok(fd) = own_fd(unsafe { libc::syscall(SYS_PIDFD_GETFD, pidfd.as_raw_fd(), n, 0) }) else {
            continue;
        };
        if let Some(a) = qrtr_name(fd.as_raw_fd())
            && !ports.contains(&a.sq_port)
        {
            ports.push(a.sq_port);
            out.push(fd);
        }
    }
    Ok(out)
}

fn readable(fd: RawFd, ms: i32) -> bool {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut p, 1, ms) == 1 }
}

fn send_to(fd: RawFd, to: &SockAddrQrtr, data: &[u8]) -> bool {
    let len = mem::size_of::<SockAddrQrtr>() as libc::socklen_t;
    unsafe {
        libc::sendto(fd, data.as_ptr().cast(), data.len(), libc::MSG_DONTWAIT, (&raw const *to).cast(), len) >= 0
    }
}

fn recv_from(fd: RawFd, ms: i32) -> Option<(Vec<u8>, SockAddrQrtr)> {
    if !readable(fd, ms) {
        return None;
    }
    let mut buf = vec![0u8; 16 * 1024];
    let mut from = SockAddrQrtr::default();
    let mut len = mem::size_of::<SockAddrQrtr>() as libc::socklen_t;
    let n = unsafe {
        libc::recvfrom(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT, (&raw mut from).cast(), &mut len)
    };
    buf.truncate(usize::try_from(n).ok()?);
    Some((buf, from))
}

fn wds_servers() -> Result<Vec<SockAddrQrtr>, String> {
    let fd = own_fd(unsafe { libc::socket(AF_QIPCRTR, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) }.into())
        .map_err(|e| format!("QRTR socket: {e}"))?;
    let me = qrtr_name(fd.as_raw_fd()).ok_or("QRTR socket has no address")?;
    let ctrl = SockAddrQrtr { sq_port: QRTR_PORT_CTRL, ..me };
    send_to(fd.as_raw_fd(), &ctrl, &QrtrCtrlPkt::new_lookup(SVC_WDS).encode());
    let mut out = Vec::new();
    let end = Instant::now() + Duration::from_secs(1);
    while Instant::now() < end {
        let Some((b, _)) = recv_from(fd.as_raw_fd(), 200) else { continue };
        let Ok(p) = QrtrCtrlPkt::decode(&b) else { continue };
        if p.cmd == CMD_NEW_SERVER && p.service == SVC_WDS {
            out.push(SockAddrQrtr { sq_node: p.node, sq_port: p.port, ..me });
        } else if p.cmd == CMD_NEW_SERVER && p.service == 0 {
            break; // end of the list
        }
    }
    if out.is_empty() { Err("the modem's data service was not found".into()) } else { Ok(out) }
}

fn status_request(txn: u16) -> Vec<u8> {
    let mut b = vec![0u8];
    b.extend(txn.to_le_bytes());
    b.extend(WDS_GET_PKT_SRVC_STATUS.to_le_bytes());
    b.extend(0u16.to_le_bytes());
    b
}

/// The connection state in a reply to [`status_request`], `None` for anything else.
fn status_reply(b: &[u8], txn: u16) -> Option<u8> {
    let (head, body) = b.split_at_checked(7)?;
    if head[0] != 2 || head[1..3] != txn.to_le_bytes() || head[3..5] != WDS_GET_PKT_SRVC_STATUS.to_le_bytes() {
        return None;
    }
    let tlvs = parse_tlvs(body).ok()?;
    check_result_tlv(&tlvs).ok()?;
    read_u8(&tlvs, 0x01)
}

/// Ask the modem about the session a socket owns. Reading everything on the
/// way also keeps QRTR flow control from stalling on an unread socket.
fn session_status(fd: RawFd, server: &SockAddrQrtr, txn: u16) -> Option<u8> {
    while recv_from(fd, 0).is_some() {}
    if !send_to(fd, server, &status_request(txn)) {
        return None;
    }
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end {
        if let Some((b, from)) = recv_from(fd, 200)
            && from == *server
            && let Some(st) = status_reply(&b, txn)
        {
            return Some(st);
        }
    }
    None
}

fn hold_until_done(pidfd: &OwnedFd, socks: Vec<OwnedFd>, servers: &[SockAddrQrtr]) {
    // The daemon still reads these sockets: touch them only once it is gone.
    if !readable(pidfd.as_raw_fd(), EXIT_WAIT_MS) {
        return;
    }
    let started = Instant::now();
    // High ids, away from any answer the old daemon was still waiting for.
    let mut txn = 0xF000u16;
    let mut live: Vec<(OwnedFd, SockAddrQrtr, u8)> = Vec::new();
    for fd in socks {
        let owner = servers.iter().find(|s| {
            txn = txn.wrapping_add(1);
            session_status(fd.as_raw_fd(), s, txn) == Some(PKT_CONNECTED)
        });
        if let Some(s) = owner {
            live.push((fd, *s, 0));
        }
    }
    while !live.is_empty() && started.elapsed() < HOLD_LIMIT {
        std::thread::sleep(Duration::from_secs(1));
        live.retain_mut(|(fd, server, misses)| {
            txn = txn.wrapping_add(1);
            match session_status(fd.as_raw_fd(), server, txn) {
                Some(PKT_DISCONNECTED) => false,
                Some(_) => {
                    *misses = 0;
                    true
                }
                None => {
                    *misses += 1;
                    *misses < 3
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::codec::{TlvWriter, make_result_ok_tlv};

    #[test]
    fn v7_02_session_check_does_not_leave_an_inherited_shared_lock() {
        let _sb = crate::paths::TestSandbox::new("hold_inherited");
        let path = crate::paths::p(HOLD_LOCK);
        fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
        fs::write(&path, "4242\n").unwrap();
        let probe = fs::File::open(&path).unwrap();
        let inherited = probe.try_clone().unwrap();
        assert_eq!(holder_for_file(probe), None);
        let holder = fs::File::open(&path).unwrap();
        assert!(flock(&holder, libc::LOCK_EX));
        assert_eq!(active(), Some(4242));
        drop(inherited);
        assert_eq!(active(), Some(4242));
        assert!(flock(&holder, libc::LOCK_UN));
    }

    #[test]
    fn only_a_locked_file_counts_as_a_holder() {
        let sbx = crate::paths::TestSandbox::new("dp_hold_lock");
        assert_eq!(active(), None);
        let path = crate::paths::p(HOLD_LOCK);
        fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
        // A pid left behind by a holder that is gone is never signalled.
        fs::write(&path, "4242\n").unwrap();
        assert_eq!(active(), None);
        assert!(!release());
        let f = fs::File::open(&path).unwrap();
        assert!(flock(&f, libc::LOCK_EX));
        assert_eq!(active(), Some(4242));
        // Unlocked, not only closed: a child another test forks at this moment shares the file.
        assert!(flock(&f, libc::LOCK_UN));
        drop(f);
        assert_eq!(active(), None);
        drop(sbx);
    }

    #[test]
    fn nothing_is_held_without_a_native_session_or_on_removal() {
        let sbx = crate::paths::TestSandbox::new("dp_hold_gate");
        assert!(hold(Some("1")).unwrap_err().contains("no native data session"));
        let run = crate::paths::p(super::super::NATIVE_STATE_PATH);
        fs::create_dir_all(Path::new(&run).parent().unwrap()).unwrap();
        fs::write(&run, r#"{"nativeActive":true}"#).unwrap();
        let marker = crate::paths::p(super::super::HITLESS_TEARDOWN_MARKER);
        fs::create_dir_all(Path::new(&marker).parent().unwrap()).unwrap();
        fs::write(&marker, "").unwrap();
        assert!(hold(Some("1")).unwrap_err().contains("no native data session"));
        drop(sbx);
    }

    #[test]
    fn finds_the_daemon_and_not_its_subcommands() {
        assert!(is_daemon_cmdline(b"/usr/sbin/cellcored\0"));
        assert!(!is_daemon_cmdline(b"/usr/sbin/cellcored\0hold-session\0"));
        assert!(!is_daemon_cmdline(b"/usr/sbin/cellctl\0"));
        assert!(!is_daemon_cmdline(b""));
    }

    #[test]
    fn reads_only_the_answer_to_its_own_question() {
        let mut w = TlvWriter::new();
        w.push_u8(0x01, PKT_CONNECTED);
        let mut body = make_result_ok_tlv();
        body.extend(w.finish());
        let mut msg = status_request(0xF001);
        msg[0] = 2;
        msg[5..7].copy_from_slice(&(body.len() as u16).to_le_bytes());
        msg.extend(&body);
        assert_eq!(status_reply(&msg, 0xF001), Some(PKT_CONNECTED));
        assert_eq!(status_reply(&msg, 0xF002), None);
        msg[0] = 4; // an indication
        assert_eq!(status_reply(&msg, 0xF001), None);
        assert_eq!(status_reply(&msg[..5], 0xF001), None);
    }
}
