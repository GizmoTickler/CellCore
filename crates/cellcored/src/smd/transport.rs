use std::{
    ffi::CString,
    os::fd::RawFd,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
    thread,
    time::Duration,
};

use tokio::sync::{mpsc, oneshot};

use super::{DEFAULT_SMD_DEVICE, FALLBACK_SMD_DEVICE, WRITE_TIMEOUT};

// ---------------------------------------------------------------------------
// Port: one long-lived reader thread + one writer thread per open fd
// ---------------------------------------------------------------------------

pub fn open_device_fd(device: &str) -> Result<RawFd, String> {
    let c_path = CString::new(device).map_err(|e| format!("Invalid device path: {e}"))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!("Failed to open {device}: {}", std::io::Error::last_os_error()));
    }
    Ok(fd)
}

/// Return ordered SMD device candidates for `attempt`, alternating between
/// `/dev/smd11` and `/dev/smd7` across reopens so a wedged SMD channel fails
/// over to the peer port instead of retrying the same wedged node forever.
pub(crate) fn smd_device_candidates(primary: &str, attempt: usize) -> Vec<String> {
    let default_mapped = crate::paths::p(DEFAULT_SMD_DEVICE);
    let fallback_mapped = crate::paths::p(FALLBACK_SMD_DEVICE);
    let alternate = if primary == fallback_mapped || primary == FALLBACK_SMD_DEVICE {
        default_mapped
    } else {
        fallback_mapped
    };
    if alternate == primary {
        return vec![primary.to_string()];
    }
    if attempt.is_multiple_of(2) {
        vec![primary.to_string(), alternate]
    } else {
        vec![alternate, primary.to_string()]
    }
}

/// Open an SMD AT port using rotating failover candidates (`/dev/smd11` ↔ `/dev/smd7`).
pub fn open_device_rotating(primary: &str, attempt: usize) -> Result<RawFd, String> {
    let candidates = smd_device_candidates(primary, attempt);
    let mut last_err = None;
    for (idx, dev) in candidates.iter().enumerate() {
        match open_device_fd(dev) {
            Ok(fd) => {
                if idx > 0 || (attempt > 0 && dev != primary) {
                    eprintln!("cellcored: opened SMD port {dev} (attempt {attempt}, primary {primary})");
                }
                return Ok(fd);
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| format!("Failed to open {primary}")))
}

/// Open the primary SMD AT port, falling back to `/dev/smd7` on real hardware if the
/// primary node (typically `/dev/smd11`) cannot be opened.
#[allow(dead_code)]
pub fn open_device_with_fallback(device: &str) -> Result<RawFd, String> {
    open_device_rotating(device, 0)
}

pub(super) fn write_all_fd(fd: RawFd, data: &[u8]) -> Result<(), String> {
    let mut written = 0;
    while written < data.len() {
        let n = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr() as *const libc::c_void,
                data.len() - written,
            )
        };
        if n > 0 {
            written += n as usize;
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("SMD write error: {err}"));
        }
    }
    Ok(())
}

/// Wait up to `ms` for `fd` to become readable. `None` = poll unsupported.
pub(super) fn poll_readable(fd: RawFd, ms: i32) -> Option<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        return Some(rc > 0);
    }
}

/// What woke [`poll_readable_or_stop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadWake {
    /// `fd` has data (or an error / hang-up that `read` will report).
    Readable,
    /// The stop fd was signalled.
    Stop,
    /// The timeout passed (only with a finite `ms`).
    TimedOut,
}

/// Block until `fd` is readable or `stop_fd` is signalled, for at most `ms`
/// (`-1` = no limit). `None` = poll unsupported on this fd.
pub(super) fn poll_readable_or_stop(fd: RawFd, stop_fd: RawFd, ms: i32) -> Option<ReadWake> {
    let mut pfds = [
        libc::pollfd { fd, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: stop_fd, events: libc::POLLIN, revents: 0 },
    ];
    loop {
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, ms) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if rc == 0 {
            return Some(ReadWake::TimedOut);
        }
        if pfds[0].revents & libc::POLLNVAL != 0 {
            return None;
        }
        if pfds[1].revents != 0 {
            return Some(ReadWake::Stop);
        }
        return Some(ReadWake::Readable);
    }
}

/// An eventfd the port's owner signals to stop the reader thread. Shared by
/// both sides and closed when the last one drops it, so a late signal can
/// never be written to a recycled descriptor.
pub(super) struct StopFd(pub(super) RawFd);

impl StopFd {
    pub(super) fn new() -> Result<Self, String> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(format!("eventfd: {}", std::io::Error::last_os_error()));
        }
        Ok(StopFd(fd))
    }

    pub(super) fn signal(&self) {
        let one: u64 = 1;
        // SAFETY: `self.0` is an open eventfd for as long as `self` lives and
        // `one` is 8 readable bytes.
        let _ = unsafe { libc::write(self.0, (&raw const one).cast(), 8) };
    }
}

impl Drop for StopFd {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

pub(super) enum RxEvent {
    Bytes(Vec<u8>),
    Broken(String),
}

pub(super) struct WriteJob {
    data: Vec<u8>,
    pub(super) done: oneshot::Sender<Result<(), String>>,
}

pub(super) struct Port {
    writer: std::sync::mpsc::Sender<WriteJob>,
    pub(super) rx: mpsc::UnboundedReceiver<RxEvent>,
    stop: Arc<AtomicBool>,
    stop_fd: Arc<StopFd>,
}

impl Port {
    /// Takes ownership of `fd`. The reader thread owns a dup of it and is the
    /// only code that ever closes that dup, so no fd is closed underneath a
    /// blocked read; the writer thread owns `fd` itself.
    pub(super) fn start(fd: RawFd) -> Result<Port, String> {
        let read_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if read_fd < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("Failed to dup SMD fd: {err}"));
        }
        let stop_fd = match StopFd::new() {
            Ok(s) => Arc::new(s),
            Err(e) => {
                unsafe {
                    libc::close(read_fd);
                    libc::close(fd);
                }
                return Err(e);
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::unbounded_channel();
        let reader_stop = Arc::clone(&stop);
        let reader_stop_fd = Arc::clone(&stop_fd);
        let spawned = thread::Builder::new().name("smd-rx".into()).spawn(move || {
            let mut buf = [0u8; 4096];
            let mut use_poll = true;
            loop {
                if reader_stop.load(AtomicOrdering::Relaxed) {
                    break;
                }
                if use_poll {
                    // Sleeps until the modem sends something or the port is
                    // dropped: an idle AT channel costs no wakeups at all
                    // (this used to be a 250 ms poll, four wakeups a second
                    // for the daemon's whole life).
                    match poll_readable_or_stop(read_fd, reader_stop_fd.0, -1) {
                        Some(ReadWake::Readable) => {}
                        Some(ReadWake::Stop) => break,
                        Some(ReadWake::TimedOut) => continue,
                        None => use_poll = false,
                    }
                    if reader_stop.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                }
                let n = unsafe { libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n > 0 {
                    if tx.send(RxEvent::Bytes(buf[..n as usize].to_vec())).is_err() {
                        break;
                    }
                } else if n == 0 {
                    let _ = tx.send(RxEvent::Broken("EOF on SMD device".into()));
                    break;
                } else {
                    let err = std::io::Error::last_os_error();
                    match err.kind() {
                        std::io::ErrorKind::Interrupted => continue,
                        std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        _ => {
                            let _ = tx.send(RxEvent::Broken(format!("Read error: {err}")));
                            break;
                        }
                    }
                }
            }
            unsafe { libc::close(read_fd) };
        });
        if let Err(e) = spawned {
            unsafe {
                libc::close(read_fd);
                libc::close(fd);
            }
            return Err(format!("Failed to spawn smd-rx thread: {e}"));
        }

        let (wtx, wrx) = std::sync::mpsc::channel::<WriteJob>();
        let spawned = thread::Builder::new().name("smd-tx".into()).spawn(move || {
            while let Ok(job) = wrx.recv() {
                let _ = job.done.send(write_all_fd(fd, &job.data));
            }
            unsafe { libc::close(fd) };
        });
        if let Err(e) = spawned {
            // The reader sleeps in poll with no timeout: the flag alone
            // would never be seen. Wake it so it exits and closes its fd.
            stop.store(true, AtomicOrdering::Relaxed);
            stop_fd.signal();
            unsafe { libc::close(fd) };
            return Err(format!("Failed to spawn smd-tx thread: {e}"));
        }
        Ok(Port { writer: wtx, rx, stop, stop_fd })
    }

    /// Blocking write happens on the dedicated smd-tx thread, never on a
    /// tokio worker.
    pub(super) async fn write(&self, data: Vec<u8>) -> Result<(), String> {
        let (done, wait) = oneshot::channel();
        self.writer
            .send(WriteJob { data, done })
            .map_err(|_| "SMD write error: writer stopped".to_string())?;
        match tokio::time::timeout(WRITE_TIMEOUT, wait).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err("SMD write error: writer stopped".into()),
            Err(_) => Err("SMD write timed out".into()),
        }
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        // The reader wakes at once and closes its own fd.
        self.stop.store(true, AtomicOrdering::Relaxed);
        self.stop_fd.signal();
    }
}

