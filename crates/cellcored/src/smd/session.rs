use std::{
    os::fd::RawFd,
    time::{Duration, Instant},
};

use super::{
    AtResponse, DRAIN_MAX, DRAIN_QUIET, STALE_TTL,
    client::sanitize_at_command,
    framer::{Framer, make_response},
    transport::{open_device_fd, poll_readable, write_all_fd},
};

/// One fd, no threads: used by `r10-modem-ctl`/`cellctl` only when the
/// daemon is not running (see `cli::DirectGuard`).
pub struct DirectSession {
    fd: RawFd,
    framer: Framer,
}

impl DirectSession {
    pub fn open(device: &str) -> Result<Self, String> {
        Ok(Self::from_fd(open_device_fd(device)?))
    }

    pub fn from_fd(fd: RawFd) -> Self {
        Self {
            fd,
            framer: Framer::default(),
        }
    }

    fn read_some(&mut self, wait: Duration) -> Result<Option<Vec<u8>>, String> {
        let ms = wait.as_millis().min(i32::MAX as u128) as i32;
        if poll_readable(self.fd, ms) == Some(false) {
            return Ok(None);
        }
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n > 0 {
            Ok(Some(buf[..n as usize].to_vec()))
        } else if n == 0 {
            Err("EOF on SMD device".into())
        } else {
            let err = std::io::Error::last_os_error();
            if matches!(err.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) {
                Ok(None)
            } else {
                Err(format!("Read error: {err}"))
            }
        }
    }

    pub fn exec(&mut self, command: &str, timeout: Duration) -> Result<AtResponse, String> {
        let command = sanitize_at_command(command)?;
        self.framer.prune_stale(Instant::now());
        while let Some(b) = self.read_some(Duration::ZERO)? {
            let _ = self.framer.feed(&b);
        }
        self.framer.clear_partial();
        let started = Instant::now();
        self.framer.begin(&command);
        write_all_fd(self.fd, format!("{command}\r\n").as_bytes())?;
        let deadline = started + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if let Some(b) = self.read_some((deadline - now).min(Duration::from_millis(250)))?
                && let Some((ok, raw)) = self.framer.feed(&b)
            {
                return Ok(make_response(&command, ok, raw, started));
            }
        }
        self.framer.abandon(Instant::now() + STALE_TTL);
        let hard = Instant::now() + DRAIN_MAX;
        while self.framer.stale_count() > 0 && Instant::now() < hard {
            match self.read_some(DRAIN_QUIET)? {
                Some(b) => {
                    let _ = self.framer.feed(&b);
                }
                None => break,
            }
        }
        Err(format!("Direct SMD AT timed out ({command})"))
    }
}

impl Drop for DirectSession {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

