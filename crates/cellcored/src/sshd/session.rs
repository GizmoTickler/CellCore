//! One SSH connection: who may log in, and what runs in its channels.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf, Pty as Mode, Sig,
    server::{self, Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Session, VerifiedPublicKey},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, unix::AsyncFd},
    net::{TcpListener, TcpStream, unix::pipe},
    sync::mpsc,
};

use super::{
    keys::{self, Grant},
    sftp,
};

pub(super) const WINDOW: u32 = 512 * 1024;
/// Input waiting for a program beyond this closes the send window. The
/// library otherwise invites more data as soon as it arrives, and a copy to
/// slow flash would pile up in memory.
const BACKLOG_HIGH: usize = 256 * 1024;
/// Reopened by the few bytes a closed window still lets through.
const WINDOW_CLOSED: u32 = 2;
const MAX_CHANNELS: usize = 16;
const MAX_LISTENERS: usize = 8;
const CHUNK: usize = 32 * 1024;
const PATH_ENV: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Programs started by open sessions, for the hand-over when the daemon stops.
static LIVE: Mutex<Vec<Live>> = Mutex::new(Vec::new());
static NEXT_LIVE: AtomicU64 = AtomicU64::new(1);

struct Live {
    id: u64,
    pid: i32,
    /// The ends we read the program's output from.
    out: Vec<OwnedFd>,
    tty: bool,
}

struct LiveGuard(u64);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        LIVE.lock().unwrap_or_else(|e| e.into_inner()).retain(|l| l.id != self.0);
    }
}

fn register(pid: i32, out: Vec<OwnedFd>, tty: bool) -> LiveGuard {
    let id = NEXT_LIVE.fetch_add(1, Ordering::Relaxed);
    LIVE.lock().unwrap_or_else(|e| e.into_inner()).push(Live { id, pid, out, tty });
    LiveGuard(id)
}

/// Output of programs that are busy and must survive the daemon, such as an
/// upgrade started over SSH: without a reader they would die on their next
/// line. A shell waiting for input is told to hang up instead.
pub(super) fn take_running() -> Vec<OwnedFd> {
    let mut out = Vec::new();
    for l in std::mem::take(&mut *LIVE.lock().unwrap_or_else(|e| e.into_inner())) {
        // SAFETY: plain calls on a descriptor and a pid we own.
        let idle = l.tty && l.out.first().is_some_and(|f| unsafe { libc::tcgetpgrp(f.as_raw_fd()) } == l.pid);
        if idle {
            unsafe { libc::kill(-l.pid, libc::SIGHUP) };
        } else {
            out.extend(l.out);
        }
    }
    out
}

pub(super) fn open_programs() -> usize {
    LIVE.lock().unwrap_or_else(|e| e.into_inner()).len()
}

enum In {
    Data(Bytes),
    Eof,
}

/// Always takes what arrives: a waiting channel would hold up the whole
/// connection, its output included.
fn pump_in(mut rd: ChannelReadHalf, backlog: Arc<AtomicUsize>) -> mpsc::UnboundedReceiver<In> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let m = tokio::select! {
                m = rd.wait() => m,
                () = tx.closed() => {
                    // Nobody wants it any more; keep the connection moving.
                    while rd.wait().await.is_some_and(|m| !matches!(m, ChannelMsg::Close)) {}
                    return;
                }
            };
            let r = match m {
                Some(ChannelMsg::Data { data }) => {
                    backlog.fetch_add(data.len(), Ordering::Relaxed);
                    let n = data.len();
                    let r = tx.send(In::Data(data));
                    if r.is_err() {
                        backlog.fetch_sub(n, Ordering::Relaxed);
                    }
                    r
                }
                Some(ChannelMsg::Eof) => tx.send(In::Eof),
                Some(ChannelMsg::Close) | None => return,
                Some(_) => Ok(()),
            };
            if r.is_err() {
                continue;
            }
        }
    });
    rx
}

/// Input for one program, counted until it is used.
struct Input {
    rx: mpsc::UnboundedReceiver<In>,
    backlog: Arc<AtomicUsize>,
    held: usize,
}

impl Input {
    async fn next(&mut self) -> Option<In> {
        self.backlog.fetch_sub(std::mem::take(&mut self.held), Ordering::Relaxed);
        let m = self.rx.recv().await;
        if let Some(In::Data(d)) = &m {
            self.held = d.len();
        }
        m
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        self.rx.close();
        while let Ok(m) = self.rx.try_recv() {
            if let In::Data(d) = m {
                self.held += d.len();
            }
        }
        self.backlog.fetch_sub(self.held, Ordering::Relaxed);
    }
}

struct Pty {
    master: Arc<AsyncFd<OwnedFd>>,
    slave: OwnedFd,
    name: String,
    term: String,
}

fn winsize(cols: u32, rows: u32) -> libc::winsize {
    let c = |v: u32| v.min(u16::MAX.into()) as u16;
    libc::winsize { ws_row: c(rows), ws_col: c(cols), ws_xpixel: 0, ws_ypixel: 0 }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor we own.
    unsafe {
        let f = libc::fcntl(fd, libc::F_GETFL);
        if f < 0 || libc::fcntl(fd, libc::F_SETFL, f | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Wake up when `fd` can be read or written.
fn watch(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: an `OwnedFd` stays open for as long as the result owns it.
    unsafe { AsyncFd::register(fd) }.map_err(Into::into)
}

fn open_pty(term: &str, cols: u32, rows: u32, modes: &[(Mode, u32)]) -> io::Result<Pty> {
    let (mut m, mut s) = (-1, -1);
    let ws = winsize(cols, rows);
    // SAFETY: openpty fills two descriptors, owned from here on.
    let (master, slave) = unsafe {
        if libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null_mut::<libc::termios>().cast_const().cast_mut(), std::ptr::from_ref(&ws).cast_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
    };
    for fd in [m, s] {
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    // SAFETY: termios is plain data filled by tcgetattr.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(s, &mut t) == 0 {
            t.c_iflag |= libc::IUTF8;
            for (mode, v) in modes {
                let cc = |i: usize, t: &mut libc::termios| t.c_cc[i] = *v as libc::cc_t;
                match mode {
                    Mode::VERASE => cc(libc::VERASE, &mut t),
                    Mode::VINTR => cc(libc::VINTR, &mut t),
                    Mode::VEOF => cc(libc::VEOF, &mut t),
                    Mode::VKILL => cc(libc::VKILL, &mut t),
                    Mode::VSUSP => cc(libc::VSUSP, &mut t),
                    Mode::ECHO if *v == 0 => t.c_lflag &= !libc::ECHO,
                    Mode::ICANON if *v == 0 => t.c_lflag &= !libc::ICANON,
                    _ => {}
                }
            }
            libc::tcsetattr(s, libc::TCSANOW, &t);
        }
    }
    let name = std::fs::read_link(format!("/proc/self/fd/{s}")).map(|p| p.display().to_string()).unwrap_or_default();
    set_nonblocking(m)?;
    let term = if !term.is_empty() && term.len() < 64 && term.bytes().all(|b| b.is_ascii_graphic()) { term } else { "vt100" };
    Ok(Pty { master: Arc::new(watch(master)?), slave, name, term: term.into() })
}

async fn fd_write(fd: &AsyncFd<OwnedFd>, mut b: &[u8]) -> io::Result<()> {
    while !b.is_empty() {
        let mut g = fd.writable().await?;
        // SAFETY: writes from a live slice.
        match g.try_io(|f| match unsafe { libc::write(f.as_raw_fd(), b.as_ptr().cast(), b.len()) } {
            n if n < 0 => Err(io::Error::last_os_error()),
            n => Ok(n as usize),
        }) {
            Ok(n) => b = &b[n?..],
            Err(_) => continue,
        }
    }
    Ok(())
}

async fn fd_read(fd: &AsyncFd<OwnedFd>, b: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut g = fd.readable().await?;
        // SAFETY: reads into a live slice.
        if let Ok(r) = g.try_io(|f| match unsafe { libc::read(f.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) } {
            n if n < 0 => Err(io::Error::last_os_error()),
            n => Ok(n as usize),
        }) {
            return r;
        }
    }
}

pub(super) struct Chan {
    channel: Option<Channel<Msg>>,
    pty: Option<Pty>,
    env: Vec<(String, String)>,
    /// Set once something runs: its process group and terminal.
    pid: Option<i32>,
    tty: Option<Arc<AsyncFd<OwnedFd>>>,
}

pub(super) struct Conn {
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub authed: Arc<AtomicBool>,
    pub log: Arc<dyn Fn(String) + Send + Sync>,
    pub grant: Option<Grant>,
    pub chans: HashMap<ChannelId, Chan>,
    pub listeners: HashMap<u32, tokio::task::AbortHandle>,
    pub forwards: Arc<AtomicUsize>,
    pub backlog: Arc<AtomicUsize>,
}

impl Conn {
    pub fn new(peer: SocketAddr, local: SocketAddr, authed: Arc<AtomicBool>, log: Arc<dyn Fn(String) + Send + Sync>) -> Self {
        Self {
            peer,
            local,
            authed,
            log,
            grant: None,
            chans: HashMap::new(),
            listeners: HashMap::new(),
            forwards: Arc::default(),
            backlog: Arc::default(),
        }
    }

    fn lookup(user: &str, key: &russh::keys::PublicKey) -> Option<Grant> {
        (user == "root")
            .then(|| keys::load_authorized().0.into_iter().find(|e| e.key.key_data() == key.key_data()))
            .flatten()
            .map(|e| e.grant)
    }

    fn environment(&self, c: &Chan) -> Vec<(String, String)> {
        let ip = |a: IpAddr| a.to_canonical().to_string();
        let (p, l) = (self.peer, self.local);
        let mut env: Vec<(String, String)> = c.env.clone();
        let mut set = |k: &str, v: String| env.push((k.into(), v));
        set("USER", "root".into());
        set("LOGNAME", "root".into());
        set("HOME", "/root".into());
        set("SHELL", "/bin/sh".into());
        set("PATH", PATH_ENV.into());
        set("SSH_CLIENT", format!("{} {} {}", ip(p.ip()), p.port(), l.port()));
        set("SSH_CONNECTION", format!("{} {} {} {}", ip(p.ip()), p.port(), ip(l.ip()), l.port()));
        if let Some(t) = &c.pty {
            set("TERM", t.term.clone());
            set("SSH_TTY", t.name.clone());
        }
        env
    }

    /// Run `cmd`, or a login shell, in a channel.
    fn start(&mut self, id: ChannelId, cmd: Option<Vec<u8>>, session: &mut Session) -> Result<(), russh::Error> {
        let forced = self.grant.as_ref().and_then(|g| g.command.clone());
        let env = match self.chans.get(&id) {
            Some(c) if c.pid.is_none() && c.channel.is_some() => self.environment(c),
            _ => return session.channel_failure(id),
        };
        let backlog = Arc::clone(&self.backlog);
        let Some(chan) = self.chans.get_mut(&id) else { return session.channel_failure(id) };
        let pty = chan.pty.take();
        let mut c = tokio::process::Command::new("/bin/sh");
        c.env_clear().envs(env).current_dir(if std::path::Path::new("/root").is_dir() { "/root" } else { "/" });
        match (&forced, &cmd) {
            (Some(f), _) => {
                c.arg("-c").arg(f);
                if let Some(o) = &cmd {
                    c.env("SSH_ORIGINAL_COMMAND", std::ffi::OsStr::new(&*String::from_utf8_lossy(o)));
                }
            }
            (None, Some(cmd)) => {
                use std::os::unix::ffi::OsStrExt;
                c.arg("-c").arg(std::ffi::OsStr::from_bytes(cmd));
            }
            (None, None) => {
                c.arg0("-sh");
            }
        }
        let spawned = if let Some(p) = pty { spawn_tty(&mut c, p) } else { spawn_pipes(&mut c) };
        drop(c);
        let (child, io) = match spawned {
            Ok(v) => v,
            Err(e) => {
                (self.log)(format!("ssh: could not start a program for {}: {e}", self.peer.ip().to_canonical()));
                return session.channel_failure(id);
            }
        };
        let pid = child.id().map_or(0, |p| p as i32);
        chan.pid = Some(pid);
        if let Io::Tty(m) = &io {
            chan.tty = Some(Arc::clone(m));
        }
        let Some(channel) = chan.channel.take() else { return session.channel_failure(id) };
        session.channel_success(id)?;
        let (rd, wr) = channel.split();
        let input = Input { rx: pump_in(rd, Arc::clone(&backlog)), backlog, held: 0 };
        tokio::spawn(run_program(child, pid, io, input, wr));
        Ok(())
    }
}

enum Io {
    Tty(Arc<AsyncFd<OwnedFd>>),
    Pipes { stdin: pipe::Sender, stdout: OwnedFd, stderr: OwnedFd },
}

type Started = (tokio::process::Child, Io);

fn detach(c: &mut tokio::process::Command, tty: bool) {
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        c.pre_exec(move || {
            if libc::setsid() < 0 || (tty && libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0) {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn spawn_tty(c: &mut tokio::process::Command, p: Pty) -> io::Result<Started> {
    detach(c, true);
    c.stdin(Stdio::from(p.slave.try_clone()?)).stdout(Stdio::from(p.slave.try_clone()?)).stderr(Stdio::from(p.slave));
    Ok((c.spawn()?, Io::Tty(p.master)))
}

fn new_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    // SAFETY: pipe2 fills two descriptors, owned from here on.
    unsafe {
        if libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

fn spawn_pipes(c: &mut tokio::process::Command) -> io::Result<Started> {
    detach(c, false);
    let (ir, iw) = new_pipe()?;
    let (or, ow) = new_pipe()?;
    let (er, ew) = new_pipe()?;
    for f in [&iw, &or, &er] {
        set_nonblocking(f.as_raw_fd())?;
    }
    c.stdin(Stdio::from(ir)).stdout(Stdio::from(ow)).stderr(Stdio::from(ew));
    let child = c.spawn()?;
    Ok((child, Io::Pipes { stdin: pipe::Sender::from_owned_fd(iw)?, stdout: or, stderr: er }))
}

/// Copy a program's output until it ends or the client is gone.
async fn copy_out(fd: AsyncFd<OwnedFd>, wr: &ChannelWriteHalf<Msg>, ext: Option<u32>, seen: &AtomicU64) {
    let mut b = vec![0u8; CHUNK];
    while let Ok(n @ 1..) = fd_read(&fd, &mut b).await {
        seen.fetch_add(1, Ordering::Relaxed);
        let d = Bytes::copy_from_slice(&b[..n]);
        let r = match ext {
            None => wr.data_bytes(d).await,
            Some(e) => wr.extended_data_bytes(e, d).await,
        };
        if r.is_err() {
            return;
        }
    }
}

async fn run_program(mut child: tokio::process::Child, pid: i32, io: Io, mut input: Input, wr: ChannelWriteHalf<Msg>) {
    let dup = |f: &OwnedFd| f.try_clone().ok();
    let seen = AtomicU64::new(0);
    let (reads, live, mut stdin, tty) = match io {
        Io::Tty(m) => {
            let live = register(pid, dup(m.get_ref()).into_iter().collect(), true);
            let rd = dup(m.get_ref()).and_then(|f| watch(f).ok());
            (vec![(rd, None)], live, None, Some(m))
        }
        Io::Pipes { stdin, stdout, stderr } => {
            let live = register(pid, [dup(&stdout), dup(&stderr)].into_iter().flatten().collect(), false);
            (vec![(watch(stdout).ok(), None), (watch(stderr).ok(), Some(1))], live, Some(stdin), None)
        }
    };
    let feed = async {
        while let Some(m) = input.next().await {
            match (m, &tty, &mut stdin) {
                (In::Data(d), Some(t), _) => {
                    let _ = fd_write(t, &d).await;
                }
                (In::Data(d), None, Some(s)) => {
                    if s.write_all(&d).await.is_err() {
                        stdin = None;
                    }
                }
                (In::Data(_), None, None) => {}
                (In::Eof, Some(t), _) => {
                    let _ = fd_write(t, &[4]).await;
                }
                (In::Eof, None, _) => stdin = None,
            }
        }
    };
    let mut reads = reads.into_iter();
    let (first, second) = (reads.next(), reads.next());
    let out = async {
        let one = |r: Option<(Option<AsyncFd<OwnedFd>>, Option<u32>)>| {
            let (wr, seen) = (&wr, &seen);
            async move {
                if let Some((Some(fd), ext)) = r {
                    copy_out(fd, wr, ext, seen).await;
                }
            }
        };
        tokio::join!(one(first), one(second));
    };
    // A program left in the background can keep the output open for good.
    let quiet = async |seen: &AtomicU64| {
        let (mut last, mut calm) = (seen.load(Ordering::Relaxed), 0);
        while calm < 8 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let now = seen.load(Ordering::Relaxed);
            calm = if now == last { calm + 1 } else { 0 };
            last = now;
        }
    };
    let exit = child.wait();
    tokio::pin!(feed, out, exit);
    let (mut read, mut status) = (false, None);
    let gone = loop {
        if read && status.is_some() {
            break false;
        }
        tokio::select! {
            // Input ends for good only when the client closes the channel.
            () = &mut feed => break true,
            () = &mut out, if !read => read = true,
            s = &mut exit, if status.is_none() => status = Some(s),
            () = quiet(&seen), if status.is_some() => break false,
        }
    };
    drop(live);
    if gone {
        if tty.is_some() {
            // SAFETY: the session leader we started, not reaped yet.
            unsafe { libc::kill(-pid, libc::SIGHUP) };
        }
        return;
    }
    use std::os::unix::process::ExitStatusExt;
    let code = match status {
        Some(Ok(s)) => s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)),
        _ => 255,
    };
    let _ = wr.exit_status(code as u32).await;
    let _ = wr.eof().await;
    let _ = wr.close().await;
}

async fn run_sftp(mut input: Input, wr: ChannelWriteHalf<Msg>) {
    let mut s = sftp::Sftp::default();
    let mut buf = Vec::new();
    'all: while let Some(In::Data(d)) = input.next().await {
        buf.extend_from_slice(&d);
        loop {
            let req = match sftp::next_packet(&mut buf) {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(()) => break 'all,
            };
            let done = tokio::task::spawn_blocking(move || {
                let a = s.answer(&req);
                (s, a)
            })
            .await;
            let Ok((back, answer)) = done else { return };
            s = back;
            let Some(a) = answer else { break 'all };
            if wr.data_bytes(a).await.is_err() {
                return;
            }
        }
    }
    let _ = wr.exit_status(0).await;
    let _ = wr.eof().await;
    let _ = wr.close().await;
}

struct Count(Arc<AtomicUsize>);

impl Count {
    fn take(c: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        if c.fetch_add(1, Ordering::Relaxed) >= max {
            c.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self(Arc::clone(c)))
    }
}

impl Drop for Count {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Copy between a TCP connection and a channel, each side closing on its own.
async fn relay(tcp: TcpStream, channel: Channel<Msg>, backlog: Arc<AtomicUsize>, _slot: Count) {
    let _ = tcp.set_nodelay(true);
    let (rd, wr) = channel.split();
    let mut input = Input { rx: pump_in(rd, Arc::clone(&backlog)), backlog, held: 0 };
    let (mut tr, mut tw) = tcp.into_split();
    let up = async {
        while let Some(m) = input.next().await {
            match m {
                In::Data(d) => {
                    if tw.write_all(&d).await.is_err() {
                        return true;
                    }
                }
                In::Eof => {
                    let _ = tw.shutdown().await;
                }
            }
        }
        true
    };
    let down = async {
        let mut b = vec![0u8; CHUNK];
        while let Ok(n @ 1..) = tr.read(&mut b).await {
            if wr.data_bytes(Bytes::copy_from_slice(&b[..n])).await.is_err() {
                return;
            }
        }
        let _ = wr.eof().await;
    };
    tokio::pin!(up, down);
    let mut done = false;
    loop {
        tokio::select! {
            _ = &mut up => break,
            () = &mut down, if !done => done = true,
        }
    }
    let _ = wr.close().await;
}

impl server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_publickey_offered(&mut self, user: &str, o: PublicKeyOffer<'_>) -> Result<Auth, Self::Error> {
        Ok(if Self::lookup(user, o.public_key).is_some() { Auth::Accept } else { Auth::reject() })
    }

    async fn auth_publickey(&mut self, user: &str, k: VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        let Some(g) = Self::lookup(user, k.public_key) else { return Ok(Auth::reject()) };
        let what = if g.command.is_some() { " (one command only)" } else { "" };
        (self.log)(format!(
            "ssh: login from {} with key {}{what}",
            self.peer.ip().to_canonical(),
            k.public_key.fingerprint(russh::keys::HashAlg::Sha256)
        ));
        self.grant = Some(g);
        if !self.authed.swap(true, Ordering::AcqRel) {
            super::LOGINS.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Auth::Accept)
    }

    async fn channel_open_session(&mut self, c: Channel<Msg>, r: ChannelOpenHandle, _: &mut Session) -> Result<(), Self::Error> {
        if self.chans.len() >= MAX_CHANNELS {
            r.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.chans.insert(c.id(), Chan { channel: Some(c), pty: None, env: Vec::new(), pid: None, tty: None });
        r.accept().await;
        Ok(())
    }

    async fn channel_close(&mut self, id: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        self.chans.remove(&id);
        Ok(())
    }

    fn adjust_window(&mut self, _: ChannelId, _: u32) -> u32 {
        if self.backlog.load(Ordering::Relaxed) > BACKLOG_HIGH { WINDOW_CLOSED } else { WINDOW }
    }

    async fn env_request(&mut self, id: ChannelId, k: &str, v: &str, s: &mut Session) -> Result<(), Self::Error> {
        match self.chans.get_mut(&id) {
            Some(c) if (k == "LANG" || k.starts_with("LC_")) && c.env.len() < 16 && k.len() + v.len() < 256 && !v.contains('\0') => {
                c.env.push((k.into(), v.into()));
                s.channel_success(id)
            }
            _ => s.channel_failure(id),
        }
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        modes: &[(Mode, u32)],
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        let allowed = self.grant.as_ref().is_some_and(|g| g.pty);
        if let Some(c) = self.chans.get_mut(&id).filter(|c| allowed && c.pty.is_none() && c.pid.is_none()) {
            match open_pty(term, cols, rows, modes) {
                Ok(p) => {
                    c.pty = Some(p);
                    return s.channel_success(id);
                }
                Err(e) => (self.log)(format!("ssh: no terminal: {e}")),
            }
        }
        s.channel_failure(id)
    }

    async fn window_change_request(&mut self, id: ChannelId, cols: u32, rows: u32, _: u32, _: u32, _: &mut Session) -> Result<(), Self::Error> {
        if let Some(c) = self.chans.get(&id)
            && let Some(m) = c.tty.as_ref().or(c.pty.as_ref().map(|p| &p.master))
        {
            // SAFETY: TIOCSWINSZ reads one winsize.
            unsafe { libc::ioctl(m.as_raw_fd(), libc::TIOCSWINSZ as _, &winsize(cols, rows)) };
        }
        Ok(())
    }

    async fn shell_request(&mut self, id: ChannelId, s: &mut Session) -> Result<(), Self::Error> {
        self.start(id, None, s)
    }

    async fn exec_request(&mut self, id: ChannelId, cmd: &[u8], s: &mut Session) -> Result<(), Self::Error> {
        if cmd.contains(&0) || cmd.len() > 64 * 1024 {
            return s.channel_failure(id);
        }
        self.start(id, Some(cmd.to_vec()), s)
    }

    async fn subsystem_request(&mut self, id: ChannelId, name: &str, s: &mut Session) -> Result<(), Self::Error> {
        if self.grant.as_ref().is_some_and(|g| g.command.is_some()) {
            return self.start(id, Some(name.as_bytes().to_vec()), s);
        }
        let backlog = Arc::clone(&self.backlog);
        match self.chans.get_mut(&id).filter(|c| name == "sftp" && c.pid.is_none()).and_then(|c| {
            c.pid = Some(0);
            c.channel.take()
        }) {
            Some(ch) => {
                s.channel_success(id)?;
                let (rd, wr) = ch.split();
                tokio::spawn(run_sftp(Input { rx: pump_in(rd, Arc::clone(&backlog)), backlog, held: 0 }, wr));
                Ok(())
            }
            None => s.channel_failure(id),
        }
    }

    async fn signal(&mut self, id: ChannelId, sig: Sig, _: &mut Session) -> Result<(), Self::Error> {
        let n = match sig {
            Sig::INT => libc::SIGINT,
            Sig::TERM => libc::SIGTERM,
            Sig::HUP => libc::SIGHUP,
            Sig::QUIT => libc::SIGQUIT,
            Sig::KILL => libc::SIGKILL,
            Sig::USR1 => libc::SIGUSR1,
            Sig::ALRM => libc::SIGALRM,
            _ => return Ok(()),
        };
        let free = self.grant.as_ref().is_some_and(|g| g.command.is_none());
        // Only while it is registered: afterwards the number may be another's.
        if let Some(pid) = self.chans.get(&id).and_then(|c| c.pid).filter(|p| free && *p > 1)
            && LIVE.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|l| l.pid == pid)
        {
            // SAFETY: the process group of a program this session started.
            unsafe { libc::kill(-pid, n) };
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        c: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        r: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        let ok = self.grant.as_ref().is_some_and(|g| g.may_open(host, port));
        let (Ok(p), true) = (u16::try_from(port), ok) else {
            r.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
            return Ok(());
        };
        let Some(slot) = Count::take(&self.forwards, 128) else {
            r.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };
        let (host, backlog) = (host.trim_matches(['[', ']']).to_string(), Arc::clone(&self.backlog));
        // Connecting can take seconds and must not hold up the connection.
        tokio::spawn(async move {
            match tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host.as_str(), p))).await {
                Ok(Ok(tcp)) => {
                    r.accept().await;
                    relay(tcp, c, backlog, slot).await;
                }
                _ => r.reject(ChannelOpenFailure::ConnectFailed).await,
            }
        });
        Ok(())
    }

    /// `-R`: reachable from the gateway itself only, as with `dropbear`.
    async fn tcpip_forward(&mut self, address: &str, port: &mut u32, s: &mut Session) -> Result<bool, Self::Error> {
        let ok = self.grant.as_ref().is_some_and(|g| g.may_listen(*port));
        let (Ok(p), true, true) = (u16::try_from(*port), ok, self.listeners.len() < MAX_LISTENERS) else { return Ok(false) };
        let Ok(l) = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, p)).await else { return Ok(false) };
        let Ok(bound) = l.local_addr() else { return Ok(false) };
        *port = bound.port().into();
        let (h, address, n) = (s.handle(), address.to_string(), *port);
        let (forwards, backlog) = (Arc::clone(&self.forwards), Arc::clone(&self.backlog));
        let task = tokio::spawn(async move {
            while let Ok((tcp, from)) = l.accept().await {
                let Some(slot) = Count::take(&forwards, 128) else { continue };
                let (h, address, backlog) = (h.clone(), address.clone(), Arc::clone(&backlog));
                tokio::spawn(async move {
                    if let Ok(c) = h.channel_open_forwarded_tcpip(address, n, from.ip().to_string(), from.port().into()).await {
                        relay(tcp, c, backlog, slot).await;
                    }
                });
            }
        });
        self.listeners.insert(n, task.abort_handle());
        Ok(true)
    }

    async fn cancel_tcpip_forward(&mut self, _: &str, port: u32, _: &mut Session) -> Result<bool, Self::Error> {
        Ok(self.listeners.remove(&port).map(|t| t.abort()).is_some())
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        for t in self.listeners.values() {
            t.abort();
        }
    }
}
