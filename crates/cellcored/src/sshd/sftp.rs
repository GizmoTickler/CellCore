//! SFTP version 3 (draft-ietf-secsh-filexfer-02), what `scp` and `sftp` use.
//! Runs as root like the shell the same key can open.

use std::{
    collections::HashMap,
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

/// Largest request accepted (OpenSSH uses the same limit).
pub(super) const MAX_PACKET: usize = 256 * 1024;
const MAX_READ: usize = 64 * 1024;
const MAX_HANDLES: usize = 64;
const DIR_BATCH: usize = 64;

const OK: u32 = 0;
const EOF: u32 = 1;
const NO_SUCH_FILE: u32 = 2;
const PERMISSION_DENIED: u32 = 3;
const FAILURE: u32 = 4;
const BAD_MESSAGE: u32 = 5;
const UNSUPPORTED: u32 = 8;

enum Handle {
    File(File, bool),
    Dir(PathBuf, fs::ReadDir, bool),
}

#[derive(Default)]
pub(super) struct Sftp {
    handles: HashMap<u32, Handle>,
    next: u32,
}

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn path(&mut self) -> Option<PathBuf> {
        let b = self.bytes()?;
        if b.contains(&0) {
            return None;
        }
        let p = Path::new(OsStr::from_bytes(b));
        // The session starts in the home directory.
        Some(if p.is_absolute() { p.to_path_buf() } else { Path::new("/root").join(p) })
    }
    fn attrs(&mut self) -> Option<Attrs> {
        let flags = self.u32()?;
        let mut a = Attrs::default();
        if flags & 1 != 0 {
            a.size = Some(self.u64()?);
        }
        if flags & 2 != 0 {
            a.owner = Some((self.u32()?, self.u32()?));
        }
        if flags & 4 != 0 {
            a.mode = Some(self.u32()? & 0o7777);
        }
        if flags & 8 != 0 {
            a.times = Some((self.u32()?, self.u32()?));
        }
        if flags & 0x8000_0000 != 0 {
            for _ in 0..self.u32()? {
                self.bytes()?;
                self.bytes()?;
            }
        }
        Some(a)
    }
}

#[derive(Default)]
struct Attrs {
    size: Option<u64>,
    owner: Option<(u32, u32)>,
    mode: Option<u32>,
    times: Option<(u32, u32)>,
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn put_attrs(out: &mut Vec<u8>, m: &fs::Metadata) {
    out.extend_from_slice(&0xfu32.to_be_bytes());
    out.extend_from_slice(&m.len().to_be_bytes());
    for v in [m.uid(), m.gid(), m.mode(), m.atime() as u32, m.mtime() as u32] {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// `ls -l` line, for clients that show it as is.
fn long_name(name: &OsStr, m: &fs::Metadata) -> String {
    let mode = m.mode();
    let kind = match mode & libc::S_IFMT {
        libc::S_IFDIR => 'd',
        libc::S_IFLNK => 'l',
        libc::S_IFCHR => 'c',
        libc::S_IFBLK => 'b',
        libc::S_IFIFO => 'p',
        libc::S_IFSOCK => 's',
        _ => '-',
    };
    let mut s = String::from(kind);
    for i in (0..9).rev() {
        s.push(if mode >> i & 1 == 1 { ['x', 'w', 'r'][i % 3] } else { '-' });
    }
    format!("{s} {:4} {:8} {:8} {:10} {} {}", m.nlink(), m.uid(), m.gid(), m.len(), m.mtime(), name.to_string_lossy())
}

fn code(e: &io::Error) -> u32 {
    match e.kind() {
        io::ErrorKind::NotFound => NO_SUCH_FILE,
        io::ErrorKind::PermissionDenied => PERMISSION_DENIED,
        io::ErrorKind::UnexpectedEof => EOF,
        _ => FAILURE,
    }
}

fn c_path(p: &Path) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn set_attrs(path: &Path, a: &Attrs) -> io::Result<()> {
    if let Some(n) = a.size {
        OpenOptions::new().write(true).open(path)?.set_len(n)?;
    }
    if let Some((u, g)) = a.owner {
        std::os::unix::fs::chown(path, Some(u), Some(g))?;
    }
    if let Some(m) = a.mode {
        fs::set_permissions(path, fs::Permissions::from_mode(m))?;
    }
    if let Some((at, mt)) = a.times {
        let t = [at, mt].map(|s| libc::timespec { tv_sec: s as _, tv_nsec: 0 });
        // SAFETY: a valid C string and two timespecs.
        if unsafe { libc::utimensat(libc::AT_FDCWD, c_path(path)?.as_ptr(), t.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Resolve `.` and `..` the way the kernel would, also when the last part
/// does not exist yet.
fn real_path(p: &Path) -> PathBuf {
    if let Ok(r) = fs::canonicalize(p) {
        return r;
    }
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(n) => out.push(n),
            _ => {}
        }
    }
    out
}

enum Answer {
    Status(u32),
    Handle(u32),
    Data(Vec<u8>),
    Names(Vec<(Vec<u8>, String, Option<fs::Metadata>)>),
    Attrs(fs::Metadata),
}

impl Sftp {
    fn add(&mut self, h: Handle) -> io::Result<Answer> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(io::Error::other("too many open files"));
        }
        self.next = self.next.wrapping_add(1);
        self.handles.insert(self.next, h);
        Ok(Answer::Handle(self.next))
    }

    fn handle(&mut self, r: &mut Rd) -> Option<Result<&mut Handle, u32>> {
        let id = u32::from_be_bytes(r.bytes()?.try_into().ok()?);
        Some(self.handles.get_mut(&id).ok_or(FAILURE))
    }

    fn file(&mut self, r: &mut Rd) -> Option<Result<(&File, bool), u32>> {
        Some(match self.handle(r)? {
            Ok(Handle::File(f, append)) => Ok((f, *append)),
            Ok(_) => Err(FAILURE),
            Err(e) => Err(e),
        })
    }

    /// `None`: the request makes no sense.
    fn run(&mut self, kind: u8, r: &mut Rd) -> Option<io::Result<Answer>> {
        let status = |x: io::Result<()>| Some(x.map(|()| Answer::Status(OK)));
        macro_rules! open {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(c) => return Some(Ok(Answer::Status(c))),
                }
            };
        }
        match kind {
            // OPEN
            3 => {
                let (path, flags, attrs) = (r.path()?, r.u32()?, r.attrs()?);
                let append = flags & 4 != 0;
                let mut o = OpenOptions::new();
                o.read(flags & 1 != 0).write(flags & 2 != 0 && !append).append(append);
                o.mode(attrs.mode.unwrap_or(0o666)).custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY);
                if flags & 8 != 0 {
                    o.truncate(flags & 0x10 != 0 && !append);
                    if flags & 0x20 != 0 { o.create_new(true) } else { o.create(true) };
                } else if flags & 0x10 != 0 {
                    o.truncate(true);
                }
                Some(o.open(&path).and_then(|f| {
                    // Reading a pipe or a device could block for good.
                    if f.metadata()?.is_file() { self.add(Handle::File(f, append)) } else { Err(io::Error::other("not a file")) }
                }))
            }
            // CLOSE
            4 => {
                let id = u32::from_be_bytes(r.bytes()?.try_into().ok()?);
                Some(Ok(Answer::Status(if self.handles.remove(&id).is_some() { OK } else { FAILURE })))
            }
            // READ
            5 => {
                let (f, _) = open!(self.file(r)?);
                let (off, len) = (r.u64()?, (r.u32()? as usize).min(MAX_READ));
                let mut buf = vec![0; len];
                Some(f.read_at(&mut buf, off).map(|n| {
                    if n == 0 && len > 0 {
                        return Answer::Status(EOF);
                    }
                    buf.truncate(n);
                    Answer::Data(buf)
                }))
            }
            // WRITE
            6 => {
                let (f, append) = open!(self.file(r)?);
                let (off, data) = (r.u64()?, r.bytes()?);
                status(if append { io::Write::write_all(&mut &*f, data) } else { f.write_all_at(data, off) })
            }
            // LSTAT, FSTAT, STAT
            7 => Some(fs::symlink_metadata(r.path()?).map(Answer::Attrs)),
            8 => Some(open!(self.file(r)?).0.metadata().map(Answer::Attrs)),
            17 => Some(fs::metadata(r.path()?).map(Answer::Attrs)),
            // SETSTAT, FSETSTAT
            9 => {
                let (p, a) = (r.path()?, r.attrs()?);
                status(set_attrs(&p, &a))
            }
            10 => {
                use std::os::fd::AsRawFd;
                let (f, _) = open!(self.file(r)?);
                let p = PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
                let a = r.attrs()?;
                status(set_attrs(&p, &a))
            }
            // OPENDIR, READDIR
            11 => {
                let p = r.path()?;
                Some(fs::read_dir(&p).and_then(|d| self.add(Handle::Dir(p, d, false))))
            }
            12 => {
                let h = open!(self.handle(r)?);
                let Handle::Dir(path, entries, dots) = h else { return Some(Ok(Answer::Status(FAILURE))) };
                let mut names: Vec<(Vec<u8>, PathBuf)> = Vec::new();
                if !*dots {
                    *dots = true;
                    names.push((b".".to_vec(), path.clone()));
                    names.push((b"..".to_vec(), path.join("..")));
                }
                names.extend(entries.by_ref().take(DIR_BATCH).flatten().map(|e| (e.file_name().as_bytes().to_vec(), e.path())));
                if names.is_empty() {
                    return Some(Ok(Answer::Status(EOF)));
                }
                Some(Ok(Answer::Names(
                    names
                        .into_iter()
                        .map(|(n, p)| {
                            let m = fs::symlink_metadata(p).ok();
                            let long = m.as_ref().map_or_else(String::new, |m| long_name(OsStr::from_bytes(&n), m));
                            (n, long, m)
                        })
                        .collect(),
                )))
            }
            // REMOVE, MKDIR, RMDIR
            13 => status(fs::remove_file(r.path()?)),
            14 => {
                use std::os::unix::fs::DirBuilderExt;
                let (p, a) = (r.path()?, r.attrs()?);
                status(fs::DirBuilder::new().mode(a.mode.unwrap_or(0o777)).create(p))
            }
            15 => status(fs::remove_dir(r.path()?)),
            // REALPATH, READLINK
            16 => Some(Ok(Answer::Names(vec![(real_path(&r.path()?).as_os_str().as_bytes().to_vec(), String::new(), None)]))),
            19 => Some(fs::read_link(r.path()?).map(|p| Answer::Names(vec![(p.as_os_str().as_bytes().to_vec(), String::new(), None)]))),
            // RENAME: version 3 never replaces a file.
            18 => {
                let (from, to) = (r.path()?, r.path()?);
                status(if fs::symlink_metadata(&to).is_ok() { Err(io::ErrorKind::AlreadyExists.into()) } else { crate::state::durable_rename(&from, &to) })
            }
            // SYMLINK, in the argument order OpenSSH made standard: target, link.
            20 => {
                let target = r.bytes()?;
                status(std::os::unix::fs::symlink(OsStr::from_bytes(target), r.path()?))
            }
            200 => match r.bytes()? {
                b"posix-rename@openssh.com" => {
                    let (from, to) = (r.path()?, r.path()?);
                    status(crate::state::durable_rename(&from, &to))
                }
                b"fsync@openssh.com" => status(open!(self.file(r)?).0.sync_all()),
                _ => Some(Ok(Answer::Status(UNSUPPORTED))),
            },
            _ => Some(Ok(Answer::Status(UNSUPPORTED))),
        }
    }

    /// One request without its length prefix; the answer with it. `None`
    /// ends the session.
    pub(super) fn answer(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        let mut r = Rd(req);
        let kind = r.take(1)?[0];
        let mut out = vec![0; 4];
        if kind == 1 {
            r.u32()?;
            out.push(2);
            out.extend_from_slice(&3u32.to_be_bytes());
            for ext in ["posix-rename@openssh.com", "fsync@openssh.com"] {
                put(&mut out, ext.as_bytes());
                put(&mut out, b"1");
            }
        } else {
            let id = r.u32()?.to_be_bytes();
            let (ans, msg) = match self.run(kind, &mut r) {
                Some(Ok(a)) => (a, String::new()),
                Some(Err(e)) => (Answer::Status(code(&e)), e.to_string()),
                None => (Answer::Status(BAD_MESSAGE), "bad message".into()),
            };
            let mut head = |t: u8| {
                out.push(t);
                out.extend_from_slice(&id);
            };
            match ans {
                Answer::Status(c) => {
                    head(101);
                    out.extend_from_slice(&c.to_be_bytes());
                    put(&mut out, msg.as_bytes());
                    put(&mut out, b"en");
                }
                Answer::Handle(h) => {
                    head(102);
                    put(&mut out, &h.to_be_bytes());
                }
                Answer::Data(d) => {
                    head(103);
                    put(&mut out, &d);
                }
                Answer::Names(v) => {
                    head(104);
                    out.extend_from_slice(&(v.len() as u32).to_be_bytes());
                    for (name, long, m) in v {
                        put(&mut out, &name);
                        put(&mut out, if long.is_empty() { &name } else { long.as_bytes() });
                        match m {
                            Some(m) => put_attrs(&mut out, &m),
                            None => out.extend_from_slice(&0u32.to_be_bytes()),
                        }
                    }
                }
                Answer::Attrs(m) => {
                    head(105);
                    put_attrs(&mut out, &m);
                }
            }
        }
        let n = (out.len() - 4) as u32;
        out[..4].copy_from_slice(&n.to_be_bytes());
        Some(out)
    }
}

/// Cut one request off the front of `buf`. `Err` when it can never fit.
pub(super) fn next_packet(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, ()> {
    let Some(len) = buf.first_chunk::<4>().map(|b| u32::from_be_bytes(*b) as usize) else { return Ok(None) };
    if len == 0 || len > MAX_PACKET {
        return Err(());
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let rest = buf.split_off(4 + len);
    let mut p = std::mem::replace(buf, rest);
    p.drain(..4);
    Ok(Some(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_requests_never_panic() {
        let mut s = Sftp::default();
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for round in 0..20_000u32 {
            let mut b = Vec::new();
            for _ in 0..(round % 40) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                b.push(if x & 3 == 0 { 0 } else { x as u8 });
            }
            // Only requests that cannot change anything on this machine.
            if b.first().is_some_and(|k| matches!(k, 5 | 7 | 8 | 12 | 16 | 17 | 19 | 21..=199 | 201..)) {
                let _ = s.answer(&b);
            }
            let _ = next_packet(&mut b.clone());
        }
        assert!(next_packet(&mut vec![0xff; 8]).is_err());
        assert!(next_packet(&mut vec![0, 0, 0, 0]).is_err());
        assert_eq!(next_packet(&mut vec![0, 0, 0, 2, 1]), Ok(None));
    }

    #[test]
    fn paths_resolve_without_existing() {
        assert_eq!(real_path(Path::new("/nope/a/../b/./c")), Path::new("/nope/b/c"));
        assert_eq!(real_path(Path::new("/../..")), Path::new("/"));
    }
}
