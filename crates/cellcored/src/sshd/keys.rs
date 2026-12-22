//! Host key and `authorized_keys`, in the formats `dropbear` uses, so both
//! servers accept the same people and look the same to them.
//!
//! Everything here fails closed: a line that is not fully understood is not
//! a key, and is reported so that `dropbear` keeps the job instead.

use std::{fs, path::Path};

use russh::keys::{Algorithm, PrivateKey, PublicKey, parse_public_key_base64, ssh_key::private::Ed25519Keypair};

pub(super) const HOST_KEY: &str = "/etc/dropbear/dropbear_ed25519_host_key";
const MAX_FILE: u64 = 256 * 1024;

/// What a key may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Grant {
    pub command: Option<String>,
    pub pty: bool,
    pub forwarding: bool,
    /// `-L` targets, when limited.
    pub permit_open: Option<Vec<(String, u32)>>,
    /// `-R` ports, when limited.
    pub permit_listen: Option<Vec<u32>>,
}

impl Default for Grant {
    fn default() -> Self {
        Self { command: None, pty: true, forwarding: true, permit_open: None, permit_listen: None }
    }
}

impl Grant {
    pub fn may_open(&self, host: &str, port: u32) -> bool {
        self.forwarding
            && self
                .permit_open
                .as_ref()
                .is_none_or(|l| l.iter().any(|(h, p)| h.eq_ignore_ascii_case(host) && (*p == port || *p == 0)))
    }

    pub fn may_listen(&self, port: u32) -> bool {
        self.forwarding && self.permit_listen.as_ref().is_none_or(|l| l.contains(&port))
    }
}

#[derive(Debug, Clone)]
pub(super) struct Entry {
    pub key: PublicKey,
    pub grant: Grant,
}

type Options = Vec<(String, Option<String>)>;

/// Split `opt,opt="a b",...` off the front of a line.
fn split_options(line: &str) -> Option<(Options, &str)> {
    let mut opts = Vec::new();
    let b = line.as_bytes();
    let mut i = 0;
    loop {
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'-') {
            i += 1;
        }
        if i == start {
            return None;
        }
        let name = line[start..i].to_ascii_lowercase();
        let mut value = None;
        if b.get(i) == Some(&b'=') {
            if b.get(i + 1) != Some(&b'"') {
                return None;
            }
            i += 2;
            let mut v = Vec::new();
            loop {
                match b.get(i)? {
                    b'\\' if b.get(i + 1) == Some(&b'"') => {
                        v.push(b'"');
                        i += 2;
                    }
                    b'"' => break,
                    c => {
                        v.push(*c);
                        i += 1;
                    }
                }
            }
            i += 1;
            value = Some(String::from_utf8(v).ok()?);
        }
        opts.push((name, value));
        match b.get(i)? {
            b',' => i += 1,
            b' ' | b'\t' => return Some((opts, line[i..].trim_start())),
            _ => return None,
        }
    }
}

fn host_port(v: &str) -> Option<(String, u32)> {
    let (h, p) = v.rsplit_once(':')?;
    let port = if p == "*" { 0 } else { p.parse::<u16>().ok().filter(|p| *p > 0)?.into() };
    let host = h.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then(|| (host.to_string(), port))
}

fn grant_from(opts: Options) -> Result<Grant, String> {
    let mut g = Grant::default();
    // `restrict` first, whatever its position: the others then allow again.
    if opts.iter().any(|(n, _)| n == "restrict") {
        g.pty = false;
        g.forwarding = false;
    }
    for (name, value) in opts {
        match (name.as_str(), value) {
            ("restrict" | "no-x11-forwarding" | "no-agent-forwarding" | "no-user-rc", None) => {}
            ("no-pty", None) => g.pty = false,
            ("pty", None) => g.pty = true,
            ("no-port-forwarding", None) => g.forwarding = false,
            ("port-forwarding", None) => g.forwarding = true,
            ("command", Some(c)) if g.command.is_none() => g.command = Some(c),
            ("permitopen", Some(v)) => {
                g.permit_open.get_or_insert_default().push(host_port(&v).ok_or(format!("permitopen={v:?}"))?);
            }
            ("permitlisten", Some(v)) => {
                let port = v.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()).ok_or(format!("permitlisten={v:?}"))?;
                g.permit_listen.get_or_insert_default().push(port.into());
            }
            (n, _) => return Err(format!("option {n}")),
        }
    }
    Ok(g)
}

fn parse_line(line: &str) -> Result<Option<Entry>, String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let is_type = |t: &str| t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-");
    let first = line.split_whitespace().next().unwrap_or("");
    let (opts, rest) = if is_type(first) { (Vec::new(), line) } else { split_options(line).ok_or("unreadable options")? };
    let mut parts = rest.split_whitespace();
    let (kind, data) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if kind != "ssh-ed25519" {
        return Err(format!("key type {kind}"));
    }
    let key = parse_public_key_base64(data).map_err(|_| "unreadable key".to_string())?;
    if key.algorithm() != Algorithm::Ed25519 {
        return Err("key does not match its type".into());
    }
    Ok(Some(Entry { key, grant: grant_from(opts)? }))
}

/// All keys, and what was not understood.
pub(super) fn parse_authorized(text: &str) -> (Vec<Entry>, Vec<String>) {
    let (mut keys, mut bad) = (Vec::new(), Vec::new());
    for (n, l) in text.lines().enumerate() {
        match parse_line(l) {
            Ok(Some(e)) => keys.push(e),
            Ok(None) => {}
            Err(e) => bad.push(format!("line {}: {e}", n + 1)),
        }
    }
    (keys, bad)
}

pub(super) fn load_authorized() -> (Vec<Entry>, Vec<String>) {
    use std::io::Read;
    let path = crate::paths::p(crate::admin::access::active_auth_keys_path());
    let mut raw = Vec::new();
    match fs::File::open(&path).and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut raw)) {
        Ok(n) if n as u64 <= MAX_FILE => {}
        Ok(_) => return (Vec::new(), vec!["authorized_keys is too large".into()]),
        Err(_) => return (Vec::new(), Vec::new()),
    }
    match std::str::from_utf8(&raw) {
        Ok(t) => parse_authorized(t),
        Err(_) => (Vec::new(), vec!["authorized_keys is not text".into()]),
    }
}

/// `string "ssh-ed25519"`, `string <32 bytes secret><32 bytes public>`
fn parse_dropbear_ed25519(b: &[u8]) -> Option<PrivateKey> {
    let rest = b.strip_prefix(b"\0\0\0\x0bssh-ed25519\0\0\0\x40")?;
    let raw: &[u8; 64] = rest.try_into().ok()?;
    let pair = Ed25519Keypair::from_seed(raw[..32].try_into().ok()?);
    (pair.public.0 == raw[32..]).then(|| PrivateKey::from(pair))
}

/// The gateway's own key. Only ever created where there is none at all.
pub(super) fn load_host_key() -> Result<PrivateKey, String> {
    let path = crate::paths::p(HOST_KEY);
    match fs::read(&path) {
        Ok(b) => parse_dropbear_ed25519(&b).ok_or_else(|| format!("{HOST_KEY} is not readable as an ed25519 key")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).map_err(|e| format!("no random numbers: {e}"))?;
            let pair = Ed25519Keypair::from_seed(&seed);
            let mut out = b"\0\0\0\x0bssh-ed25519\0\0\0\x40".to_vec();
            out.extend_from_slice(&seed);
            out.extend_from_slice(&pair.public.0);
            if let Some(d) = Path::new(&path).parent() {
                fs::create_dir_all(d).map_err(|e| format!("{HOST_KEY}: {e}"))?;
            }
            crate::state::atomic_write(Path::new(&path), &out, 0o600)?;
            Ok(PrivateKey::from(pair))
        }
        Err(e) => Err(format!("{HOST_KEY}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIPOHVE8j7BrDMLvyHwrKu7UA/YscGD3iaVio4TYN8jsR";

    fn one(line: &str) -> Result<Grant, String> {
        parse_line(line).map(|e| e.expect("a key").grant)
    }

    #[test]
    fn key_restrictions_are_kept() {
        assert_eq!(one(&format!("ssh-ed25519 {K} me@host")).unwrap(), Grant::default());
        let g = one(&format!("command=\"/usr/sbin/r10-modem-ctl\",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 {K}")).unwrap();
        assert_eq!(g.command.as_deref(), Some("/usr/sbin/r10-modem-ctl"));
        assert!(!g.pty && !g.forwarding && !g.may_open("127.0.0.1", 80) && !g.may_listen(8080));
        let g = one(&format!("restrict,pty,command=\"echo \\\"a, b\\\"\" ssh-ed25519 {K}")).unwrap();
        assert_eq!((g.command.as_deref(), g.pty, g.forwarding), (Some("echo \"a, b\""), true, false));
        let g = one(&format!("permitopen=\"10.0.0.1:80\",permitopen=\"[::1]:*\",permitlisten=\"8080\" ssh-ed25519 {K}")).unwrap();
        assert!(g.may_open("10.0.0.1", 80) && g.may_open("::1", 9) && !g.may_open("10.0.0.1", 81) && !g.may_open("10.0.0.2", 80));
        assert!(g.may_listen(8080) && !g.may_listen(8081));
    }

    #[test]
    fn what_is_not_understood_is_no_key() {
        for line in [
            format!("from=\"10.0.0.0/8\" ssh-ed25519 {K}"),
            format!("command=/bin/x ssh-ed25519 {K}"),
            format!("command=\"/bin/x ssh-ed25519 {K}"),
            format!("command=\"a\",command=\"b\" ssh-ed25519 {K}"),
            format!("no-pty=\"yes\" ssh-ed25519 {K}"),
            format!("permitopen=\"nohost\" ssh-ed25519 {K}"),
            format!("no-pty,, ssh-ed25519 {K}"),
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB".into(),
            "ssh-ed25519 AAAA".into(),
            format!("ssh-rsa {K}"),
        ] {
            assert!(parse_line(&line).is_err(), "{line}");
        }
        let (keys, bad) = parse_authorized(&format!("# c\n\nssh-ed25519 {K}\nfoo bar\n"));
        assert_eq!((keys.len(), bad.len()), (1, 1));
        assert!(bad[0].starts_with("line 4"));
    }

    #[test]
    fn the_host_key_is_shared_with_dropbear_and_survives() {
        let sbx = crate::paths::TestSandbox::new("ssh_hostkey");
        let made = load_host_key().unwrap();
        let file = sbx.root.join(HOST_KEY.trim_start_matches('/'));
        assert_eq!(fs::read(&file).unwrap().len(), 83);
        assert_eq!(load_host_key().unwrap().public_key(), made.public_key());
        // Damaged: never replaced by a new identity.
        let mut b = fs::read(&file).unwrap();
        b[80] ^= 1;
        fs::write(&file, &b).unwrap();
        assert!(load_host_key().is_err());
        assert_eq!(fs::read(&file).unwrap(), b);
    }
}
