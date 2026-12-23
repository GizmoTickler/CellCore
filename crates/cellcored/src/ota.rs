//! OTA update check / install for the CellCore package.
//!
//! * Check downloads the CellCore feed index and its detached usign
//!   signature and verifies them in the daemon against a key pinned in this
//!   binary. Nothing else in `/etc/opkg/keys` is trusted for OTA.
//! * An upgrade always re-downloads and re-verifies, and takes the package
//!   file name and SHA-256 from those exact verified bytes. No stored
//!   verdict and no opkg list file is involved.
//! * Versions are ordered exactly like opkg (epoch, upstream, revision with
//!   dpkg-style `~`/digit/alpha rules).
//! * Install runs detached from the daemon (new session, own log) because
//!   the package's postinst restarts cellcored. Progress is kept in files
//!   under /tmp so it is still readable after the restart. Downgrades are
//!   refused unless explicitly forced. The new version must pass a health
//!   gate before the rescue package is replaced; otherwise the previous
//!   version is restored and health-checked in turn.

use std::{
    cmp::Ordering,
    fs,
    path::Path,
    process::Stdio,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    admin::exec::{ExecOpts, KIB, run as exec_run},
    auth::now_secs,
    state::atomic_write_tmpfs,
    proc_exec::run_cmd,
};

pub const FEED_NAME: &str = "CellCore-repo";
pub const OPKG_CONF: &str = "/etc/opkg.conf";
/// opkg also parses every `*.conf` here, even with `-f` (unless
/// `OPKG_CONF_DIR` points elsewhere): customfeeds/distfeeds and arch.conf.
pub const OPKG_CONF_DIR: &str = "/etc/opkg";
pub const CUSTOM_FEEDS: &str = "/etc/opkg/customfeeds.conf";
pub const FEED_CONF_TMP: &str = "/tmp/cellcore/opkg-feed.conf";
pub const CHECK_STATE_PATH: &str = "/tmp/cellcore/ota-check.json";
pub const UPGRADE_STATUS_PATH: &str = "/tmp/cellcore/ota-upgrade.json";
pub const UPGRADE_LOG_PATH: &str = "/tmp/cellcore/ota-upgrade.log";
/// `flock`ed for the whole of a self-upgrade (see [`UpgradeLock`]).
pub const UPGRADE_LOCK_PATH: &str = "/tmp/cellcore/ota.lock";
pub const EXTRA_USIGN_PUB_PATH: &str = "/etc/cellcore/usign.pub";
pub const CELLCORE_FEED_CONF: &str = "/etc/cellcore/feed.conf";
pub const DEFAULT_FEED_URL: &str = "https://raw.githubusercontent.com/GizmoTickler/CellCore/main/feed";
#[allow(dead_code)]
pub const RESCUE_BUNDLE_PATH: &str = "/etc/cellcore-rescue/cellcore-bundle.tar.gz";
pub const RESCUE_VERSION_PATH: &str = "/etc/cellcore-rescue/cellcore.version";
#[cfg(test)]
pub const RESCUE_IPK_PATH: &str = "/etc/cellcore-rescue/cellcore.ipk";
/// Lists directory of the feed-only opkg config. Private to the daemon: the
/// system `opkg update` writes to its own directory and cannot touch it.
pub const OTA_LISTS_DIR: &str = "/tmp/cellcore/opkg-lists";
const FEED_FETCH_TIMEOUT: Duration = Duration::from_secs(70);
/// The index lists a handful of packages; anything near this is not ours.
const MAX_INDEX_BYTES: usize = 1024 * KIB;
const MAX_SIG_BYTES: usize = 4 * KIB;
const LOG_TAIL_LINES: usize = 40;

// ---------------------------------------------------------------------------
// opkg version ordering
// ---------------------------------------------------------------------------

fn order(c: u8) -> i32 {
    match c {
        b'~' => -1,
        0 => 0,
        c if c.is_ascii_digit() => 0,
        c if c.is_ascii_alphabetic() => c as i32,
        c => c as i32 + 256,
    }
}

/// dpkg/opkg `verrevcmp`.
fn verrevcmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let at = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        while (at(a, i) != 0 && !at(a, i).is_ascii_digit()) || (at(b, j) != 0 && !at(b, j).is_ascii_digit()) {
            let (ac, bc) = (order(at(a, i)), order(at(b, j)));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while at(a, i) == b'0' {
            i += 1;
        }
        while at(b, j) == b'0' {
            j += 1;
        }
        let mut first_diff = Ordering::Equal;
        while at(a, i).is_ascii_digit() && at(b, j).is_ascii_digit() {
            if first_diff == Ordering::Equal {
                first_diff = at(a, i).cmp(&at(b, j));
            }
            i += 1;
            j += 1;
        }
        if at(a, i).is_ascii_digit() {
            return Ordering::Greater;
        }
        if at(b, j).is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}

fn split_version(v: &str) -> (u64, &str, &str) {
    let v = v.trim();
    let (epoch, rest) = match v.split_once(':') {
        Some((e, r)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
        _ => (0, v),
    };
    match rest.rsplit_once('-') {
        Some((up, rev)) => (epoch, up, rev),
        None => (epoch, rest, ""),
    }
}

/// opkg `pkg_compare_versions`: epoch, then upstream, then revision.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = split_version(a);
    let (eb, ub, rb) = split_version(b);
    ea.cmp(&eb).then_with(|| verrevcmp(ua, ub)).then_with(|| verrevcmp(ra, rb))
}

/// The version the daemon reports for a package version: epoch and package
/// revision removed (`2.1.1-1` -> `2.1.1`).
pub fn upstream_version(v: &str) -> &str {
    split_version(v).1
}

/// Does a running daemon reporting `running` satisfy `expected`? `expected`
/// may be a package version (`2.1.1-1`) or a bare daemon version (`2.1.1`).
pub fn run_version_matches(expected: &str, running: &str) -> bool {
    let (expected, running) = (expected.trim(), running.trim());
    !expected.is_empty()
        && !running.is_empty()
        && (compare_versions(expected, running) == Ordering::Equal
            || compare_versions(upstream_version(expected), running) == Ordering::Equal)
}

// ---------------------------------------------------------------------------
// Pinned feed signing key (usign / Ed25519)
// ---------------------------------------------------------------------------

/// usign key id of the CellCore feed key (`feed/usign.pub`).
pub const FEED_KEY_ID: &str = "14647e6bee9674ba";
/// The CellCore feed public key in usign form: base64 of `"Ed"`, the 8-byte
/// key id and the 32-byte Ed25519 key. The OTA path trusts this key only,
/// whatever else is in `/etc/opkg/keys`.
pub const FEED_PUBKEY_B64: &str = "RWQUZH5r7pZ0ulLC3JfaotxtUoYnUmTrN5IzN8RmZXI1xGURn1z+EKfl";

const USIGN_PUBKEY_LEN: usize = 2 + 8 + 32;
const USIGN_SIG_LEN: usize = 2 + 8 + 64;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Strict standard-alphabet base64 (padding optional, no whitespace).
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = B64_ALPHABET.iter().position(|&x| x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Leftover bits must be zero padding, and one leftover char is never valid.
    (bits < 6 && acc == 0).then_some(out)
}

/// Decode a usign key or signature file: optional `untrusted comment:` line,
/// then one base64 line starting with the algorithm tag `Ed`.
fn decode_usign_blob(text: &str, want_len: usize, what: &str) -> Result<Vec<u8>, String> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .ok_or_else(|| format!("{what} is empty"))?;
    let raw = b64_decode(line).ok_or_else(|| format!("{what} is not valid base64"))?;
    if raw.len() != want_len || &raw[..2] != b"Ed" {
        return Err(format!("{what} is not a usign Ed25519 blob"));
    }
    Ok(raw)
}

/// Verify a detached usign signature over `message` with `pubkey_b64`.
/// Checks the key id in the signature against the key, then the Ed25519
/// signature over the exact message bytes. Returns the key id (hex).
pub fn verify_usign(message: &[u8], sig_text: &str, pubkey_b64: &str) -> Result<String, String> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let key = decode_usign_blob(pubkey_b64, USIGN_PUBKEY_LEN, "feed public key")?;
    let sig = decode_usign_blob(sig_text, USIGN_SIG_LEN, "feed signature")?;
    let key_id = hex::encode(&key[2..10]);
    let sig_id = hex::encode(&sig[2..10]);
    if key_id != sig_id {
        return Err(format!(
            "Feed index is signed by key {sig_id}, not by the pinned CellCore key {key_id}"
        ));
    }
    let key_bytes: [u8; 32] = key[10..].try_into().map_err(|_| "feed public key has the wrong length".to_string())?;
    let sig_bytes: [u8; 64] = sig[10..].try_into().map_err(|_| "feed signature has the wrong length".to_string())?;
    let vk = VerifyingKey::from_bytes(&key_bytes).map_err(|_| "feed public key is not a valid Ed25519 key".to_string())?;
    vk.verify_strict(message, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| "Feed index signature does not verify against the pinned CellCore key".to_string())?;
    Ok(key_id)
}

/// Verify a detached usign signature against the compiled-in pinned key, or
/// (when explicitly provisioned by root) `/etc/cellcore/usign.pub`.
pub fn verify_usign_trusted(message: &[u8], sig_text: &str) -> Result<String, String> {
    match verify_usign(message, sig_text, FEED_PUBKEY_B64) {
        Ok(id) => Ok(id),
        Err(pinned_err) => {
            let extra_path = crate::paths::p(EXTRA_USIGN_PUB_PATH);
            if let Ok(extra_pub) = fs::read_to_string(&extra_path)
                && let Ok(id) = verify_usign(message, sig_text, &extra_pub)
            {
                return Ok(id);
            }
            Err(pinned_err)
        }
    }
}

// ---------------------------------------------------------------------------
// Feed-only opkg config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedConf {
    pub conf: String,
    pub lists_dir: String,
    pub feed_line: String,
    pub feed_url: String,
    pub check_signature: bool,
}

fn feed_src_line<'a>(text: &'a str, feed: &str) -> Option<&'a str> {
    text.lines().map(str::trim).find(|l| {
        let mut it = l.split_whitespace();
        matches!(it.next(), Some("src") | Some("src/gz")) && it.next() == Some(feed) && it.next().is_some()
    })
}

fn is_loopback_or_rfc1918_host(authority: &str) -> bool {
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((bracketed, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() && !after.starts_with(':') {
            return false;
        }
        bracketed
    } else {
        authority.split_once(':').map_or(authority, |(h, _)| h)
    };
    if host.eq_ignore_ascii_case("localhost") || host == "::1" {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return ip.is_loopback() || ip.is_private();
    }
    false
}

/// Validate an opkg feed URL: requires `https://`, allowing `http://` ONLY for
/// loopback (`localhost`/`127.0.0.1`/`[::1]`) or RFC1918 private LAN mirrors.
pub fn validate_feed_url(url: &str) -> Result<(), String> {
    if url.is_empty() || url.len() > 512 {
        return Err("URL must be non-empty and at most 512 characters".into());
    }
    if url
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'"' | b'\'' | b'`'))
    {
        return Err("URL must not contain spaces, quotes, or control characters".into());
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(format!("Invalid https:// feed URL host: {url}"));
        }
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if is_loopback_or_rfc1918_host(authority) {
            return Ok(());
        }
        return Err(format!(
            "Plain http:// feed URLs are only allowed for loopback or RFC1918 local mirrors (got {url})"
        ));
    }
    Err(format!("Feed URL must use https:// (or http:// for loopback/RFC1918 local mirror; got {url})"))
}

/// Base settings (`dest`, `option`, `arch`) from opkg.conf plus only the
/// CellCore feed's `src` line (read from customfeeds.conf, or opkg.conf as a
/// fallback) — never a hard-coded URL. Always enforces `option
/// check_signature`, and always uses the daemon's private lists directory so
/// a system `opkg update` can never change what the OTA path reads.
pub fn build_feed_conf(opkg_conf: &str, custom_feeds: &str, feed: &str) -> Result<FeedConf, String> {
    let mut out = Vec::new();
    let lists_dir = crate::paths::p(OTA_LISTS_DIR);
    let mut has_check_signature = false;
    for line in opkg_conf.lines().map(str::trim) {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("dest") | Some("arch") => out.push(line.to_string()),
            Some("option") => {
                if it.clone().next() == Some("check_signature") {
                    let arg = it.nth(1);
                    if matches!(arg, Some("0") | Some("false") | Some("no")) {
                        // Never honour disabled signature checking for OTA.
                        continue;
                    }
                    has_check_signature = true;
                }
                out.push(line.to_string());
            }
            // The system lists directory is deliberately not inherited.
            _ => {}
        }
    }
    let feed_line = feed_src_line(custom_feeds, feed)
        .or_else(|| feed_src_line(opkg_conf, feed))
        .ok_or_else(|| format!("Feed {feed} is not configured in {CUSTOM_FEEDS}"))?
        .to_string();
    let feed_url = feed_line
        .split_whitespace()
        .nth(2)
        .ok_or_else(|| format!("Feed {feed} has no URL"))?
        .to_string();
    validate_feed_url(&feed_url).map_err(|e| format!("Feed {feed}: {e}"))?;
    if !has_check_signature {
        out.push("option check_signature".to_string());
    }
    out.push(format!("lists_dir ext {lists_dir}"));
    out.push(feed_line.clone());
    Ok(FeedConf {
        conf: format!("{}\n", out.join("\n")),
        lists_dir,
        feed_line,
        feed_url,
        check_signature: true,
    })
}

/// `arch` lines from every `*.conf` in `dir`, in the order opkg reads them
/// (glob order). The OTA install runs with an empty `OPKG_CONF_DIR` so that
/// opkg does not also load the system feeds; arch.conf (`arch all`, ...)
/// lives in that directory, so its arch lines are carried over here.
fn conf_dir_arch_lines(dir: &Path) -> String {
    let mut files: Vec<_> = fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "conf") && p.is_file())
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let mut out = String::new();
    for f in files {
        for line in fs::read_to_string(&f).unwrap_or_default().lines().map(str::trim) {
            if line.split_whitespace().next() == Some("arch") {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out
}

fn load_cellcore_feed_url() -> Result<String, String> {
    let conf_path = crate::paths::p(CELLCORE_FEED_CONF);
    if let Ok(text) = fs::read_to_string(&conf_path) {
        if let Some(line) = feed_src_line(&text, FEED_NAME)
            && let Some(url) = line.split_whitespace().nth(2)
        {
            validate_feed_url(url)?;
            return Ok(url.to_string());
        }
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let candidate = line
                .strip_prefix("FEED_URL=")
                .or_else(|| line.strip_prefix("feed_url="))
                .unwrap_or(line)
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if !candidate.is_empty() {
                validate_feed_url(candidate)?;
                return Ok(candidate.to_string());
            }
        }
    }
    validate_feed_url(DEFAULT_FEED_URL)?;
    Ok(DEFAULT_FEED_URL.to_string())
}

fn load_feed_conf() -> Result<FeedConf, String> {
    let opkg_path = crate::paths::p(OPKG_CONF);
    let mut base = match fs::read_to_string(&opkg_path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Standalone / Yocto system without opkg: use /etc/cellcore/feed.conf or default feed URL.
            let feed_url = load_cellcore_feed_url()?;
            let lists_dir = crate::paths::p(OTA_LISTS_DIR);
            return Ok(FeedConf {
                conf: String::new(),
                lists_dir,
                feed_line: format!("src/gz {FEED_NAME} {feed_url}"),
                feed_url,
                check_signature: true,
            });
        }
        Err(e) => return Err(format!("read {OPKG_CONF}: {e}")),
    };
    if !base.ends_with('\n') {
        base.push('\n');
    }
    base.push_str(&conf_dir_arch_lines(Path::new(&crate::paths::p(OPKG_CONF_DIR))));
    let custom = fs::read_to_string(crate::paths::p(CUSTOM_FEEDS)).unwrap_or_default();
    let fc = build_feed_conf(&base, &custom, FEED_NAME)?;
    let _ = fs::create_dir_all(&fc.lists_dir);
    atomic_write_tmpfs(Path::new(&crate::paths::p(FEED_CONF_TMP)), fc.conf.as_bytes(), 0o600)?;
    Ok(fc)
}

// ---------------------------------------------------------------------------
// Verified feed index
// ---------------------------------------------------------------------------

/// The CellCore feed index after its signature was verified against the
/// pinned key. Everything an upgrade installs is derived from `text`, the
/// exact bytes the signature covers; nothing is re-read from disk or opkg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIndex {
    pub text: String,
    pub sha256: String,
    pub key_id: String,
    pub feed_url: String,
}

/// Verify `index` against `sig_text` with the pinned key.
pub fn verify_index(index: &[u8], sig_text: &str, feed_url: &str) -> Result<VerifiedIndex, String> {
    let key_id = verify_usign(index, sig_text, FEED_PUBKEY_B64)?;
    let text = std::str::from_utf8(index)
        .map_err(|_| "Feed index is not valid UTF-8".to_string())?
        .to_string();
    Ok(VerifiedIndex {
        text,
        sha256: hex::encode(Sha256::digest(index)),
        key_id,
        feed_url: feed_url.to_string(),
    })
}

/// Download `url` into memory, at most `max` bytes. curl first, then
/// uclient-fetch and wget (the same order the installer uses); a later tool
/// is tried only when the earlier one is not installed.
async fn fetch_bytes(url: &str, max: usize) -> Result<Vec<u8>, String> {
    let max_s = max.to_string();
    let attempts: [(&str, Vec<&str>); 3] = [
        (
            "curl",
            vec![
                "-fsSL",
                "--proto",
                "=https,http",
                "--proto-redir",
                "=https",
                "--connect-timeout",
                "20",
                "--max-time",
                "60",
                "--max-filesize",
                &max_s,
                url,
            ],
        ),
        ("uclient-fetch", vec!["-T", "30", "-q", "-O", "-", url]),
        ("wget", vec!["-T", "30", "-q", "-O", "-", url]),
    ];
    let mut missing = Vec::new();
    for (prog, args) in attempts {
        // One byte over the cap is captured so an oversized body is detected.
        let out = match exec_run(prog, &args, ExecOpts::new(FEED_FETCH_TIMEOUT.as_secs(), max + 1)).await {
            Ok(out) => out,
            Err(_) => {
                missing.push(prog);
                continue;
            }
        };
        if !out.ok() {
            return Err(out.err_summary(prog));
        }
        if out.truncated || out.stdout.len() > max {
            return Err(format!("response is larger than {max} bytes"));
        }
        if out.stdout.is_empty() {
            return Err("response is empty".into());
        }
        return Ok(out.stdout);
    }
    Err(format!("no HTTP downloader available (tried {})", missing.join(", ")))
}

/// Does this opkg config make opkg verify feed signatures? The last
/// `option check_signature` line wins, as in opkg.
pub fn opkg_enforces_signatures(conf: &str) -> bool {
    let mut enabled = false;
    for line in conf.lines().map(str::trim) {
        let mut it = line.split_whitespace();
        if it.next() == Some("option") && it.next() == Some("check_signature") {
            enabled = !matches!(it.next(), Some("0") | Some("false") | Some("no"));
        }
    }
    enabled
}

/// `conf` with signature checking switched on: every `option check_signature`
/// line is dropped and a single enabling one is appended. Other lines are
/// kept as they are.
pub fn with_signature_checking(conf: &str) -> String {
    let mut out: Vec<&str> = conf
        .lines()
        .filter(|line| {
            let mut it = line.split_whitespace();
            !(it.next() == Some("option") && it.next() == Some("check_signature"))
        })
        .collect();
    out.push("option check_signature");
    let mut text = out.join("\n");
    text.push('\n');
    text
}

/// Boot repair: make `/etc/opkg.conf` verify feed signatures when it does
/// not. Devices installed before `install.sh` enforced the option would
/// otherwise run every `opkg update` unverified. Returns whether the file was
/// changed; a system without an opkg.conf is left alone.
pub fn ensure_opkg_signature_checking() -> Result<bool, String> {
    let path = crate::paths::p(OPKG_CONF);
    let conf = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("read {OPKG_CONF}: {e}")),
    };
    if opkg_enforces_signatures(&conf) {
        return Ok(false);
    }
    crate::state::atomic_write(Path::new(&path), with_signature_checking(&conf).as_bytes(), 0o644)
        .map_err(|e| format!("write {OPKG_CONF}: {e}"))?;
    Ok(true)
}

/// Names of the feeds configured in an opkg config text, in order.
fn feed_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            match (it.next(), it.next(), it.next()) {
                (Some("src") | Some("src/gz"), Some(name), Some(_)) => Some(name.to_string()),
                _ => None,
            }
        })
        .collect()
}

/// Feeds other than the CellCore one that opkg is configured with
/// (`/etc/opkg.conf` and every `/etc/opkg/*.conf`). With signature checking
/// on, opkg skips any of them that has no valid `Packages.sig` or whose key
/// is not in `/etc/opkg/keys`.
pub fn other_configured_feeds() -> Vec<String> {
    let mut files = vec![std::path::PathBuf::from(crate::paths::p(OPKG_CONF))];
    if let Ok(dir) = fs::read_dir(crate::paths::p("/etc/opkg")) {
        let mut extra: Vec<_> = dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "conf"))
            .collect();
        extra.sort();
        files.extend(extra);
    }
    let mut names: Vec<String> = Vec::new();
    for f in files {
        for n in feed_names(&fs::read_to_string(f).unwrap_or_default()) {
            if n != FEED_NAME && !names.contains(&n) {
                names.push(n);
            }
        }
    }
    names
}

/// URL of the CellCore feed as configured in opkg (validated).
pub fn feed_url_from_conf(opkg_conf: &str, custom_feeds: &str) -> Result<String, String> {
    build_feed_conf(opkg_conf, custom_feeds, FEED_NAME).map(|fc| fc.feed_url)
}

/// Download the CellCore index and its detached signature and verify them
/// against the pinned key. Fails closed on any error.
pub async fn fetch_verified_index() -> Result<VerifiedIndex, String> {
    let fc = load_feed_conf()?;
    fetch_verified_index_at(&fc.feed_url).await
}

/// [`fetch_verified_index`] for an already validated feed URL.
pub async fn fetch_verified_index_at(feed_url: &str) -> Result<VerifiedIndex, String> {
    let base = feed_url.trim_end_matches('/');
    let index = fetch_bytes(&format!("{base}/Packages"), MAX_INDEX_BYTES)
        .await
        .map_err(|e| format!("Feed index download failed: {e}"))?;
    let sig = fetch_bytes(&format!("{base}/Packages.sig"), MAX_SIG_BYTES)
        .await
        .map_err(|e| format!("Feed signature download failed: {e}"))?;
    verify_index(&index, &String::from_utf8_lossy(&sig), base)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPkgMeta {
    pub package: String,
    pub version: String,
    pub filename: String,
    pub sha256: String,
}

fn is_safe_ipk_filename(name: &str) -> bool {
    !name.is_empty()
        && name.ends_with(".ipk")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'~'))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Every version of `pkg` listed in a `Packages` index.
pub fn index_versions(stanzas: &str, pkg: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur_pkg = "";
    for raw in stanzas.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            cur_pkg = "";
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            match k.trim() {
                "Package" => cur_pkg = v.trim(),
                "Version" if cur_pkg == pkg && !v.trim().is_empty() => out.push(v.trim().to_string()),
                _ => {}
            }
        }
    }
    out
}

/// Parse a `Packages` index (the verified CellCore feed) and extract the exact
/// `.ipk` `Filename` and `SHA256sum` for `(pkg, target_version)`. Fails closed
/// if missing or malformed.
pub fn parse_pkg_metadata(stanzas: &str, pkg: &str, target_version: &str) -> Result<VerifiedPkgMeta, String> {
    let mut cur_pkg = String::new();
    let mut cur_ver = String::new();
    let mut cur_file = String::new();
    let mut cur_sha = String::new();

    let flush = |cur_pkg: &str, cur_ver: &str, cur_file: &str, cur_sha: &str| -> Result<Option<VerifiedPkgMeta>, String> {
        if cur_pkg == pkg && !cur_ver.is_empty() && compare_versions(cur_ver, target_version) == Ordering::Equal {
            // Skip installed-status stanzas which carry no Filename/SHA256sum.
            if cur_file.is_empty() && cur_sha.is_empty() {
                return Ok(None);
            }
            if !is_safe_ipk_filename(cur_file) {
                return Err(format!("Unsafe or missing Filename for {pkg} {target_version}: {cur_file:?}"));
            }
            if !is_valid_sha256_hex(cur_sha) {
                return Err(format!("Invalid or missing SHA256sum for {pkg} {target_version}"));
            }
            return Ok(Some(VerifiedPkgMeta {
                package: cur_pkg.to_string(),
                version: cur_ver.to_string(),
                filename: cur_file.to_string(),
                sha256: cur_sha.to_ascii_lowercase(),
            }));
        }
        Ok(None)
    };

    for raw in stanzas.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            if let Some(meta) = flush(&cur_pkg, &cur_ver, &cur_file, &cur_sha)? {
                return Ok(meta);
            }
            cur_pkg.clear();
            cur_ver.clear();
            cur_file.clear();
            cur_sha.clear();
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k.trim() {
                "Package" => cur_pkg = val.to_string(),
                "Version" => cur_ver = val.to_string(),
                "Filename" => cur_file = val.to_string(),
                "SHA256sum" => cur_sha = val.to_string(),
                _ => {}
            }
        }
    }
    if let Some(meta) = flush(&cur_pkg, &cur_ver, &cur_file, &cur_sha)? {
        return Ok(meta);
    }
    Err(format!(
        "Verified feed metadata (Filename + SHA256sum) not found for {pkg} {target_version}"
    ))
}

/// A hex digest written for the audit log: the full value in groups of
/// eight separated by `:`. The audit scrubber replaces any unbroken run of 24
/// or more token characters, which would turn a bare digest into
/// `<redacted>`.
pub fn audit_hash(hex_digest: &str) -> String {
    hex_digest
        .as_bytes()
        .chunks(8)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(":")
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OtaState {
    UpToDate,
    UpdateAvailable,
    FeedOlder,
    Unknown,
}

pub fn classify(installed: Option<&str>, available: Option<&str>) -> OtaState {
    match (installed, available) {
        (Some(i), Some(a)) => match compare_versions(a, i) {
            Ordering::Greater => OtaState::UpdateAvailable,
            Ordering::Equal => OtaState::UpToDate,
            Ordering::Less => OtaState::FeedOlder,
        },
        _ => OtaState::Unknown,
    }
}

/// Versions of `pkg` in `opkg list`/`list-installed` output (`name - ver[ - desc]`).
pub fn parse_opkg_versions(out: &str, pkg: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let mut parts = l.splitn(3, " - ");
            (parts.next()?.trim() == pkg).then(|| parts.next().map(|v| v.trim().to_string()))?
        })
        .filter(|v| !v.is_empty())
        .collect()
}

pub fn newest(versions: &[String]) -> Option<String> {
    versions.iter().max_by(|a, b| compare_versions(a, b)).cloned()
}

/// Pick the version to install from the versions a verified index offers.
///
/// * Upgrade (no `allow_downgrade`): only the newest version in the index,
///   and only when it is strictly newer than the installed one. A requested
///   version must be that newest one.
/// * Downgrade (`allow_downgrade`, which the HTTP API grants only after the
///   typed DOWNGRADE confirmation): any version the verified index lists
///   that is older than the installed one. The signed feed keeps the
///   previous release (N-1) beside the current one, so a rollback can name
///   it. Without a requested version the newest offered version is used, as
///   before. The installed version itself is never reinstalled.
pub fn decide_upgrade(installed: Option<&str>, offered: &[String], requested: Option<&str>, allow_downgrade: bool) -> Result<String, String> {
    let installed = installed.ok_or("Installed version is unknown; refusing to upgrade")?;
    let available = newest(offered).ok_or("The signed feed does not offer this package")?;
    if allow_downgrade
        && let Some(req) = requested
        && compare_versions(req, available.as_str()) != Ordering::Equal
    {
        let Some(found) = offered.iter().find(|v| compare_versions(v, req) == Ordering::Equal) else {
            return Err(format!("Requested {req} but the signed feed offers only {}; check again", offered.join(", ")));
        };
        return match compare_versions(found, installed) {
            Ordering::Less => Ok(found.clone()),
            Ordering::Equal => Err(format!("Refusing to install {found}: it is already installed")),
            Ordering::Greater => Err(format!(
                "Refusing to install {found} as a downgrade: it is newer than the installed {installed}, and only the newest version ({available}) can be installed as an upgrade"
            )),
        };
    }
    if let Some(req) = requested
        && compare_versions(req, &available) != Ordering::Equal
    {
        return Err(format!("Requested {req} but the signed feed offers {available}; check again"));
    }
    match compare_versions(&available, installed) {
        Ordering::Greater => Ok(available),
        Ordering::Equal => Err(format!("Refusing to install {available}: it is already installed")),
        Ordering::Less if allow_downgrade => Ok(available),
        Ordering::Less => Err(format!(
            "Refusing to install {available}: it is not newer than the installed {installed} (a downgrade must be requested explicitly)"
        )),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct CheckRecord {
    pub checked_at: u64,
    pub ok: bool,
    pub signature_verified: Option<bool>,
    pub error: Option<String>,
    /// Package the check was made for.
    pub package: Option<String>,
    /// Newest version of that package in the verified index.
    pub available_version: Option<String>,
    /// Every version of that package in the verified index, newest first
    /// (the current release and the previous one kept for rollback).
    pub available_versions: Vec<String>,
    /// SHA-256 of the index bytes the signature was verified over.
    pub index_sha256: Option<String>,
    /// usign key id that signed the index (always the pinned key when `ok`).
    pub signer_key_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct UpgradeStatus {
    /// idle | running | succeeded | failed
    pub state: String,
    pub target: String,
    pub from: String,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub exit_code: Option<i32>,
    pub pid: Option<u32>,
    pub installed_after: Option<String>,
    pub message: Option<String>,
    /// After a failed upgrade: `none` (nothing was changed), `ok` (the
    /// previous version was restored and is healthy) or `failed` (the restore
    /// did not produce a healthy daemon).
    pub rollback: Option<String>,
    /// SHA-256 of the verified index this upgrade was planned from.
    pub index_sha256: Option<String>,
}

fn pid_alive(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !stat.rsplit(')').next().unwrap_or("").trim_start().starts_with('Z'),
        Err(_) => false,
    }
}

/// Resolve what the UI should see. A `running` record whose installer is
/// gone (e.g. killed with the old daemon, or a reboot) is settled from the
/// installed version instead of spinning forever.
pub fn effective_upgrade_status(rec: Option<UpgradeStatus>, alive: impl Fn(u32) -> bool, installed: Option<&str>) -> UpgradeStatus {
    let Some(mut st) = rec else {
        return UpgradeStatus {
            state: "idle".into(),
            ..Default::default()
        };
    };
    if st.state == "running" && !st.pid.is_some_and(&alive) {
        let reached = installed.is_some_and(|i| compare_versions(i, &st.target) == Ordering::Equal);
        st.state = if reached { "succeeded" } else { "failed" }.into();
        if !reached {
            st.message = Some("Installer stopped before reporting a result".into());
        }
        st.installed_after = installed.map(str::to_string);
    }
    st
}

pub fn read_upgrade_status() -> Option<UpgradeStatus> {
    serde_json::from_slice(&fs::read(crate::paths::p(UPGRADE_STATUS_PATH)).ok()?).ok()
}

fn read_check_record() -> Option<CheckRecord> {
    serde_json::from_slice(&fs::read(crate::paths::p(CHECK_STATE_PATH)).ok()?).ok()
}

/// The newer version the last good check found, if any.
pub async fn offered_update() -> Option<String> {
    let rec = read_check_record().filter(|r| r.ok && r.signature_verified == Some(true))?;
    let installed = installed_version(rec.package.as_deref()?).await.ok().flatten();
    let available = rec.available_version?;
    (classify(installed.as_deref(), Some(&available)) == OtaState::UpdateAvailable).then_some(available)
}

fn write_check_record(rec: &CheckRecord) {
    if let Ok(json) = serde_json::to_vec(rec) {
        let _ = atomic_write_tmpfs(Path::new(&crate::paths::p(CHECK_STATE_PATH)), &json, 0o644);
    }
}

fn log_tail(path: &str, n: usize) -> Vec<String> {
    let text = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].iter().map(|s| s.to_string()).collect()
}

pub async fn installed_version(pkg: &str) -> Result<Option<String>, String> {
    if let Ok(out) = run_cmd("opkg", &["list-installed", pkg], Duration::from_secs(10)).await {
        let versions = parse_opkg_versions(&out, pkg);
        if !versions.is_empty() {
            return Ok(newest(&versions));
        }
    }
    // Zero-opkg fallback: read /usr/lib/opkg/status directly, then rescue version, then compiled version.
    if let Ok(status) = fs::read_to_string(crate::paths::p("/usr/lib/opkg/status")) {
        let versions = index_versions(&status, pkg);
        if !versions.is_empty() {
            return Ok(newest(&versions));
        }
    }
    if let Ok(ver) = fs::read_to_string(crate::paths::p(RESCUE_VERSION_PATH)) {
        let v = ver.trim();
        if !v.is_empty() {
            return Ok(Some(v.to_string()));
        }
    }
    Ok(Some(env!("CARGO_PKG_VERSION").to_string()))
}

/// Everything the OTA view needs. The available version comes from the last
/// verified check (no opkg call, no list file); existing fields are kept.
pub async fn ota_info(pkg: &str, daemon_version: &str) -> serde_json::Value {
    let mut errors: Vec<String> = Vec::new();
    let installed = installed_version(pkg).await.unwrap_or_else(|e| {
        errors.push(format!("installed version: {e}"));
        None
    });
    let check = read_check_record();
    let verified = check
        .as_ref()
        .filter(|c| c.ok && c.signature_verified == Some(true) && c.package.as_deref() == Some(pkg));
    let available = verified.and_then(|c| c.available_version.clone());
    let available_versions: Vec<String> = verified.map(|c| c.available_versions.clone()).unwrap_or_default();
    let state = classify(installed.as_deref(), available.as_deref());
    let upgrade = effective_upgrade_status(read_upgrade_status(), pid_alive, installed.as_deref());
    serde_json::json!({
        "package": pkg,
        "installedVersion": installed,
        "availableVersion": available,
        "availableVersions": available_versions,
        "updateAvailable": state == OtaState::UpdateAvailable,
        "state": state,
        "lastChecked": verified.map(|c| c.checked_at),
        "signatureVerified": check.as_ref().and_then(|c| c.signature_verified),
        "signerKeyId": FEED_KEY_ID,
        "lastCheck": check,
        "daemonVersion": daemon_version,
        "errors": errors,
        "upgrade": upgrade,
        "upgradeLog": log_tail(&crate::paths::p(UPGRADE_LOG_PATH), LOG_TAIL_LINES),
    })
}

pub fn upgrade_running() -> bool {
    read_upgrade_status().is_some_and(|s| s.state == "running" && s.pid.is_some_and(pid_alive))
}

fn record_for(pkg: &str, result: &Result<VerifiedIndex, String>) -> CheckRecord {
    let mut rec = CheckRecord {
        checked_at: now_secs(),
        signature_verified: Some(false),
        package: Some(pkg.to_string()),
        ..Default::default()
    };
    match result {
        Ok(idx) => {
            rec.ok = true;
            rec.signature_verified = Some(true);
            let mut all = index_versions(&idx.text, pkg);
            all.sort_by(|a, b| compare_versions(b, a));
            all.dedup();
            rec.available_version = all.first().cloned();
            rec.available_versions = all;
            rec.index_sha256 = Some(idx.sha256.clone());
            rec.signer_key_id = Some(idx.key_id.clone());
        }
        Err(e) => rec.error = Some(e.clone()),
    }
    rec
}

/// Download and verify the CellCore index for `pkg` and record the verdict.
async fn check_feed_for(pkg: &str) -> (CheckRecord, Result<VerifiedIndex, String>) {
    let result = fetch_verified_index().await;
    let rec = record_for(pkg, &result);
    write_check_record(&rec);
    (rec, result)
}

pub const MIN_SELF_UPGRADE_BYTES: u64 = 12 * 1024 * 1024;

/// Locate the installed CellCore package name and version from `/usr/lib/opkg/status`
/// when present on OpenWrt, or default cleanly to `sdxpinn-cellcore` on non-opkg hosts.
pub fn find_qm_package_status() -> (String, Option<String>) {
    let path = crate::paths::p("/usr/lib/opkg/status");
    if let Ok(text) = std::fs::read_to_string(&path) {
        let mut cur_pkg = String::new();
        let mut cur_ver: Option<String> = None;
        for line in text.lines() {
            if line.trim().is_empty() {
                if cur_pkg == "sdxpinn-cellcore" {
                    return (cur_pkg, cur_ver);
                }
                cur_pkg.clear();
                cur_ver = None;
            } else if let Some(v) = line.strip_prefix("Package:") {
                cur_pkg = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Version:") {
                cur_ver = Some(v.trim().to_string());
            }
        }
        if cur_pkg == "sdxpinn-cellcore" {
            return (cur_pkg, cur_ver);
        }
    }
    ("sdxpinn-cellcore".into(), None)
}

/// Free bytes on `/overlay` (OpenWrt) or `/` (Yocto / standalone Linux) via `statvfs`.
pub fn overlay_free_bytes() -> Option<u64> {
    for candidate in ["/overlay", "/"] {
        let p = crate::paths::p(candidate);
        let Ok(cpath) = std::ffi::CString::new(p) else {
            continue;
        };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } == 0 {
            let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
            return Some((st.f_bavail as u64).saturating_mul(frsize));
        }
    }
    None
}

/// Refresh the signed CellCore feed. `ok` only when the index verifies
/// against the key pinned in this binary.
pub async fn check_feed() -> CheckRecord {
    let (pkg, _) = find_qm_package_status();
    check_feed_for(&pkg).await.0
}

/// Installer run in its own session. Downloads the exact pinned `.ipk` from
/// the verified CellCore feed URL, verifies its SHA-256 against the signed
/// index, snapshots the current install and installs that exact `.ipk`.
///
/// The health gate then requires several consecutive answers from one and the
/// same daemon process, each reporting the target version, within a
/// wall-clock deadline. Only after it passes is the rescue package replaced.
/// On failure the previous version is restored, the same gate is run against
/// it, and the outcome is written as `rollback` = `ok` | `failed` | `none`.
///
/// A failed `opkg install` that changed nothing (opkg's own lock was held, a
/// dependency could not be resolved) is reported as such and nothing is
/// restored. Otherwise the previous version is restored from the rescue
/// package when that package is exactly the previous version, else from the
/// snapshot taken before the install; the gate after a restore asks for the
/// version that was actually restored.
///
/// The script's stdin is the upgrade lock file (see [`acquire_upgrade_lock`]):
/// the lock is held for as long as the script runs. Commands that can leave a
/// long-lived process behind (`opkg install` runs the package's postinst, the
/// init script) get `/dev/null` instead so they never keep the lock.
///
/// `$13` is a root prefix (empty in production) so the script can be executed
/// against fake tools in tests. `$14` is the SHA-256 of the verified index the
/// upgrade was planned from; it is written into the final status.
const INSTALL_SCRIPT: &str = r#"
status="$1"; pkg="$2"; target="$3"; from="$4"; started="$5"; feed_conf="$6"; ipk_url="$7"; expected_sha="$8"; ipk_name="$9"
target_run="${10}"; from_run="${11}"; allow_downgrade="${12}"; root="${13}"; index_sha="${14}"
dl="$root/tmp/cellcore-ota-dl.$$"
rb="$root/tmp/cellcore-ota-rb.$$"
ipk_path="$dl/$ipk_name"
rescue_dir="$root/etc/cellcore-rescue"
rescue_ipk="$rescue_dir/cellcore.ipk"
rescue_ver="$rescue_dir/cellcore.version"
daemon="$root/usr/sbin/cellcored"
initd="$root/etc/init.d/cellcored"
opkg_info="$root/usr/lib/opkg/info"
opkg_status="$root/usr/lib/opkg/status"
HEALTH_NEED=5
HEALTH_INTERVAL=4
HEALTH_DEADLINE=120
# When the cellular WAN was up before the upgrade, the new build must bring
# it back: the bearer is re-established after the restart (reconnect backoff
# up to 60 s), so the gate allows longer.
HEALTH_DEADLINE_WAN=180
gate_wan=0
mkdir -p "$dl"

json_esc() {
  printf '%s' "$1" | tr -d '"\\\000-\037'
}

installed_now() {
  opkg list-installed "$pkg" | sed -n "s/^$pkg - \([^ ]*\).*/\1/p" | head -n 1
}

# The version a daemon reports for a package version: epoch and package
# revision removed (2.1.1-1 -> 2.1.1).
run_ver() {
  v="$1"
  case "$v" in [0-9]*:*) v="${v#*:}" ;; esac
  case "$v" in *-*) v="${v%-*}" ;; esac
  printf '%s' "$v"
}

# Version of the staged rescue package: the file written next to it when it
# was staged, else the control file inside the package. Empty when unknown.
rescue_version() {
  [ -f "$rescue_ipk" ] || return 0
  if [ -s "$rescue_ver" ]; then
    head -n 1 "$rescue_ver" | tr -d ' \t\r\n'
    return 0
  fi
  tar -xzOf "$rescue_ipk" ./control.tar.gz control.tar.gz 2>/dev/null \
    | tar -xzOf - ./control control 2>/dev/null \
    | sed -n 's/^Version: *//p' | head -n 1 | tr -d ' \t\r\n'
}

# One health probe. $1 = version the running daemon must report ("" = any).
# Prints the daemon pid on success. A daemon too old to know --expect-version
# (exit 2) is asked again without it and its version is compared here.
probe_daemon() {
  want="$1"
  if [ -n "$want" ]; then
    out=$("$daemon" verify --expect-wan "$gate_wan" --timeout 3 --expect-version "$want" 2>/dev/null)
    prc=$?
    if [ "$prc" -eq 2 ]; then
      out=$("$daemon" verify --expect-wan "$gate_wan" 2>/dev/null)
      prc=$?
      got=$(printf '%s\n' "$out" | sed -n 's/.*version=\([^ ]*\).*/\1/p' | head -n 1)
      [ "$got" = "$want" ] || prc=1
      [ "$prc" -eq 0 ] && { echo "legacy"; return 0; }
      return 1
    fi
  else
    out=$("$daemon" verify --expect-wan "$gate_wan" --timeout 3 2>/dev/null)
    prc=$?
  fi
  [ "$prc" -eq 0 ] || return 1
  pid=$(printf '%s\n' "$out" | sed -n 's/.* pid=\([0-9][0-9]*\).*/\1/p' | head -n 1)
  [ -n "$pid" ] || return 1
  echo "$pid"
}

# Passes only after HEALTH_NEED consecutive good answers from the same daemon
# process (a restart in between starts the count again), all inside
# HEALTH_DEADLINE seconds of wall-clock time. $2 = 1: every answer must also
# report the cellular WAN up (verify --expect-wan 1).
health_gate() {
  want="$1"
  gate_wan="${2:-0}"
  streak=0
  last_pid=""
  limit=$HEALTH_DEADLINE
  [ "$gate_wan" = "1" ] && limit=$HEALTH_DEADLINE_WAN
  deadline=$(( $(date +%s) + limit ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if pid=$(probe_daemon "$want"); then
      if [ "$pid" = "$last_pid" ]; then
        streak=$((streak + 1))
      else
        [ -n "$last_pid" ] && echo "[$(date)] daemon restarted during the health window (pid $last_pid -> $pid)"
        streak=1
      fi
      last_pid="$pid"
      if [ "$streak" -ge "$HEALTH_NEED" ]; then
        echo "[$(date)] health gate passed: $HEALTH_NEED consecutive answers from pid $pid${want:+ at version $want}$( [ "$gate_wan" = "1" ] && echo ' with the WAN up')"
        gate_wan=0
        return 0
      fi
    else
      streak=0
      last_pid=""
    fi
    sleep "$HEALTH_INTERVAL"
  done
  echo "[$(date)] health gate failed: no $HEALTH_NEED consecutive healthy answers$( [ "$gate_wan" = "1" ] && echo ' with the WAN up') within ${limit}s"
  gate_wan=0
  return 1
}

snapshot_current() {
  rm -rf "$rb"
  mkdir -p "$rb/etc" "$rb/opkg-info"
  [ -x "$daemon" ] && cp -a "$daemon" "$rb/cellcored"
  [ -d "$root/www" ] && cp -a "$root/www" "$rb/www"
  [ -f "$initd" ] && cp -a "$initd" "$rb/init.d-cellcored"
  [ -f "$root/etc/init.d/dropbear-lan-watchdog" ] && cp -a "$root/etc/init.d/dropbear-lan-watchdog" "$rb/init.d-dropbear-lan-watchdog"
  [ -d "$root/etc/cellcore" ] && cp -a "$root/etc/cellcore" "$rb/etc/cellcore"
  [ -f "$opkg_status" ] && cp -a "$opkg_status" "$rb/opkg-status"
  cp -a "$opkg_info"/sdxpinn-cellcore.* "$rb/opkg-info/" 2>/dev/null || true
}

restore_rescue() {
  [ -f "$rescue_ipk" ] || return 1
  echo "[$(date)] Restoring rescue package $rescue_ipk (version ${1:-unknown})"
  opkg install --force-downgrade --force-reinstall "$rescue_ipk" </dev/null
}

restore_snapshot() {
  [ -d "$rb" ] && [ -x "$rb/cellcored" ] || return 1
  echo "[$(date)] Restoring pre-upgrade snapshot from $rb"
  cp -af "$rb/cellcored" "$daemon" || return 1
  if [ -d "$rb/www" ]; then
    rm -rf "$root/www"
    cp -a "$rb/www" "$root/www"
  fi
  [ -f "$rb/init.d-cellcored" ] && cp -af "$rb/init.d-cellcored" "$initd"
  [ -f "$rb/init.d-dropbear-lan-watchdog" ] && cp -af "$rb/init.d-dropbear-lan-watchdog" "$root/etc/init.d/dropbear-lan-watchdog"
  if [ -d "$rb/etc/cellcore" ]; then
    mkdir -p "$root/etc/cellcore"
    cp -af "$rb/etc/cellcore/." "$root/etc/cellcore/"
  fi
  [ -f "$rb/opkg-status" ] && cp -af "$rb/opkg-status" "$opkg_status"
  if [ -d "$rb/opkg-info" ]; then
    rm -f "$opkg_info"/sdxpinn-cellcore.* 2>/dev/null || true
    cp -af "$rb/opkg-info/." "$opkg_info/" 2>/dev/null || true
  fi
  return 0
}

# Restores the previous version, then runs the health gate against the
# version that is installed after the restore. The rescue package is used
# first only when it is exactly the version being rolled back from; a rescue
# package of another (or unknown) version is the last resort after the
# snapshot. Sets rollback=ok|failed and restored=<installed version>.
do_rollback() {
  reason="$1"
  echo "[$(date)] ERROR: $reason -- running rollback"
  rv=$(rescue_version)
  rb_done=0
  if [ -n "$from" ] && [ "$rv" = "$from" ]; then
    restore_rescue "$rv" && rb_done=1
    [ "$rb_done" -eq 1 ] || { restore_snapshot && rb_done=1; }
  else
    [ -f "$rescue_ipk" ] && echo "[$(date)] rescue package is version ${rv:-unknown}, not ${from:-the previous version}; using the pre-upgrade snapshot first"
    restore_snapshot && rb_done=1
    [ "$rb_done" -eq 1 ] || { restore_rescue "$rv" && rb_done=1; }
  fi
  [ "$rb_done" -eq 1 ] || echo "[$(date)] ERROR: neither the snapshot nor the rescue package could be restored"
  sync
  "$initd" restart >/dev/null 2>&1 </dev/null || "$initd" start >/dev/null 2>&1 </dev/null || true
  restored=$(installed_now)
  if health_gate "$(run_ver "$restored")"; then
    rollback=ok
    echo "[$(date)] rollback verified: ${restored:-the restored version} is running and healthy"
  else
    rollback=failed
    echo "[$(date)] ERROR: ROLLBACK FAILED: the restored daemon is not healthy"
  fi
}

# What the rollback ended on, for the status message.
rolled_back_to() {
  if [ -n "$restored" ] && [ "$restored" != "$from" ]; then
    printf 'restored %s from the rescue package (the version before the upgrade was %s)' "$restored" "${from:-unknown}"
  else
    printf 'rolled back to %s' "${from:-the previous version}"
  fi
}

# Record whether the cellular WAN is up before anything changes. If it is,
# the new build has to bring it back before it counts as healthy, so a build
# that answers on IPC but breaks cellular data is rolled back and never
# becomes the rescue package. A unit upgraded while its WAN is down (for
# example to fix the data plane) is gated on the daemon alone.
wan_before=0
if "$daemon" verify --expect-wan 1 --timeout 3 >/dev/null 2>&1; then
  wan_before=1
fi
echo "[$(date)] WAN before the upgrade: $( [ "$wan_before" = "1" ] && echo up || echo down); the health gate $( [ "$wan_before" = "1" ] && echo requires || echo does not require) the WAN"

echo "[$(date)] pinned OTA download $pkg $target from verified feed ($ipk_url)"
dl_ok=0
if command -v curl >/dev/null 2>&1; then
  curl -fsSL --connect-timeout 20 --max-time 180 -o "$ipk_path" "$ipk_url" && dl_ok=1
elif command -v uclient-fetch >/dev/null 2>&1; then
  uclient-fetch -T 60 -q -O "$ipk_path" "$ipk_url" && dl_ok=1
elif command -v wget >/dev/null 2>&1; then
  wget -T 60 -q -O "$ipk_path" "$ipk_url" && dl_ok=1
else
  echo "[$(date)] ERROR: no HTTP downloader (curl/uclient-fetch/wget) available"
fi
rc=1
install_attempted=0
rollback=none
restored=""
msg=""
force=""
[ "$allow_downgrade" = "1" ] && force="--force-downgrade"
if [ "$dl_ok" -eq 1 ] && [ -f "$ipk_path" ]; then
  actual_sha=$(sha256sum "$ipk_path" 2>/dev/null | awk '{print $1}' | tr 'A-Z' 'a-z')
  if [ -n "$actual_sha" ] && [ "$actual_sha" = "$expected_sha" ]; then
    echo "[$(date)] verified SHA-256 ($actual_sha); snapshotting current install and running opkg install $ipk_path"
    snapshot_current
    install_attempted=1
    # opkg parses /etc/opkg/*.conf even with -f: point it at an empty
    # directory so only the private feed conf applies (no duplicate
    # CellCore-repo src, no system feeds). The conf carries arch.conf's lines.
    conf_dir="$root/tmp/cellcore-ota-confd.$$"
    mkdir -p "$conf_dir"
    OPKG_CONF_DIR="$conf_dir" opkg -f "$feed_conf" install $force "$ipk_path" </dev/null
    rc=$?
    rmdir "$conf_dir" 2>/dev/null
    if [ "$rc" -ne 0 ]; then
      echo "[$(date)] feed-only opkg install exited $rc; retrying verified local ipk with system dependency resolution"
      opkg install $force "$ipk_path" </dev/null
      rc=$?
    fi
  else
    msg="SHA-256 mismatch for $ipk_name; nothing was installed"
    echo "[$(date)] ERROR: SHA-256 mismatch for $ipk_name (expected $expected_sha, got ${actual_sha:-missing})"
    rc=1
  fi
else
  msg="failed to download $ipk_name; nothing was installed"
  echo "[$(date)] ERROR: failed to download $ipk_url"
  rc=1
fi
inst=$(installed_now)
st=failed
if [ "$rc" -eq 0 ] && [ "$inst" = "$target" ]; then
  if health_gate "$target_run" "$wan_before"; then
    st=succeeded
    # The new version is proven healthy: only now replace the rescue package.
    # The version file is removed first and written last, so it never names
    # a version other than the package next to it.
    mkdir -p "$rescue_dir"
    rm -f "$rescue_ver"
    if cp -f "$ipk_path" "$rescue_ipk.tmp" && mv -f "$rescue_ipk.tmp" "$rescue_ipk"; then
      printf '%s\n' "$target" > "$rescue_ver.tmp" && mv -f "$rescue_ver.tmp" "$rescue_ver"
      sync
      echo "[$(date)] staged verified rescue package -> $rescue_ipk"
    else
      rm -f "$rescue_ipk.tmp"
      echo "[$(date)] WARNING: could not stage the rescue package; the previous one is kept"
    fi
  else
    rc=1
    if [ "$wan_before" = "1" ]; then
      do_rollback "cellcored $target_run did not stay healthy with the cellular WAN up after the upgrade"
    else
      do_rollback "cellcored $target_run did not stay healthy after the upgrade"
    fi
    inst=$(installed_now)
    if [ "$rollback" = "ok" ]; then
      msg="$target did not pass the health gate; $(rolled_back_to), which is healthy"
    else
      msg="$target did not pass the health gate and the ROLLBACK FAILED: the daemon is not healthy (recover with: opkg install --force-reinstall $rescue_ipk)"
    fi
  fi
elif [ "$install_attempted" -eq 1 ]; then
  [ "$rc" -ne 0 ] || rc=1
  # opkg can fail before it touches anything (its lock is held by another
  # opkg, a dependency cannot be resolved). Restoring and restarting a
  # daemon that was never replaced would only cause an outage.
  if [ -n "$from" ] && [ "$inst" = "$from" ] && cmp -s "$daemon" "$rb/cellcored" && probe_daemon "$from_run" >/dev/null; then
    msg="opkg install failed before changing anything; $from is still installed and running"
    echo "[$(date)] ERROR: $msg"
  else
    do_rollback "opkg install did not produce $target (installed: ${inst:-none})"
    inst=$(installed_now)
    if [ "$rollback" = "ok" ]; then
      msg="opkg install failed; $(rolled_back_to), which is healthy"
    else
      msg="opkg install failed and the ROLLBACK FAILED: the daemon is not healthy (recover with: opkg install --force-reinstall $rescue_ipk)"
    fi
  fi
fi
rm -rf "$dl" "$rb"
echo "[$(date)] upgrade finished: exit $rc; installed now: ${inst:-unknown}; rollback: $rollback -> $st"
st_e=$(json_esc "$st")
target_e=$(json_esc "$target")
from_e=$(json_esc "$from")
inst_e=$(json_esc "$inst")
msg_e=$(json_esc "$msg")
if [ -n "$msg_e" ]; then
  msg_json="\"$msg_e\""
else
  msg_json="null"
fi
index_e=$(json_esc "$index_sha")
if [ -n "$index_e" ]; then
  index_json="\"$index_e\""
else
  index_json="null"
fi
printf '{"state":"%s","target":"%s","from":"%s","startedAt":%s,"finishedAt":%s,"exitCode":%s,"installedAfter":"%s","message":%s,"rollback":"%s","indexSha256":%s}\n' \
  "$st_e" "$target_e" "$from_e" "$started" "$(date +%s)" "$rc" "$inst_e" "$msg_json" "$rollback" "$index_json" > "$status.tmp" && mv "$status.tmp" "$status"
"#;

/// Held from before the feed is fetched until the installer has finished, so
/// only one self-upgrade can be planned or installed at a time, across the
/// daemon's HTTP handlers and `cellctl upgrade` alike.
///
/// It is a `flock` on [`UPGRADE_LOCK_PATH`]. The lock belongs to the open
/// file description, which the installer inherits as its stdin: it stays held
/// while the installer runs even though the daemon that started it is
/// restarted by the upgrade, and the kernel releases it when the last holder
/// exits, however that happens. There is no stale state to clean up.
#[derive(Debug)]
pub struct UpgradeLock {
    file: fs::File,
}

impl UpgradeLock {
    /// A second handle on the same lock, to give to the installer as stdin.
    fn for_installer(&self) -> Result<Stdio, String> {
        self.file.try_clone().map(Stdio::from).map_err(|e| format!("upgrade lock: {e}"))
    }
}

/// How long a refused attempt is retried before the lock counts as held. A
/// child forked by a previous holder carries a duplicate of the lock fd from
/// `fork` until its `exec` closes it, so a lock that was just released can
/// look held for a few hundred microseconds. A real holder keeps it for the
/// length of an upgrade.
const UPGRADE_LOCK_GRACE: Duration = Duration::from_millis(300);
const UPGRADE_LOCK_STEP: Duration = Duration::from_millis(20);
const UPGRADE_LOCK_HELD: &str = "An upgrade is already running";

/// Take the upgrade lock (async callers). Fails with "already running" when
/// another request, `cellctl upgrade` or a running installer holds it.
pub async fn acquire_upgrade_lock() -> Result<UpgradeLock, String> {
    let deadline = std::time::Instant::now() + UPGRADE_LOCK_GRACE;
    loop {
        match try_upgrade_lock() {
            Err(e) if e == UPGRADE_LOCK_HELD && std::time::Instant::now() < deadline => tokio::time::sleep(UPGRADE_LOCK_STEP).await,
            other => return other,
        }
    }
}

/// [`acquire_upgrade_lock`] for the CLI, outside a runtime.
fn acquire_upgrade_lock_blocking() -> Result<UpgradeLock, String> {
    let deadline = std::time::Instant::now() + UPGRADE_LOCK_GRACE;
    loop {
        match try_upgrade_lock() {
            Err(e) if e == UPGRADE_LOCK_HELD && std::time::Instant::now() < deadline => std::thread::sleep(UPGRADE_LOCK_STEP),
            other => return other,
        }
    }
}

/// The lock this process was started with as its stdin, when the daemon started it to install a
/// file. Opening the lock file again would find it taken, by ourselves.
fn inherited_upgrade_lock(stdin: std::os::fd::BorrowedFd<'_>) -> Option<UpgradeLock> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let file = fs::File::from(stdin.try_clone_to_owned().ok()?);
    let ours = file.metadata().ok()?;
    let lock = fs::metadata(crate::paths::p(UPGRADE_LOCK_PATH)).ok()?;
    let same = (ours.dev(), ours.ino()) == (lock.dev(), lock.ino());
    // Asking again through the same open file succeeds only for the one that holds it.
    (same && unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0).then_some(UpgradeLock { file })
}

/// One attempt at the upgrade lock, without waiting.
fn try_upgrade_lock() -> Result<UpgradeLock, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let path = crate::paths::p(UPGRADE_LOCK_PATH);
    if let Some(parent) = Path::new(&path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    // Never written: as the installer's stdin it reads as empty.
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| format!("open {UPGRADE_LOCK_PATH}: {e}"))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(match err.kind() {
            std::io::ErrorKind::WouldBlock => UPGRADE_LOCK_HELD.to_string(),
            _ => format!("lock {UPGRADE_LOCK_PATH}: {err}"),
        });
    }
    Ok(UpgradeLock { file })
}

/// Spawn `/bin/sh -c script _ args...` detached: new session, stdin closed
/// (or `stdin` when given), stdout/stderr appended to `log`. Returns the pid.
pub fn spawn_detached(script: &str, args: &[&str], log: &Path, stdin: Option<Stdio>) -> Result<u32, String> {
    use std::os::unix::process::CommandExt;
    if let Some(parent) = log.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let out = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|e| format!("open {}: {e}", log.display()))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(crate::paths::p("/bin/sh"));
    cmd.arg("-c").arg(script).arg("qm-ota").args(args);
    cmd.stdin(stdin.unwrap_or_else(Stdio::null)).stdout(out).stderr(err);
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn installer: {e}"))?;
    let pid = child.id();
    // Reap it if it finishes while we are still running (no zombie).
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

/// Everything the installer needs, all derived from one verified index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradePlan {
    pub pkg: String,
    pub target: String,
    pub from: String,
    pub meta: VerifiedPkgMeta,
    pub ipk_url: String,
    pub index_sha256: String,
    pub allow_downgrade: bool,
}

impl UpgradePlan {
    /// Positional arguments for [`INSTALL_SCRIPT`].
    fn installer_args(&self, status_path: &str, started: u64, root: &str) -> Vec<String> {
        vec![
            status_path.to_string(),
            self.pkg.clone(),
            self.target.clone(),
            self.from.clone(),
            started.to_string(),
            crate::paths::p(FEED_CONF_TMP),
            self.ipk_url.clone(),
            self.meta.sha256.clone(),
            self.meta.filename.clone(),
            upstream_version(&self.target).to_string(),
            upstream_version(&self.from).to_string(),
            if self.allow_downgrade { "1" } else { "0" }.to_string(),
            root.to_string(),
            self.index_sha256.clone(),
        ]
    }
}

/// Root prefix the installer works under: empty on a device, the sandbox
/// root under a test sandbox.
fn installer_root() -> String {
    crate::paths::p("/").trim_end_matches('/').to_string()
}

/// Decide what to install from a verified index. Pure: no I/O.
pub fn plan_from_index(
    idx: &VerifiedIndex,
    pkg: &str,
    installed: Option<&str>,
    requested: Option<&str>,
    allow_downgrade: bool,
) -> Result<UpgradePlan, String> {
    let offered = index_versions(&idx.text, pkg);
    let target = decide_upgrade(installed, &offered, requested, allow_downgrade)?;
    let meta = parse_pkg_metadata(&idx.text, pkg, &target)?;
    Ok(UpgradePlan {
        pkg: pkg.to_string(),
        ipk_url: format!("{}/{}", idx.feed_url.trim_end_matches('/'), meta.filename),
        target,
        from: installed.unwrap_or_default().to_string(),
        meta,
        index_sha256: idx.sha256.clone(),
        allow_downgrade,
    })
}

/// Minimum free RAM/tmpfs headroom required *after* accounting for a staged
/// OTA `.ipk` or firmware archive (48 MiB).
pub const TMPFS_MIN_HEADROOM_BYTES: u64 = 48 * 1024 * 1024;

/// Pure headroom validation helper (exposed for unit testing boundary conditions).
pub(crate) fn validate_tmpfs_headroom(
    path: &Path,
    avail_bytes: u64,
    archive_bytes: u64,
) -> Result<u64, String> {
    let required = archive_bytes.saturating_add(TMPFS_MIN_HEADROOM_BYTES);
    if avail_bytes < required {
        return Err(format!(
            "Insufficient free space on {} for staging ({} MiB available, need at least {} MiB = {} MiB payload + 48 MiB RAM headroom)",
            path.display(),
            avail_bytes / (1024 * 1024),
            required.div_ceil(1024 * 1024),
            archive_bytes.div_ceil(1024 * 1024),
        ));
    }
    Ok(avail_bytes - archive_bytes)
}

/// Check via `libc::statvfs` that the filesystem containing `path` (or its
/// nearest existing ancestor) has at least 48 MiB free *after* `archive_bytes`.
pub fn check_tmpfs_headroom(path: &Path, archive_bytes: u64) -> Result<u64, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let mut probe = path;
    while !probe.exists() {
        match probe.parent() {
            Some(p) if !p.as_os_str().is_empty() => probe = p,
            _ => {
                probe = Path::new("/");
                break;
            }
        }
    }
    let c_path = CString::new(probe.as_os_str().as_bytes())
        .map_err(|_| format!("Invalid NUL byte in path {}", probe.display()))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(format!(
            "statvfs({}) failed: {}",
            probe.display(),
            std::io::Error::last_os_error()
        ));
    }
    let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    validate_tmpfs_headroom(path, avail, archive_bytes)
}

fn parse_pkg_size(stanzas: &str, pkg: &str, target_version: &str) -> Option<u64> {
    let mut cur_pkg = "";
    let mut cur_ver = "";
    let mut cur_size: Option<u64> = None;
    for raw in stanzas.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            if cur_pkg == pkg
                && !cur_ver.is_empty()
                && compare_versions(cur_ver, target_version) == Ordering::Equal
                && let Some(sz) = cur_size
            {
                return Some(sz);
            }
            cur_pkg = "";
            cur_ver = "";
            cur_size = None;
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            match k.trim() {
                "Package" => cur_pkg = v.trim(),
                "Version" => cur_ver = v.trim(),
                "Size" => cur_size = v.trim().parse::<u64>().ok(),
                _ => {}
            }
        }
    }
    if cur_pkg == pkg && !cur_ver.is_empty() && compare_versions(cur_ver, target_version) == Ordering::Equal {
        return cur_size;
    }
    None
}

fn overlay_space_check() -> Result<(), String> {
    if let Some(free) = overlay_free_bytes()
        && free < MIN_SELF_UPGRADE_BYTES
    {
        return Err(format!(
            "Insufficient overlay space: {} MiB free, at least {} MiB required",
            free / (1024 * 1024),
            MIN_SELF_UPGRADE_BYTES / (1024 * 1024)
        ));
    }
    Ok(())
}

/// Refresh and verify the signed index, then plan the upgrade from those
/// exact bytes. Every entry point (both HTTP endpoints and the CLI) goes
/// through here, so there is no stored verdict that could go stale. Callers
/// that go on to install hold the [`UpgradeLock`] across this call.
pub async fn plan_verified_upgrade(pkg: &str, requested: Option<&str>, allow_downgrade: bool) -> Result<UpgradePlan, String> {
    if upgrade_running() {
        return Err("An upgrade is already running".into());
    }
    overlay_space_check()?;
    let (_, verified) = check_feed_for(pkg).await;
    let idx = verified?;
    let installed = installed_version(pkg).await?;
    let plan = plan_from_index(&idx, pkg, installed.as_deref(), requested, allow_downgrade)?;
    let ipk_bytes = parse_pkg_size(&idx.text, pkg, &plan.target).unwrap_or(0);
    let tmp_dir = crate::paths::p("/tmp");
    let _ = fs::create_dir_all(&tmp_dir);
    check_tmpfs_headroom(Path::new(&tmp_dir), ipk_bytes)?;
    Ok(plan)
}

/// The one self-upgrade entry point for the HTTP API: space check, fresh
/// signature verification against the pinned key, target pinned to the
/// verified index bytes, then the detached installer with its health gate
/// and rollback. The upgrade lock is taken first and handed to the
/// installer, so a second request made while the feed is still being fetched
/// is refused instead of starting a second installer.
pub async fn trigger_verified_self_upgrade(
    pkg: &str,
    requested: Option<&str>,
    allow_downgrade: bool,
) -> Result<UpgradeStatus, String> {
    let lock = acquire_upgrade_lock().await?;
    let plan = plan_verified_upgrade(pkg, requested, allow_downgrade).await?;
    let installer_stdin = lock.for_installer()?;
    let started = now_secs();
    let _ = fs::write(crate::paths::p(UPGRADE_LOG_PATH), b"");
    let mut st = UpgradeStatus {
        state: "running".into(),
        target: plan.target.clone(),
        from: plan.from.clone(),
        started_at: started,
        index_sha256: Some(plan.index_sha256.clone()),
        ..Default::default()
    };
    let status_path = crate::paths::p(UPGRADE_STATUS_PATH);
    // On systems without opkg (e.g. Yocto), use the native Rust universal bundle path.
    if !has_opkg() {
        let bundle_name = format!("cellcore-{}-aarch64-musl.tar.gz", plan.target);
        let feed_base = plan
            .ipk_url
            .rsplit_once('/')
            .map(|(b, _)| b)
            .unwrap_or(DEFAULT_FEED_URL);
        let bundle_url = format!("{feed_base}/{bundle_name}");
        let bundle_bytes = fetch_bytes(&bundle_url, MAX_BUNDLE_DOWNLOAD_BYTES)
            .await
            .map_err(|e| format!("Bundle download failed: {e}"))?;
        // Fail closed upfront: verify Ed25519 signature + SHA-256 before spawning detached worker.
        let _verified = verify_and_unpack_bundle(&bundle_bytes)?;
        let staged_path = crate::paths::p("/tmp/cellcore/ota-staged-bundle.tar.gz");
        atomic_write_tmpfs(Path::new(&staged_path), &bundle_bytes, 0o600)?;
        let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);
        let pid = spawn_detached_bundle_worker(
            &staged_path,
            allow_downgrade,
            Path::new(&crate::paths::p(UPGRADE_LOG_PATH)),
            Some(installer_stdin),
        )?;
        st.pid = Some(pid);
        if read_upgrade_status().is_some_and(|s| s.state == "running") {
            let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);
        }
        return Ok(st);
    }
    // Record "running" before launching so a fast installer's final write wins.
    let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);
    let args = plan.installer_args(&status_path, started, &installer_root());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let pid = spawn_detached(INSTALL_SCRIPT, &arg_refs, Path::new(&crate::paths::p(UPGRADE_LOG_PATH)), Some(installer_stdin)).inspect_err(|e| {
        let failed = UpgradeStatus {
            state: "failed".into(),
            message: Some(e.clone()),
            finished_at: Some(now_secs()),
            rollback: Some("none".into()),
            ..st.clone()
        };
        let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&failed).unwrap_or_default(), 0o644);
    })?;
    st.pid = Some(pid);
    // Only add the pid if the installer has not already finished and
    // written its own result.
    if read_upgrade_status().is_some_and(|s| s.state == "running") {
        let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);
    }
    Ok(st)
}

/// `cellctl upgrade [--check] | --yes [--allow-downgrade] [--version V]`: the
/// same verified path as the HTTP API, run in the foreground.
pub fn run_verified_cli_upgrade(check_only: bool, yes: bool, allow_downgrade: bool, requested: Option<&str>) -> i32 {
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error=runtime_init detail={e}");
            return 1;
        }
    };
    let (pkg, status_installed) = find_qm_package_status();

    if check_only {
        let (rec, _) = rt.block_on(check_feed_for(&pkg));
        if !rec.ok || rec.signature_verified != Some(true) {
            eprintln!(
                "error=feed_signature_check_failed detail={}",
                rec.error.unwrap_or_else(|| "feed signature verification failed".into())
            );
            return 1;
        }
        let installed = status_installed.or_else(|| rt.block_on(installed_version(&pkg)).ok().flatten());
        let available = rec.available_version;
        let update_available = classify(installed.as_deref(), available.as_deref()) == OtaState::UpdateAvailable;
        println!(
            "package={pkg} installed={} available={} offered={} update_available={} signature_verified=1 signer={FEED_KEY_ID} index_sha256={}",
            installed.as_deref().unwrap_or("none"),
            available.as_deref().unwrap_or("none"),
            if rec.available_versions.is_empty() { "none".to_string() } else { rec.available_versions.join(",") },
            if update_available { 1 } else { 0 },
            rec.index_sha256.as_deref().unwrap_or("none"),
        );
        return 0;
    }

    if !yes {
        eprintln!("Usage: cellctl upgrade [--check] | cellctl upgrade --yes [--allow-downgrade] [--version V]");
        return 2;
    }

    // Held until the installer below has returned; a daemon-started upgrade
    // or a second `cellctl upgrade` is refused here.
    let lock = match acquire_upgrade_lock_blocking() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error=upgrade_refused detail={e}");
            return 1;
        }
    };
    let plan = match rt.block_on(plan_verified_upgrade(&pkg, requested, allow_downgrade)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error=upgrade_refused detail={e}");
            return 1;
        }
    };
    let installer_stdin = match lock.for_installer() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error=upgrade_refused detail={e}");
            return 1;
        }
    };

    let started = now_secs();
    let status_path = crate::paths::p(UPGRADE_STATUS_PATH);
    let init_st = UpgradeStatus {
        state: "running".into(),
        target: plan.target.clone(),
        from: plan.from.clone(),
        started_at: started,
        pid: Some(std::process::id()),
        index_sha256: Some(plan.index_sha256.clone()),
        ..Default::default()
    };
    let _ = atomic_write_tmpfs(
        Path::new(&status_path),
        &serde_json::to_vec(&init_st).unwrap_or_default(),
        0o644,
    );

    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
    if !has_opkg() {
        let bundle_name = format!("cellcore-{}-aarch64-musl.tar.gz", plan.target);
        let feed_base = plan
            .ipk_url
            .rsplit_once('/')
            .map(|(b, _)| b)
            .unwrap_or(DEFAULT_FEED_URL);
        let bundle_url = format!("{feed_base}/{bundle_name}");
        let bundle_bytes = match rt.block_on(fetch_bytes(&bundle_url, MAX_BUNDLE_DOWNLOAD_BYTES)) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("error=bundle_download_failed detail={e}");
                return 1;
            }
        };
        let res = execute_bundle_upgrade(&bundle_bytes, allow_downgrade, None);
        drop(lock);
        return match res {
            Ok(st) if st.state == "succeeded" => {
                println!(
                    "ok=1 package={pkg} upgraded_from={} target={} manifest_sha256={}",
                    st.from,
                    st.target,
                    st.index_sha256.as_deref().unwrap_or("none")
                );
                0
            }
            Ok(st) => {
                eprintln!(
                    "error=upgrade_failed rollback={} detail={}",
                    st.rollback.as_deref().unwrap_or("unknown"),
                    st.message.as_deref().unwrap_or("upgrade failed")
                );
                1
            }
            Err(e) => {
                eprintln!("error=upgrade_refused detail={e}");
                1
            }
        };
    }
    let status = std::process::Command::new(crate::paths::p("/bin/sh"))
        .arg("-c")
        .arg(INSTALL_SCRIPT)
        .arg("qm-ota-cli")
        .args(plan.installer_args(&status_path, started, &installer_root()))
        .stdin(installer_stdin)
        .status();
    drop(lock);

    let final_st = read_upgrade_status();
    match status {
        Ok(s) if s.success() && final_st.as_ref().is_some_and(|st| st.state == "succeeded") => {
            println!(
                "ok=1 package={pkg} upgraded_from={} target={} sha256={} index_sha256={}",
                plan.from, plan.target, plan.meta.sha256, plan.index_sha256
            );
            0
        }
        Ok(s) => {
            let rollback = final_st
                .as_ref()
                .and_then(|st| st.rollback.clone())
                .unwrap_or_else(|| "unknown".into());
            let detail = final_st
                .and_then(|st| st.message)
                .unwrap_or_else(|| format!("exit={:?}", s.code()));
            eprintln!("error=upgrade_failed rollback={rollback} detail={detail}");
            1
        }
        Err(e) => {
            eprintln!("error=exec_failed detail={e}");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// Universal standalone bundle (.tar.gz) — pure-Rust verification & OTA
// ---------------------------------------------------------------------------

const MAX_BUNDLE_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
const MAX_BUNDLE_UNPACKED_BYTES: usize = 64 * 1024 * 1024;
const MAX_BUNDLE_ENTRIES: usize = 2048;
const BUNDLE_HEALTH_NEED: usize = 5;
const BUNDLE_HEALTH_INTERVAL: Duration = Duration::from_secs(4);
const BUNDLE_HEALTH_DEADLINE: Duration = Duration::from_secs(120);
const BUNDLE_HEALTH_DEADLINE_WAN: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BundleFileEntry {
    pub path: String,
    pub sha256: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BundleSymlinkEntry {
    pub path: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BundleManifest {
    pub schema: u32,
    pub package: String,
    pub version: String,
    pub arch: String,
    pub binary: String,
    pub binary_sha256: String,
    #[serde(default)]
    pub files: Vec<BundleFileEntry>,
    #[serde(default)]
    pub symlinks: Vec<BundleSymlinkEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TarEntryKind {
    File(Vec<u8>),
    Dir,
    Symlink(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    pub path: String,
    pub mode: u32,
    pub kind: TarEntryKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    pub manifest: BundleManifest,
    pub signer_key_id: String,
    pub manifest_sha256: String,
    pub entries: Vec<TarEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitSystem {
    Procd,
    Systemd,
    SysVinit,
}

impl InitSystem {
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Procd => "procd",
            Self::Systemd => "systemd",
            Self::SysVinit => "sysvinit",
        }
    }
}

fn has_opkg() -> bool {
    let bin_paths = ["/bin/opkg", "/usr/bin/opkg", "/sbin/opkg", "/usr/sbin/opkg"];
    bin_paths.iter().any(|p| Path::new(&crate::paths::p(p)).exists())
}

/// Detect the active init system under `root` (`/` in production).
pub fn detect_init_system(root: &Path) -> InitSystem {
    if root.join("etc/rc.common").exists() {
        return InitSystem::Procd;
    }
    if root.join("run/systemd/system").exists()
        || root.join("etc/systemd/system/cellcored.service").exists()
        || root.join("usr/lib/systemd/system").exists()
        || root.join("lib/systemd/system").exists()
    {
        return InitSystem::Systemd;
    }
    InitSystem::SysVinit
}

/// Sanitize a tar archive entry path, rejecting traversal (`..`), absolute
/// paths, backslashes, and control characters.
pub fn sanitize_tar_path(raw: &str) -> Result<String, String> {
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    let s = s.trim_end_matches('/');
    if s.is_empty() || s == "." {
        return Err("empty tar path".into());
    }
    if s.starts_with('/') || s.contains('\\') || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("unsafe tar path: {raw:?}"));
    }
    let mut parts = Vec::new();
    for comp in s.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return Err(format!("path traversal rejected in tar path: {raw:?}"));
        }
        parts.push(comp);
    }
    if parts.is_empty() {
        return Err(format!("empty normalized tar path: {raw:?}"));
    }
    Ok(parts.join("/"))
}

/// Validate that a symlink target is relative and cannot escape the root
/// directory when resolved from `link_path`.
pub fn validate_symlink_target(link_path: &str, target: &str) -> Result<(), String> {
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\\')
        || target.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!("unsafe symlink target {target:?} for {link_path:?}"));
    }
    let mut depth: isize = link_path.split('/').count().saturating_sub(1) as isize;
    for comp in target.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(format!("symlink target {target:?} for {link_path:?} escapes root"));
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| "invalid UTF-8 in tar octal field".to_string())?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid octal value in tar header: {s:?}"))
}

fn parse_tar_cstr(field: &[u8]) -> Result<String, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end])
        .map(str::to_string)
        .map_err(|_| "invalid UTF-8 in tar header string".to_string())
}

fn verify_tar_checksum(hdr: &[u8; 512]) -> Result<(), String> {
    let want = parse_tar_octal(&hdr[148..156])?;
    let mut unsigned_sum: u64 = 0;
    for (i, &b) in hdr.iter().enumerate() {
        let v = if (148..156).contains(&i) { b' ' } else { b };
        unsigned_sum += u64::from(v);
    }
    if unsigned_sum == want {
        return Ok(());
    }
    // Some legacy tar writers compute signed-byte checksums.
    let mut signed_sum: i64 = 0;
    for (i, &b) in hdr.iter().enumerate() {
        let v = if (148..156).contains(&i) { b' ' as i8 } else { b as i8 };
        signed_sum += i64::from(v);
    }
    if signed_sum >= 0 && signed_sum as u64 == want {
        return Ok(());
    }
    Err(format!("tar header checksum mismatch (expected {want}, got {unsigned_sum})"))
}

/// Pure-Rust gzip + POSIX/USTAR tar extractor using `flate2`.
/// Rejects path traversal (`..`), absolute paths, unsafe symlinks, special
/// device/FIFO nodes, and oversized archives.
pub fn extract_tar_gz_entries(gz_bytes: &[u8]) -> Result<Vec<TarEntry>, String> {
    use std::io::Read;

    let mut decoder = flate2::read::GzDecoder::new(gz_bytes);
    let mut entries = Vec::new();
    let mut total_bytes: usize = 0;
    let mut next_long_name: Option<String> = None;

    loop {
        let mut hdr = [0u8; 512];
        let mut read = 0usize;
        while read < 512 {
            let n = decoder
                .read(&mut hdr[read..])
                .map_err(|e| format!("gzip/tar read error: {e}"))?;
            if n == 0 {
                break;
            }
            read += n;
        }
        if read == 0 {
            break;
        }
        if read < 512 {
            return Err("truncated tar header".into());
        }
        if hdr.iter().all(|&b| b == 0) {
            // End-of-archive zero block.
            break;
        }
        verify_tar_checksum(&hdr)?;

        let mode = parse_tar_octal(&hdr[100..108])? as u32 & 0o7777;
        let size = parse_tar_octal(&hdr[124..136])? as usize;
        let typeflag = hdr[156];

        if total_bytes.saturating_add(size) > MAX_BUNDLE_UNPACKED_BYTES {
            return Err(format!(
                "tar archive exceeds maximum unpacked size ({MAX_BUNDLE_UNPACKED_BYTES} bytes)"
            ));
        }
        total_bytes = total_bytes.saturating_add(size);

        let mut payload = vec![0u8; size];
        if size > 0 {
            decoder
                .read_exact(&mut payload)
                .map_err(|e| format!("truncated tar payload: {e}"))?;
        }
        let pad = (512 - (size % 512)) % 512;
        if pad > 0 {
            let mut sink = [0u8; 512];
            decoder
                .read_exact(&mut sink[..pad])
                .map_err(|e| format!("truncated tar padding: {e}"))?;
        }

        // GNU longname extension ('L')
        if typeflag == b'L' {
            let end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
            let name = std::str::from_utf8(&payload[..end])
                .map_err(|_| "invalid UTF-8 in GNU longname".to_string())?
                .to_string();
            next_long_name = Some(name);
            continue;
        }
        // PAX extended headers ('x' / 'g'): skip metadata blocks cleanly.
        if typeflag == b'x' || typeflag == b'g' {
            continue;
        }

        let raw_name = if let Some(long) = next_long_name.take() {
            long
        } else {
            let name = parse_tar_cstr(&hdr[0..100])?;
            let prefix = parse_tar_cstr(&hdr[345..500])?;
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };

        // Skip root directory entry "./" if present.
        if raw_name == "." || raw_name == "./" {
            continue;
        }

        let path = sanitize_tar_path(&raw_name)?;
        if entries.len() >= MAX_BUNDLE_ENTRIES {
            return Err(format!("tar archive exceeds maximum entry count ({MAX_BUNDLE_ENTRIES})"));
        }

        let kind = match typeflag {
            b'0' | 0 => TarEntryKind::File(payload),
            b'5' => TarEntryKind::Dir,
            b'2' => {
                let target = parse_tar_cstr(&hdr[157..257])?;
                validate_symlink_target(&path, &target)?;
                TarEntryKind::Symlink(target)
            }
            other => {
                return Err(format!(
                    "unsupported tar entry type '{}' for {path}",
                    other as char
                ));
            }
        };
        entries.push(TarEntry { path, mode, kind });
    }

    Ok(entries)
}

/// Unpack a `.tar.gz` bundle, verify `manifest.json.sig` with Ed25519 `usign`
/// (`pubkey_b64` if supplied, else pinned + `/etc/cellcore/usign.pub`), and
/// verify every file's SHA-256 and every symlink against `manifest.json`.
pub fn verify_and_unpack_bundle_with_key(
    gz_bytes: &[u8],
    pubkey_b64: Option<&str>,
) -> Result<VerifiedBundle, String> {
    let entries = extract_tar_gz_entries(gz_bytes)?;
    let mut manifest_bytes: Option<&[u8]> = None;
    let mut sig_text: Option<String> = None;

    for e in &entries {
        if let TarEntryKind::File(data) = &e.kind {
            if e.path == "manifest.json" {
                manifest_bytes = Some(data.as_slice());
            } else if e.path == "manifest.json.sig" {
                sig_text = Some(String::from_utf8_lossy(data).into_owned());
            }
        }
    }

    let manifest_raw = manifest_bytes.ok_or_else(|| "bundle is missing manifest.json".to_string())?;
    let sig = sig_text.ok_or_else(|| "bundle is missing manifest.json.sig".to_string())?;

    let signer_key_id = match pubkey_b64 {
        Some(pk) => verify_usign(manifest_raw, &sig, pk)?,
        None => verify_usign_trusted(manifest_raw, &sig)?,
    };

    let manifest: BundleManifest = serde_json::from_slice(manifest_raw)
        .map_err(|e| format!("invalid manifest.json: {e}"))?;
    if manifest.schema != 1 {
        return Err(format!("unsupported bundle manifest schema {}", manifest.schema));
    }
    if manifest.version.trim().is_empty() {
        return Err("bundle manifest has empty version".into());
    }
    if manifest.binary != "usr/sbin/cellcored" {
        return Err(format!("unexpected bundle binary path: {}", manifest.binary));
    }
    if !is_valid_sha256_hex(&manifest.binary_sha256) {
        return Err("bundle manifest has invalid binarySha256".into());
    }

    // Index expected files and symlinks from the signed manifest.
    let mut expected_files = std::collections::BTreeMap::<String, String>::new();
    for f in &manifest.files {
        let clean = sanitize_tar_path(&f.path)?;
        if !is_valid_sha256_hex(&f.sha256) {
            return Err(format!("manifest has invalid sha256 for {clean}"));
        }
        expected_files.insert(clean, f.sha256.to_ascii_lowercase());
    }
    let mut expected_links = std::collections::BTreeMap::<String, String>::new();
    for l in &manifest.symlinks {
        let clean = sanitize_tar_path(&l.path)?;
        validate_symlink_target(&clean, &l.target)?;
        expected_links.insert(clean, l.target.clone());
    }

    let mut seen_files = std::collections::BTreeSet::<String>::new();
    let mut seen_links = std::collections::BTreeSet::<String>::new();
    let mut binary_verified = false;

    for e in &entries {
        if e.path == "manifest.json" || e.path == "manifest.json.sig" {
            continue;
        }
        match &e.kind {
            TarEntryKind::File(data) => {
                let want_sha = expected_files
                    .get(&e.path)
                    .ok_or_else(|| format!("unlisted file in bundle: {}", e.path))?;
                let got_sha = hex::encode(Sha256::digest(data));
                if &got_sha != want_sha {
                    return Err(format!(
                        "SHA-256 mismatch for {} (expected {}, got {})",
                        e.path, want_sha, got_sha
                    ));
                }
                if e.path == manifest.binary {
                    if got_sha != manifest.binary_sha256.to_ascii_lowercase() {
                        return Err("binary SHA-256 does not match manifest binarySha256".into());
                    }
                    binary_verified = true;
                }
                seen_files.insert(e.path.clone());
            }
            TarEntryKind::Symlink(target) => {
                let want_target = expected_links
                    .get(&e.path)
                    .ok_or_else(|| format!("unlisted symlink in bundle: {}", e.path))?;
                if target != want_target {
                    return Err(format!(
                        "symlink target mismatch for {} (expected {}, got {})",
                        e.path, want_target, target
                    ));
                }
                seen_links.insert(e.path.clone());
            }
            TarEntryKind::Dir => {}
        }
    }

    if !binary_verified {
        return Err(format!("bundle is missing binary {}", manifest.binary));
    }
    for path in expected_files.keys() {
        if !seen_files.contains(path) {
            return Err(format!("manifest file missing from bundle archive: {path}"));
        }
    }
    for path in expected_links.keys() {
        if !seen_links.contains(path) {
            return Err(format!("manifest symlink missing from bundle archive: {path}"));
        }
    }

    Ok(VerifiedBundle {
        manifest,
        signer_key_id,
        manifest_sha256: hex::encode(Sha256::digest(manifest_raw)),
        entries,
    })
}

/// Verify a `.tar.gz` bundle against the pinned key (or `/etc/cellcore/usign.pub`).
pub fn verify_and_unpack_bundle(gz_bytes: &[u8]) -> Result<VerifiedBundle, String> {
    verify_and_unpack_bundle_with_key(gz_bytes, None)
}

/// Update the `Version:` field of package `pkg` inside an opkg status file
/// without calling `opkg`. Preserves every other stanza and field verbatim.
/// Returns `None` if `pkg` is not present in `status_text`.
pub fn update_opkg_status_version(status_text: &str, pkg: &str, new_version: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut found = false;
    let mut cur_lines: Vec<String> = Vec::new();
    let mut cur_pkg = String::new();

    let flush = |cur_lines: &mut Vec<String>, cur_pkg: &mut String, out: &mut Vec<String>, found: &mut bool| {
        if cur_lines.is_empty() {
            return;
        }
        if cur_pkg == pkg {
            *found = true;
            let mut replaced_ver = false;
            for line in cur_lines.iter_mut() {
                if line.starts_with("Version:") {
                    *line = format!("Version: {new_version}");
                    replaced_ver = true;
                    break;
                }
            }
            if !replaced_ver {
                cur_lines.insert(1.min(cur_lines.len()), format!("Version: {new_version}"));
            }
        }
        out.append(cur_lines);
        cur_pkg.clear();
    };

    for raw in status_text.lines() {
        if raw.trim().is_empty() {
            flush(&mut cur_lines, &mut cur_pkg, &mut out, &mut found);
            out.push(String::new());
        } else {
            if let Some(rest) = raw.strip_prefix("Package:") {
                cur_pkg = rest.trim().to_string();
            }
            cur_lines.push(raw.to_string());
        }
    }
    flush(&mut cur_lines, &mut cur_pkg, &mut out, &mut found);

    if !found {
        return None;
    }
    let mut text = out.join("\n");
    if status_text.ends_with('\n') && !text.ends_with('\n') {
        text.push('\n');
    }
    Some(text)
}

/// Update `<root>/usr/lib/opkg/status` in place if it exists and lists `pkg`.
/// Returns `Ok(true)` if updated, `Ok(false)` if the status file is absent or
/// does not contain `pkg`.
pub fn sync_opkg_status_file(root: &Path, pkg: &str, new_version: &str) -> Result<bool, String> {
    let path = root.join("usr/lib/opkg/status");
    let text = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let Some(updated) = update_opkg_status_version(&text, pkg, new_version) else {
        return Ok(false);
    };
    if updated == text {
        return Ok(false);
    }
    atomic_write_fsync(&path, updated.as_bytes(), 0o644)?;
    Ok(true)
}

fn atomic_write_fsync(dest: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let tmp = dest.with_file_name(format!(
        "{}.new",
        dest.file_name().and_then(|n| n.to_str()).unwrap_or("tmp")
    ));
    let mut f = fs::File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(data).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
    f.sync_all().map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, dest).map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), dest.display()))?;
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("readdir entry: {e}"))?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp).map_err(|e| format!("stat {}: {e}", sp.display()))?;
        if meta.file_type().is_dir() {
            copy_dir_recursive(&sp, &dp)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp).map_err(|e| format!("readlink {}: {e}", sp.display()))?;
            let _ = fs::remove_file(&dp);
            std::os::unix::fs::symlink(&target, &dp).map_err(|e| format!("symlink {}: {e}", dp.display()))?;
        } else {
            fs::copy(&sp, &dp).map_err(|e| format!("copy {} -> {}: {e}", sp.display(), dp.display()))?;
        }
    }
    Ok(())
}

fn sync_dir_in_place(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let mut keep = std::collections::HashSet::new();
    for ent in fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))? {
        let ent = ent.map_err(|e| format!("readdir entry {}: {e}", src.display()))?;
        let name = ent.file_name();
        let sp = ent.path();
        let dp = dst.join(&name);
        keep.insert(name);
        let meta = fs::symlink_metadata(&sp).map_err(|e| format!("stat {}: {e}", sp.display()))?;
        if meta.file_type().is_dir() {
            sync_dir_in_place(&sp, &dp)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp).map_err(|e| format!("readlink {}: {e}", sp.display()))?;
            let _ = fs::remove_file(&dp);
            std::os::unix::fs::symlink(target, &dp).map_err(|e| format!("symlink {}: {e}", dp.display()))?;
        } else {
            let data = fs::read(&sp).map_err(|e| format!("read {}: {e}", sp.display()))?;
            atomic_write_fsync(&dp, &data, 0o644)?;
        }
    }
    if let Ok(existing) = fs::read_dir(dst) {
        for ent in existing.flatten() {
            let name = ent.file_name();
            if !keep.contains(&name) {
                let p = ent.path();
                if p.is_dir() {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
    Ok(())
}

fn replace_dir_atomic_or_overlay_sync(new_dir: &Path, dst_dir: &Path, prev_dir: &Path) -> Result<(), String> {
    if !dst_dir.exists() {
        return fs::rename(new_dir, dst_dir)
            .map_err(|e| format!("swap {} -> {}: {e}", new_dir.display(), dst_dir.display()));
    }
    match fs::rename(dst_dir, prev_dir) {
        Ok(()) => {
            if let Err(e) = fs::rename(new_dir, dst_dir) {
                if prev_dir.exists() {
                    let _ = fs::rename(prev_dir, dst_dir);
                }
                return Err(format!("swap {} -> {}: {e}", new_dir.display(), dst_dir.display()));
            }
            let _ = fs::remove_dir_all(prev_dir);
            Ok(())
        }
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            // OverlayFS merged directory (e.g. OpenWrt /www over /rom/www) refuses rename(2)
            // with EXDEV. Sync files atomically in place and clean up the staging directory.
            sync_dir_in_place(new_dir, dst_dir)?;
            let _ = fs::remove_dir_all(new_dir);
            Ok(())
        }
        Err(e) => Err(format!("swap {} -> {}: {e}", dst_dir.display(), prev_dir.display())),
    }
}

/// Atomically apply a verified bundle to `root` (`/` in production):
/// - `/usr/sbin/cellcored.new` (`fsync` + `rename`)
/// - `/www` (staged in `/www.new`, swapped atomically, `login.html` -> `index.html`)
/// - CLI symlinks + init service template for `init`
/// - `/usr/lib/opkg/status` `Version:` update when present
/// - `libc::sync()` before returning
pub fn apply_bundle_files(root: &Path, bundle: &VerifiedBundle, init: InitSystem) -> Result<(), String> {
    // 1. Stage /www.new first so the new binary always has matching assets ready.
    let www_new = root.join("www.new");
    let www_dst = root.join("www");
    let www_prev = root.join("www.prev");
    let _ = fs::remove_dir_all(&www_new);
    let _ = fs::remove_dir_all(&www_prev);
    let mut has_www = false;

    for e in &bundle.entries {
        if e.path == "manifest.json" || e.path == "manifest.json.sig" {
            continue;
        }
        if let Some(rel_www) = e.path.strip_prefix("www/") {
            has_www = true;
            let dest = www_new.join(rel_www);
            match &e.kind {
                TarEntryKind::Dir => {
                    fs::create_dir_all(&dest).map_err(|err| format!("mkdir {}: {err}", dest.display()))?;
                }
                TarEntryKind::File(data) => {
                    atomic_write_fsync(&dest, data, e.mode.max(0o644))?;
                }
                TarEntryKind::Symlink(target) => {
                    if let Some(p) = dest.parent() {
                        fs::create_dir_all(p).map_err(|err| format!("mkdir {}: {err}", p.display()))?;
                    }
                    let _ = fs::remove_file(&dest);
                    std::os::unix::fs::symlink(target, &dest)
                        .map_err(|err| format!("symlink {}: {err}", dest.display()))?;
                }
            }
        }
    }
    if has_www {
        let login_html = www_new.join("login.html");
        if login_html.is_file() {
            let index_html = www_new.join("index.html");
            let data = fs::read(&login_html).map_err(|e| format!("read login.html: {e}"))?;
            atomic_write_fsync(&index_html, &data, 0o644)?;
        }
        // Preserve stock non-CellCore /www/index.html.old if present.
        let old_saved = www_dst.join("index.html.old");
        if old_saved.is_file() {
            let _ = fs::copy(&old_saved, www_new.join("index.html.old"));
        }
        replace_dir_atomic_or_overlay_sync(&www_new, &www_dst, &www_prev)?;
    }

    // 2. Atomically stage /usr/sbin/cellcored (.new -> fsync -> rename) and matching init script.
    for e in &bundle.entries {
        if e.path == "manifest.json" || e.path == "manifest.json.sig" || e.path.starts_with("www/") {
            continue;
        }
        let keep_init = match e.path.as_str() {
            "etc/init.d/cellcored" | "etc/init.d/dropbear-lan-watchdog" => init == InitSystem::Procd,
            "etc/systemd/system/cellcored.service" => init == InitSystem::Systemd,
            "etc/init.d/S99cellcored" => init == InitSystem::SysVinit,
            _ => true,
        };
        if !keep_init {
            continue;
        }
        let dest = root.join(&e.path);
        match &e.kind {
            TarEntryKind::Dir => {
                fs::create_dir_all(&dest).map_err(|err| format!("mkdir {}: {err}", dest.display()))?;
            }
            TarEntryKind::File(data) => {
                let mode = if e.path == "usr/sbin/cellcored" || e.path.starts_with("etc/init.d/") {
                    0o755
                } else {
                    e.mode
                };
                atomic_write_fsync(&dest, data, mode)?;
            }
            TarEntryKind::Symlink(target) => {
                if let Some(p) = dest.parent() {
                    fs::create_dir_all(p).map_err(|err| format!("mkdir {}: {err}", p.display()))?;
                }
                let _ = fs::remove_file(&dest);
                std::os::unix::fs::symlink(target, &dest)
                    .map_err(|err| format!("symlink {}: {err}", dest.display()))?;
            }
        }
    }

    // 3. Keep /usr/lib/opkg/status in sync on OpenWrt without invoking opkg.
    let _ = sync_opkg_status_file(root, &bundle.manifest.package, &bundle.manifest.version)?;

    // 4. Commit UBIFS/ext4 writes to flash before restarting the daemon.
    unsafe {
        libc::sync();
    }
    Ok(())
}

/// Restart `cellcored` via the detected init system.
pub fn restart_service(init: InitSystem, root: &Path) -> Result<(), String> {
    let run = |prog: &str, args: &[&str]| -> Result<(), String> {
        let st = std::process::Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("exec {prog}: {e}"))?;
        if st.success() {
            Ok(())
        } else {
            Err(format!("{prog} {} exited with {:?}", args.join(" "), st.code()))
        }
    };
    match init {
        InitSystem::Procd => {
            let initd = root.join("etc/init.d/cellcored");
            let initd_s = initd.to_string_lossy().into_owned();
            run(&initd_s, &["restart"]).or_else(|_| run(&initd_s, &["start"]))
        }
        InitSystem::Systemd => {
            let _ = run("systemctl", &["daemon-reload"]);
            run("systemctl", &["restart", "cellcored.service"])
                .or_else(|_| run("systemctl", &["start", "cellcored.service"]))
        }
        InitSystem::SysVinit => {
            let s99 = root.join("etc/init.d/S99cellcored");
            let script = if s99.exists() {
                s99
            } else {
                root.join("etc/init.d/cellcored")
            };
            let s = script.to_string_lossy().into_owned();
            run(&s, &["restart"]).or_else(|_| run(&s, &["start"]))
        }
    }
}

fn probe_daemon_native(root: &Path, want_version: &str, expect_wan: bool) -> Option<String> {
    let daemon = root.join("usr/sbin/cellcored");
    let mut cmd = std::process::Command::new(&daemon);
    cmd.args([
        "verify",
        "--expect-wan",
        if expect_wan { "1" } else { "0" },
        "--timeout",
        "3",
    ]);
    if !want_version.is_empty() {
        cmd.args(["--expect-version", want_version]);
    }
    let out = cmd.stdin(Stdio::null()).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for tok in stdout.split_whitespace() {
        if let Some(pid) = tok.strip_prefix("pid=")
            && !pid.is_empty()
            && pid.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(pid.to_string());
        }
    }
    None
}

fn run_health_gate_native(
    root: &Path,
    want_version: &str,
    expect_wan: bool,
    need: usize,
    interval: Duration,
    deadline: Duration,
) -> Result<String, String> {
    let end = std::time::Instant::now() + deadline;
    let mut streak = 0usize;
    let mut last_pid = String::new();
    while std::time::Instant::now() < end {
        if let Some(pid) = probe_daemon_native(root, want_version, expect_wan) {
            if pid == last_pid {
                streak += 1;
            } else {
                streak = 1;
                last_pid = pid;
            }
            if streak >= need {
                return Ok(last_pid);
            }
        } else {
            streak = 0;
            last_pid.clear();
        }
        std::thread::sleep(interval);
    }
    Err(format!(
        "health gate failed: no {need} consecutive healthy answers{} within {}s",
        if expect_wan { " with WAN up" } else { "" },
        deadline.as_secs()
    ))
}

/// Tell `opkg` which files are ours now. Its next upgrade removes what this list has and the new
/// package has not; with the old list, the files of this bundle would stay behind for good.
fn sync_opkg_file_list(root: &Path, bundle: &VerifiedBundle) {
    let list = root.join(format!("usr/lib/opkg/info/{}.list", bundle.manifest.package));
    let Ok(old) = fs::read_to_string(&list) else { return };
    let mut ours: std::collections::BTreeSet<String> = bundle
        .entries
        .iter()
        .filter(|e| !matches!(e.kind, TarEntryKind::Dir) && !e.path.starts_with("manifest.json"))
        .map(|e| format!("/{}", e.path))
        // Service files of other init systems are not installed.
        .filter(|p| fs::symlink_metadata(root.join(&p[1..])).is_ok())
        .collect();
    let there = |p: &str| p.strip_prefix('/').is_some_and(|rel| fs::symlink_metadata(root.join(rel)).is_ok());
    ours.extend(old.lines().filter(|p| there(p)).map(str::to_string));
    let text = ours.into_iter().map(|p| p + "\n").collect::<String>();
    let _ = atomic_write_fsync(&list, text.as_bytes(), 0o644);
}

fn snapshot_for_bundle_rollback(root: &Path, rb_dir: &Path) -> Result<(), String> {
    let _ = fs::remove_dir_all(rb_dir);
    fs::create_dir_all(rb_dir).map_err(|e| format!("mkdir {}: {e}", rb_dir.display()))?;
    let daemon = root.join("usr/sbin/cellcored");
    if daemon.exists() {
        fs::copy(&daemon, rb_dir.join("cellcored"))
            .map_err(|e| format!("snapshot cellcored: {e}"))?;
    }
    let www = root.join("www");
    if www.is_dir() {
        copy_dir_recursive(&www, &rb_dir.join("www"))?;
    }
    let opkg_status = root.join("usr/lib/opkg/status");
    if opkg_status.is_file() {
        fs::copy(&opkg_status, rb_dir.join("opkg-status"))
            .map_err(|e| format!("snapshot opkg status: {e}"))?;
    }
    for (rel, dst_name) in [
        ("etc/init.d/cellcored", "init-procd"),
        ("etc/systemd/system/cellcored.service", "init-systemd"),
        ("etc/init.d/S99cellcored", "init-sysv"),
    ] {
        let p = root.join(rel);
        if p.is_file() {
            let _ = fs::copy(&p, rb_dir.join(dst_name));
        }
    }
    Ok(())
}

fn restore_bundle_snapshot(root: &Path, rb_dir: &Path) -> Result<(), String> {
    let snap_bin = rb_dir.join("cellcored");
    if !snap_bin.is_file() {
        return Err("rollback snapshot has no cellcored binary".into());
    }
    let bin_data = fs::read(&snap_bin).map_err(|e| format!("read snapshot binary: {e}"))?;
    atomic_write_fsync(&root.join("usr/sbin/cellcored"), &bin_data, 0o755)?;
    let snap_www = rb_dir.join("www");
    if snap_www.is_dir() {
        let www_restore = root.join("www.restore");
        let www_prev = root.join("www.restore.prev");
        let www_dst = root.join("www");
        let _ = fs::remove_dir_all(&www_restore);
        let _ = fs::remove_dir_all(&www_prev);
        copy_dir_recursive(&snap_www, &www_restore)?;
        replace_dir_atomic_or_overlay_sync(&www_restore, &www_dst, &www_prev)?;
    }
    let snap_status = rb_dir.join("opkg-status");
    if snap_status.is_file() {
        let data = fs::read(&snap_status).map_err(|e| format!("read snapshot opkg status: {e}"))?;
        atomic_write_fsync(&root.join("usr/lib/opkg/status"), &data, 0o644)?;
    }
    for (snap_name, rel, mode) in [
        ("init-procd", "etc/init.d/cellcored", 0o755),
        ("init-systemd", "etc/systemd/system/cellcored.service", 0o644),
        ("init-sysv", "etc/init.d/S99cellcored", 0o755),
    ] {
        let sp = rb_dir.join(snap_name);
        if sp.is_file()
            && let Ok(data) = fs::read(&sp)
        {
            let _ = atomic_write_fsync(&root.join(rel), &data, mode);
        }
    }
    unsafe {
        libc::sync();
    }
    Ok(())
}

fn spawn_detached_bundle_worker(
    bundle_path: &str,
    allow_downgrade: bool,
    log: &Path,
    stdin: Option<Stdio>,
) -> Result<u32, String> {
    use std::os::unix::process::CommandExt;
    if let Some(parent) = log.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let out = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|e| format!("open {}: {e}", log.display()))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(crate::paths::p("/usr/sbin/cellcored"));
    cmd.args(["upgrade", "--bundle", bundle_path, "--yes"]);
    if allow_downgrade {
        cmd.arg("--allow-downgrade");
    }
    cmd.stdin(stdin.unwrap_or_else(Stdio::null)).stdout(out).stderr(err);
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn bundle worker: {e}"))?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

fn current_installed_version_sync(root: &Path, pkg: &str) -> String {
    if let Ok(status) = fs::read_to_string(root.join("usr/lib/opkg/status"))
        && let Some(v) = newest(&index_versions(&status, pkg))
    {
        return v;
    }
    if let Ok(ver) = fs::read_to_string(root.join("etc/cellcore-rescue/cellcore.version")) {
        let v = ver.trim();
        if !v.is_empty() {
            return v.to_string();
        }
    }
    env!("CARGO_PKG_VERSION").to_string()
}

/// Execute a verified standalone bundle upgrade natively in Rust (zero `opkg`):
/// verify Ed25519 signature + SHA-256 -> snapshot -> atomic stage (`fsync` + `rename`) ->
/// `sync` -> restart via detected init system -> 5-probe health gate -> auto-rollback on failure.
pub fn execute_bundle_upgrade(
    bundle_bytes: &[u8],
    allow_downgrade: bool,
    pubkey_override: Option<&str>,
) -> Result<UpgradeStatus, String> {
    let root_str = installer_root();
    let root = if root_str.is_empty() {
        Path::new("/")
    } else {
        Path::new(&root_str)
    };
    let verified = verify_and_unpack_bundle_with_key(bundle_bytes, pubkey_override)?;
    let target = verified.manifest.version.clone();
    let pkg = verified.manifest.package.clone();
    let from = current_installed_version_sync(root, &pkg);

    match compare_versions(&target, &from) {
        Ordering::Greater => {}
        Ordering::Equal if !allow_downgrade => {
            return Err(format!("Refusing to install {target}: it is already installed"));
        }
        Ordering::Less if !allow_downgrade => {
            return Err(format!(
                "Refusing to install {target}: it is not newer than the installed {from} (use --allow-downgrade)"
            ));
        }
        _ => {}
    }

    let started = now_secs();
    let status_path = crate::paths::p(UPGRADE_STATUS_PATH);
    let mut st = UpgradeStatus {
        state: "running".into(),
        target: target.clone(),
        from: from.clone(),
        started_at: started,
        pid: Some(std::process::id()),
        index_sha256: Some(verified.manifest_sha256.clone()),
        ..Default::default()
    };
    let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);

    let init = detect_init_system(root);
    let wan_before = probe_daemon_native(root, "", true).is_some();
    let rb_dir = root.join(format!("tmp/cellcore-ota-rb.{}", std::process::id()));
    snapshot_for_bundle_rollback(root, &rb_dir)?;

    if let Err(apply_err) = apply_bundle_files(root, &verified, init) {
        let _ = restore_bundle_snapshot(root, &rb_dir);
        let _ = restart_service(init, root);
        let _ = fs::remove_dir_all(&rb_dir);
        st.state = "failed".into();
        st.finished_at = Some(now_secs());
        st.exit_code = Some(1);
        st.installed_after = Some(current_installed_version_sync(root, &pkg));
        st.rollback = Some("ok".into());
        st.message = Some(format!("bundle apply failed ({apply_err}); rolled back to {from}"));
        let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);
        return Ok(st);
    }

    let _ = restart_service(init, root);
    let deadline = if wan_before {
        BUNDLE_HEALTH_DEADLINE_WAN
    } else {
        BUNDLE_HEALTH_DEADLINE
    };
    let target_run = upstream_version(&target);
    let gate_res = run_health_gate_native(
        root,
        target_run,
        wan_before,
        BUNDLE_HEALTH_NEED,
        BUNDLE_HEALTH_INTERVAL,
        deadline,
    );

    match gate_res {
        Ok(_pid) => {
            sync_opkg_file_list(root, &verified);
            // Stage verified rescue bundle only after the 5-probe health gate passes.
            let rescue_dir = root.join("etc/cellcore-rescue");
            let rescue_ver = rescue_dir.join("cellcore.version");
            let rescue_bundle = rescue_dir.join("cellcore-bundle.tar.gz");
            let _ = fs::remove_file(&rescue_ver);
            if atomic_write_fsync(&rescue_bundle, bundle_bytes, 0o644).is_ok() {
                let _ = atomic_write_fsync(&rescue_ver, format!("{target}\n").as_bytes(), 0o644);
                unsafe {
                    libc::sync();
                }
            }
            let _ = fs::remove_dir_all(&rb_dir);
            st.state = "succeeded".into();
            st.finished_at = Some(now_secs());
            st.exit_code = Some(0);
            st.installed_after = Some(target);
            st.rollback = Some("none".into());
            let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);
            Ok(st)
        }
        Err(gate_err) => {
            let rb_applied = restore_bundle_snapshot(root, &rb_dir).is_ok();
            let _ = restart_service(init, root);
            let _ = fs::remove_dir_all(&rb_dir);
            let from_run = upstream_version(&from);
            let rb_healthy = rb_applied
                && run_health_gate_native(
                    root,
                    from_run,
                    false,
                    BUNDLE_HEALTH_NEED,
                    BUNDLE_HEALTH_INTERVAL,
                    BUNDLE_HEALTH_DEADLINE,
                )
                .is_ok();
            st.state = "failed".into();
            st.finished_at = Some(now_secs());
            st.exit_code = Some(1);
            st.installed_after = Some(current_installed_version_sync(root, &pkg));
            if rb_healthy {
                st.rollback = Some("ok".into());
                st.message = Some(format!(
                    "{target} did not pass the health gate ({gate_err}); rolled back to {from}, which is healthy"
                ));
            } else {
                st.rollback = Some("failed".into());
                st.message = Some(format!(
                    "{target} did not pass the health gate ({gate_err}) and ROLLBACK FAILED"
                ));
            }
            let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);
            Ok(st)
        }
    }
}

/// Largest signed bundle the console takes (one is about 4 MB).
pub const BUNDLE_UPLOAD_MAX: usize = 32 * 1024 * 1024;
const BUNDLE_UPLOAD_PATH: &str = "/tmp/cellcore-uploaded-bundle.tar.gz";

/// Check an uploaded bundle's signature and contents, and keep it for [`install_uploaded_bundle`].
/// Nothing that fails the check is stored.
pub fn stage_uploaded_bundle(bytes: &[u8]) -> Result<serde_json::Value, String> {
    if upgrade_running() {
        return Err("An upgrade is running".into());
    }
    let tmp_dir = crate::paths::p("/tmp");
    check_tmpfs_headroom(Path::new(&tmp_dir), bytes.len() as u64)?;
    let v = verify_and_unpack_bundle(bytes)?;
    atomic_write_tmpfs(Path::new(&crate::paths::p(BUNDLE_UPLOAD_PATH)), bytes, 0o600)?;
    let root = installer_root();
    let installed = current_installed_version_sync(Path::new(if root.is_empty() { "/" } else { &root }), &v.manifest.package);
    Ok(serde_json::json!({
        "package": v.manifest.package,
        "version": v.manifest.version,
        "signerKeyId": v.signer_key_id,
        "installedVersion": installed,
    }))
}

/// Install what [`stage_uploaded_bundle`] kept. The signature is checked again on the way in.
pub async fn install_uploaded_bundle(allow_downgrade: bool) -> Result<UpgradeStatus, String> {
    let path = crate::paths::p(BUNDLE_UPLOAD_PATH);
    if !Path::new(&path).exists() {
        return Err("Upload the signed file first".into());
    }
    trigger_verified_bundle_upgrade(&path, allow_downgrade).await
}

/// Trigger a detached native bundle upgrade.
pub async fn trigger_verified_bundle_upgrade(
    bundle_path: &str,
    allow_downgrade: bool,
) -> Result<UpgradeStatus, String> {
    let lock = acquire_upgrade_lock().await?;
    overlay_space_check()?;
    let bytes = fs::read(bundle_path).map_err(|e| format!("read bundle {bundle_path}: {e}"))?;
    let tmp_dir = crate::paths::p("/tmp");
    let _ = fs::create_dir_all(&tmp_dir);
    check_tmpfs_headroom(Path::new(&tmp_dir), bytes.len() as u64)?;
    let verified = verify_and_unpack_bundle(&bytes)?;
    let installer_stdin = lock.for_installer()?;
    let started = now_secs();
    let root_str = installer_root();
    let root = if root_str.is_empty() {
        Path::new("/")
    } else {
        Path::new(&root_str)
    };
    let from = current_installed_version_sync(root, &verified.manifest.package);
    let mut st = UpgradeStatus {
        state: "running".into(),
        target: verified.manifest.version.clone(),
        from,
        started_at: started,
        index_sha256: Some(verified.manifest_sha256.clone()),
        ..Default::default()
    };
    let status_path = crate::paths::p(UPGRADE_STATUS_PATH);
    let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);
    let pid = spawn_detached_bundle_worker(
        bundle_path,
        allow_downgrade,
        Path::new(&crate::paths::p(UPGRADE_LOG_PATH)),
        Some(installer_stdin),
    )?;
    st.pid = Some(pid);
    if read_upgrade_status().is_some_and(|s| s.state == "running") {
        let _ = atomic_write_tmpfs(Path::new(&status_path), &serde_json::to_vec(&st).unwrap_or_default(), 0o644);
    }
    Ok(st)
}

/// CLI entrypoint for `cellctl upgrade --bundle <path> --yes [--allow-downgrade]`.
pub fn run_verified_bundle_upgrade(bundle_path: &str, yes: bool, allow_downgrade: bool) -> i32 {
    if !yes {
        eprintln!("Usage: cellctl upgrade --bundle <path.tar.gz> --yes [--allow-downgrade]");
        return 2;
    }
    let inherited = inherited_upgrade_lock(std::os::fd::AsFd::as_fd(&std::io::stdin()));
    let lock = match inherited.map_or_else(acquire_upgrade_lock_blocking, Ok) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error=upgrade_refused detail={e}");
            return 1;
        }
    };
    if let Err(e) = overlay_space_check() {
        eprintln!("error=upgrade_refused detail={e}");
        return 1;
    }
    let bytes = match fs::read(bundle_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error=bundle_read_failed detail={e}");
            return 1;
        }
    };
    let tmp_dir = crate::paths::p("/tmp");
    let _ = fs::create_dir_all(&tmp_dir);
    if let Err(e) = check_tmpfs_headroom(Path::new(&tmp_dir), bytes.len() as u64) {
        eprintln!("error=upgrade_refused detail={e}");
        return 1;
    }

    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
    let res = execute_bundle_upgrade(&bytes, allow_downgrade, None);
    drop(lock);

    match res {
        Ok(st) if st.state == "succeeded" => {
            println!(
                "ok=1 upgraded_from={} target={} manifest_sha256={}",
                st.from,
                st.target,
                st.index_sha256.as_deref().unwrap_or("none")
            );
            0
        }
        Ok(st) => {
            let rollback = st.rollback.as_deref().unwrap_or("unknown");
            let detail = st.message.as_deref().unwrap_or("upgrade failed");
            eprintln!("error=upgrade_failed rollback={rollback} detail={detail}");
            1
        }
        Err(e) => {
            eprintln!("error=upgrade_refused detail={e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO_PUBKEY: &str = include_str!("../../../feed/usign.pub");
    const REPO_INDEX: &[u8] = include_bytes!("../../../feed/Packages");
    const REPO_INDEX_SIG: &str = include_str!("../../../feed/Packages.sig");
    const PKG: &str = "sdxpinn-cellcore";

    fn b64_encode(data: &[u8]) -> String {
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..=chunk.len() {
                out.push(B64_ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        out
    }

    #[test]
    fn base64_is_strict() {
        assert_eq!(b64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(b64_decode("aGVsbG8").unwrap(), b"hello");
        assert_eq!(b64_decode(&b64_encode(b"hello!")).unwrap(), b"hello!");
        for bad in ["aGVs bG8=", "aGVsbG8*", "a", "aGVsbG9="] {
            assert!(b64_decode(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn opkg_version_ordering() {
        use Ordering::*;
        let cases = [
            ("4.1.0-1", "4.0.0-1", Greater),
            ("4.0.0-1", "4.1.0-1", Less),
            ("3.2.0-1", "4.1.0-1", Less),
            ("4.1.1-1", "4.1.0-1", Greater),
            ("4.10.0-1", "4.9.0-1", Greater),
            ("4.1.0-2", "4.1.0-1", Greater),
            ("4.1.0-01", "4.1.0-1", Equal),
            ("1.0-r10", "1.0-r2", Greater),
            ("1.0~rc1-1", "1.0-1", Less),
            ("1.0~rc1", "1.0~rc2", Less),
            ("1.0~~", "1.0~", Less),
            ("1:1.0-1", "2.0-1", Greater),
            ("0:2.0", "2.0", Equal),
            ("2:0.1", "1:9.9", Greater),
            ("1.0a", "1.0", Greater),
            ("1.0.", "1.0", Greater),
            ("1.0+b1", "1.0a", Greater),
            ("4.1.0", "4.1.0-1", Less),
        ];
        for (a, b, want) in cases {
            assert_eq!(compare_versions(a, b), want, "{a} vs {b}");
            assert_eq!(compare_versions(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn running_version_is_compared_without_the_package_revision() {
        assert_eq!(upstream_version("2.1.1-1"), "2.1.1");
        assert_eq!(upstream_version("1:2.1.1-3"), "2.1.1");
        assert_eq!(upstream_version("2.1.1"), "2.1.1");
        assert!(run_version_matches("2.1.1-1", "2.1.1"));
        assert!(run_version_matches("2.1.1", "2.1.1"));
        assert!(!run_version_matches("2.1.2-1", "2.1.1"));
        assert!(!run_version_matches("2.1.1-1", ""));
        assert!(!run_version_matches("", "2.1.1"));
    }

    #[test]
    fn conf_dir_arch_lines_reads_only_arch_from_conf_files_in_glob_order() {
        let dir = std::env::temp_dir().join(format!("cc-confd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub.conf")).unwrap();
        fs::write(dir.join("arch.conf"), "arch all 1\narch noarch 1\n  arch sdxpinn 2\n").unwrap();
        fs::write(dir.join("customfeeds.conf"), "src/gz CellCore-repo https://feed.example/cc\n").unwrap();
        fs::write(dir.join("distfeeds.conf"), "src/gz openwrt_base https://x\n# arch commented 9\n").unwrap();
        fs::write(dir.join("zz.conf"), "arch aarch64_generic 20\n").unwrap();
        fs::write(dir.join("arch.conf.bak"), "arch stale 1\n").unwrap();
        assert_eq!(
            conf_dir_arch_lines(&dir),
            "arch all 1\narch noarch 1\narch sdxpinn 2\narch aarch64_generic 20\n"
        );
        assert_eq!(conf_dir_arch_lines(&dir.join("missing")), "");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn feed_conf_keeps_base_settings_enforces_check_signature_and_only_our_feed() {
        let base = "dest root /\ndest ram /tmp\nlists_dir ext /var/opkg-lists\noption overlay_root /overlay\noption check_signature\narch all 1\narch aarch64_cortex-a53 10\nsrc/gz openwrt_core https://downloads.openwrt.org/x\n";
        let custom = "# comment\n# src/gz CellCore-repo https://old.example/disabled\nsrc/gz other https://other.example\nsrc/gz CellCore-repo https://feed.example/sdxpinn\n";
        let fc = build_feed_conf(base, custom, FEED_NAME).unwrap();
        assert_eq!(
            fc.conf,
            "dest root /\ndest ram /tmp\noption overlay_root /overlay\noption check_signature\narch all 1\narch aarch64_cortex-a53 10\nlists_dir ext /tmp/cellcore/opkg-lists\nsrc/gz CellCore-repo https://feed.example/sdxpinn\n"
        );
        // The system lists directory is never used: a system `opkg update`
        // cannot change what the OTA installer sees.
        assert_eq!(fc.lists_dir, OTA_LISTS_DIR);
        assert!(!fc.conf.contains("/var/opkg-lists"));
        assert_eq!(fc.feed_url, "https://feed.example/sdxpinn");
        assert!(fc.check_signature);
        assert!(!fc.conf.contains("openwrt_core") && !fc.conf.contains("other"));
        assert!(build_feed_conf(base, "src/gz other https://x\n", FEED_NAME).is_err());

        // Base config lacking `option check_signature` or explicitly disabling it
        // must still produce a feed config with `option check_signature` enabled.
        let fc2 = build_feed_conf("dest root /\noption check_signature 0\n", custom, FEED_NAME).unwrap();
        assert!(fc2.conf.contains("option check_signature\n"));
        assert!(!fc2.conf.contains("check_signature 0"));
        assert!(fc2.check_signature);
    }

    #[test]
    fn pinned_key_is_the_repository_feed_key_and_verifies_the_published_index() {
        // The key compiled into the daemon is the one shipped in feed/usign.pub
        // and written by install.sh / bootstrap.sh.
        let repo_key = REPO_PUBKEY.lines().nth(1).unwrap().trim();
        assert_eq!(repo_key, FEED_PUBKEY_B64);
        let raw = b64_decode(FEED_PUBKEY_B64).unwrap();
        assert_eq!(hex::encode(&raw[2..10]), FEED_KEY_ID);

        // The index published in this repository verifies against it.
        let idx = verify_index(REPO_INDEX, REPO_INDEX_SIG, "https://feed.example/f").unwrap();
        assert_eq!(idx.key_id, FEED_KEY_ID);
        assert_eq!(idx.sha256, hex::encode(Sha256::digest(REPO_INDEX)));
        assert!(newest(&index_versions(&idx.text, PKG)).is_some());
    }

    #[test]
    fn signature_verification_fails_closed() {
        // One changed byte anywhere in the index.
        let mut tampered = REPO_INDEX.to_vec();
        let last = tampered.len() - 2;
        tampered[last] ^= 0x01;
        let err = verify_index(&tampered, REPO_INDEX_SIG, "https://f").unwrap_err();
        assert!(err.contains("does not verify"), "{err}");

        // Appended stanza (the classic "add a newer version" attack).
        let mut appended = REPO_INDEX.to_vec();
        appended.extend_from_slice(b"\nPackage: sdxpinn-cellcore\nVersion: 99.0.0-1\nFilename: evil.ipk\n");
        assert!(verify_index(&appended, REPO_INDEX_SIG, "https://f").is_err());

        // A signature made by another key: refused by key id before any math,
        // even though that key may be trusted in /etc/opkg/keys.
        let sig_line = REPO_INDEX_SIG.lines().nth(1).unwrap().trim();
        let mut blob = b64_decode(sig_line).unwrap();
        blob[2] ^= 0xff;
        let other = format!("untrusted comment: other\n{}\n", b64_encode(&blob));
        let err = verify_index(REPO_INDEX, &other, "https://f").unwrap_err();
        assert!(err.contains("not by the pinned CellCore key"), "{err}");

        // Same key id, corrupted signature bytes.
        let mut blob = b64_decode(sig_line).unwrap();
        blob[40] ^= 0x01;
        let bad = b64_encode(&blob);
        assert!(verify_index(REPO_INDEX, &bad, "https://f").is_err());

        // Malformed or missing signatures.
        for sig in ["", "untrusted comment: x\n", "not base64 !!", "QUJD", "untrusted comment: x\nRWQ=\n"] {
            assert!(verify_index(REPO_INDEX, sig, "https://f").is_err(), "{sig:?}");
        }
        // An empty index never verifies.
        assert!(verify_index(b"", REPO_INDEX_SIG, "https://f").is_err());
    }

    #[test]
    fn opkg_signature_enforcement_is_read_like_opkg_does() {
        assert!(opkg_enforces_signatures("dest root /\noption check_signature\n"));
        assert!(opkg_enforces_signatures("option check_signature 1\n"));
        assert!(opkg_enforces_signatures("  option   check_signature  \n"));
        assert!(!opkg_enforces_signatures("dest root /\n"));
        assert!(!opkg_enforces_signatures("option check_signature 0\n"));
        assert!(!opkg_enforces_signatures("# option check_signature\n"));
        assert!(!opkg_enforces_signatures("option check_signature\noption check_signature 0\n"));
        assert!(!opkg_enforces_signatures("option check_signatures\n"));
    }

    #[test]
    fn parses_verified_pkg_metadata_and_verifies_sha256() {
        let sha = "d9ea545c92bcef89618148e8fbb3d49c5a942ba4fc0405859f1fbf3128a4931e";
        let stanzas = format!(
            "Package: sdxpinn-cellcore\n\
             Version: 1.7.0-1\n\
             Status: install user installed\n\
             \n\
             Package: sdxpinn-cellcore\n\
             Version: 1.8.0-1\n\
             Filename: sdxpinn-cellcore_1.8.0-1_sdxpinn.ipk\n\
             SHA256sum: {sha}\n\
             \n\
             Package: other\n\
             Version: 9.9.9\n"
        );
        let meta = parse_pkg_metadata(&stanzas, "sdxpinn-cellcore", "1.8.0-1").unwrap();
        assert_eq!(meta.filename, "sdxpinn-cellcore_1.8.0-1_sdxpinn.ipk");
        assert_eq!(meta.sha256, sha);
        assert_eq!(index_versions(&stanzas, "sdxpinn-cellcore"), vec!["1.7.0-1".to_string(), "1.8.0-1".to_string()]);
        assert!(index_versions(&stanzas, "sdxpinn").is_empty());

        // Missing version / unsafe filename / bad sha256 must fail closed
        assert!(parse_pkg_metadata(&stanzas, "sdxpinn-cellcore", "1.9.0-1").is_err());
        let bad_fn = format!(
            "Package: sdxpinn-cellcore\nVersion: 1.8.0-1\nFilename: ../evil.ipk\nSHA256sum: {sha}\n"
        );
        assert!(parse_pkg_metadata(&bad_fn, "sdxpinn-cellcore", "1.8.0-1").is_err());
        let bad_sha = "Package: sdxpinn-cellcore\nVersion: 1.8.0-1\nFilename: ok.ipk\nSHA256sum: nothex\n";
        assert!(parse_pkg_metadata(bad_sha, "sdxpinn-cellcore", "1.8.0-1").is_err());

        // Digests stay readable in the audit log.
        let grouped = audit_hash(sha);
        assert_eq!(grouped, "d9ea545c:92bcef89:618148e8:fbb3d49c:5a942ba4:fc040585:9f1fbf31:28a4931e");
        assert_eq!(crate::audit::scrub_value(&grouped), grouped);
        assert_eq!(crate::audit::scrub_value(sha), "<redacted>");
    }

    #[test]
    fn state_and_upgrade_decisions() {
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<String>>();
        assert_eq!(classify(Some("4.1.0-1"), Some("4.1.1-1")), OtaState::UpdateAvailable);
        assert_eq!(classify(Some("4.1.0-1"), Some("4.1.0-1")), OtaState::UpToDate);
        assert_eq!(classify(Some("4.1.0-1"), Some("3.2.0-1")), OtaState::FeedOlder);
        assert_eq!(classify(None, Some("3.2.0-1")), OtaState::Unknown);
        assert_eq!(classify(Some("4.1.0-1"), None), OtaState::Unknown);

        assert_eq!(decide_upgrade(Some("4.1.0-1"), &v(&["4.1.1-1"]), None, false), Ok("4.1.1-1".into()));
        assert!(decide_upgrade(Some("4.1.0-1"), &v(&["3.2.0-1"]), None, false).unwrap_err().contains("not newer"));
        assert!(decide_upgrade(Some("4.1.0-1"), &v(&["4.1.0-1"]), None, false).is_err());
        assert!(decide_upgrade(None, &v(&["4.1.1-1"]), None, false).is_err());
        assert!(decide_upgrade(Some("4.1.0-1"), &v(&["4.1.1-1"]), Some("4.1.2-1"), false).is_err());
        assert!(decide_upgrade(Some("4.1.0-1"), &v(&["4.1.1-1"]), Some("4.1.1-1"), false).is_ok());

        // A downgrade needs the explicit flag; reinstalling the same version
        // is refused either way, and the flag never bypasses the other checks.
        assert_eq!(decide_upgrade(Some("4.1.0-1"), &v(&["3.2.0-1"]), None, true), Ok("3.2.0-1".into()));
        assert!(decide_upgrade(Some("4.1.0-1"), &v(&["4.1.0-1"]), None, true).unwrap_err().contains("already installed"));
        assert!(decide_upgrade(None, &v(&["3.2.0-1"]), None, true).is_err());
        assert!(decide_upgrade(Some("4.1.0-1"), &v(&["3.2.0-1"]), Some("3.1.0-1"), true).is_err());
        assert_eq!(decide_upgrade(Some("4.1.0-1"), &v(&["4.1.1-1"]), None, true), Ok("4.1.1-1".into()));
    }

    #[test]
    fn plan_is_derived_only_from_the_verified_index() {
        let idx = verify_index(REPO_INDEX, REPO_INDEX_SIG, "https://feed.example/f/").unwrap();
        let available = newest(&index_versions(&idx.text, PKG)).unwrap();
        let plan = plan_from_index(&idx, PKG, Some("0.0.1-1"), None, false).unwrap();
        assert_eq!(plan.target, available);
        assert_eq!(plan.from, "0.0.1-1");
        assert_eq!(plan.index_sha256, idx.sha256);
        assert_eq!(plan.ipk_url, format!("https://feed.example/f/{}", plan.meta.filename));
        let expected = parse_pkg_metadata(&idx.text, PKG, &available).unwrap();
        assert_eq!(plan.meta, expected);

        // Installer arguments: the hash and file name come from the index,
        // the running versions are the package versions without revision.
        let args = plan.installer_args("/s", 7, "");
        assert_eq!(args.len(), 14);
        assert_eq!(args[13], idx.sha256);
        assert_eq!(args[7], expected.sha256);
        assert_eq!(args[8], expected.filename);
        assert_eq!(args[9], upstream_version(&available));
        assert_eq!(args[10], "0.0.1");
        assert_eq!(args[11], "0");
        assert_eq!(args[12], "");

        // Not newer: refused unless forced.
        assert!(plan_from_index(&idx, PKG, Some("999.0.0-1"), None, false).is_err());
        let down = plan_from_index(&idx, PKG, Some("999.0.0-1"), None, true).unwrap();
        assert_eq!(down.installer_args("/s", 7, "")[11], "1");
        // A version the index does not offer.
        assert!(plan_from_index(&idx, PKG, Some("0.0.1-1"), Some("0.0.2-1"), false).is_err());
        // A package the index does not offer.
        assert!(plan_from_index(&idx, "sdxpinn-other", Some("0.0.1-1"), None, false).is_err());
    }

    #[test]
    fn a_downgrade_can_name_any_version_the_verified_index_lists() {
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<String>>();
        let offered = v(&["3.0.0-0", "2.1.1-0"]);
        // the newest is still what an upgrade installs
        assert_eq!(decide_upgrade(Some("2.1.1-0"), &offered, None, false), Ok("3.0.0-0".into()));
        // an upgrade cannot pick the older entry
        assert!(decide_upgrade(Some("2.0.0-0"), &offered, Some("2.1.1-0"), false).is_err());
        // rollback to N-1 by name, only with the downgrade flag
        assert_eq!(decide_upgrade(Some("3.0.0-0"), &offered, Some("2.1.1-0"), true), Ok("2.1.1-0".into()));
        assert!(decide_upgrade(Some("3.0.0-0"), &offered, Some("2.1.1-0"), false).is_err());
        // a version the index does not list is refused, even with the flag
        let e = decide_upgrade(Some("3.0.0-0"), &offered, Some("2.0.0-0"), true).unwrap_err();
        assert!(e.contains("offers only 3.0.0-0, 2.1.1-0"), "{e}");
        // the flag does not reinstall the running version nor install a newer N-1 as a "downgrade"
        assert!(decide_upgrade(Some("2.1.1-0"), &offered, Some("2.1.1-0"), true).unwrap_err().contains("already installed"));
        assert!(decide_upgrade(Some("2.0.0-0"), &offered, Some("2.1.1-0"), true).unwrap_err().contains("newer than the installed"));
        // naming the newest with the flag behaves like before (upgrade if newer)
        assert_eq!(decide_upgrade(Some("2.1.1-0"), &offered, Some("3.0.0-0"), true), Ok("3.0.0-0".into()));

        // the plan pins the N-1 file and hash from the index
        let text = "Package: sdxpinn-cellcore\nVersion: 3.0.0-0\nSHA256sum: 3333333333333333333333333333333333333333333333333333333333333333\nFilename: sdxpinn-cellcore_3.0.0-0_aarch64_cortex-a53.ipk\n\nPackage: sdxpinn-cellcore\nVersion: 2.1.1-0\nSHA256sum: 2222222222222222222222222222222222222222222222222222222222222222\nFilename: sdxpinn-cellcore_2.1.1-0_aarch64_cortex-a53.ipk\n\n";
        let idx = VerifiedIndex { text: text.into(), sha256: "ab".repeat(32), key_id: FEED_KEY_ID.into(), feed_url: "https://f/cc".into() };
        let plan = plan_from_index(&idx, PKG, Some("3.0.0-0"), Some("2.1.1-0"), true).unwrap();
        assert_eq!(plan.target, "2.1.1-0");
        assert_eq!(plan.meta.sha256, "2".repeat(64));
        assert_eq!(plan.ipk_url, "https://f/cc/sdxpinn-cellcore_2.1.1-0_aarch64_cortex-a53.ipk");
        assert_eq!(plan.installer_args("/s", 1, "")[11], "1");
        assert!(plan_from_index(&idx, PKG, Some("3.0.0-0"), Some("2.1.1-0"), false).is_err());
        // the check record lists both, newest first
        let rec = record_for(PKG, &Ok(idx));
        assert_eq!(rec.available_version.as_deref(), Some("3.0.0-0"));
        assert_eq!(rec.available_versions, v(&["3.0.0-0", "2.1.1-0"]));
    }

    #[test]
    fn opkg_list_parsing() {
        let out = "sdxpinn-cellcore - 4.1.0-1 - CellCore\nsdxpinn-cellcore-extra - 9.9 - x\nsdxpinn-cellcore - 4.1.1-1\n";
        let v = parse_opkg_versions(out, "sdxpinn-cellcore");
        assert_eq!(v, vec!["4.1.0-1".to_string(), "4.1.1-1".to_string()]);
        assert_eq!(newest(&v).as_deref(), Some("4.1.1-1"));
        assert!(parse_opkg_versions("", "x").is_empty());
    }

    #[test]
    fn upgrade_state_machine() {
        assert_eq!(effective_upgrade_status(None, |_| true, None).state, "idle");
        let running = UpgradeStatus {
            state: "running".into(),
            target: "4.1.1-1".into(),
            from: "4.1.0-1".into(),
            pid: Some(4242),
            ..Default::default()
        };
        // installer alive -> still running
        assert_eq!(effective_upgrade_status(Some(running.clone()), |_| true, Some("4.1.0-1")).state, "running");
        // installer gone and target installed (daemon restarted mid-way) -> succeeded
        let s = effective_upgrade_status(Some(running.clone()), |_| false, Some("4.1.1-1"));
        assert_eq!(s.state, "succeeded");
        // installer gone, version unchanged -> failed, not "running" forever
        let f = effective_upgrade_status(Some(running), |_| false, Some("4.1.0-1"));
        assert_eq!(f.state, "failed");
        assert!(f.message.is_some());
        // a final record written by the installer is reported as-is
        let done = UpgradeStatus { state: "failed".into(), exit_code: Some(255), ..Default::default() };
        assert_eq!(effective_upgrade_status(Some(done.clone()), |_| false, None), done);
    }

    #[test]
    fn installer_runs_detached_in_its_own_session() {
        let dir = std::env::temp_dir().join(format!("qm-ota-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("log");
        let marker = dir.join("sid");
        let script = r#"echo "$$ $(cut -d' ' -f6 /proc/$$/stat)" > "$1"; echo hello"#;
        let pid = spawn_detached(script, &[marker.to_str().unwrap()], &log, None).unwrap();
        for _ in 0..100 {
            if fs::read_to_string(&marker).is_ok_and(|s| !s.trim().is_empty()) && fs::read_to_string(&log).is_ok_and(|s| s.contains("hello")) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let text = fs::read_to_string(&marker).unwrap();
        let mut it = text.split_whitespace();
        let (p, sid) = (it.next().unwrap(), it.next().unwrap());
        assert_eq!(p, pid.to_string());
        assert_eq!(sid, pid.to_string(), "installer must lead its own session");
        assert!(fs::read_to_string(&log).unwrap().contains("hello"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn boot_repair_turns_opkg_signature_checking_on_once() {
        let sbx = crate::paths::TestSandbox::new("ota-sigrepair");
        // No opkg.conf: nothing to repair, nothing created.
        assert_eq!(ensure_opkg_signature_checking(), Ok(false));
        assert!(!sbx.root.join("etc/opkg.conf").exists());

        for (before, changed) in [
            ("dest root /\narch all 1\n", true),
            ("dest root /\noption check_signature 0\noption overlay_root /overlay\n", true),
            ("option check_signature\noption check_signature 0\n", true),
            ("dest root /\noption check_signature\n", false),
            ("option check_signature 1\ndest root /\n", false),
        ] {
            let path = sbx.write("/etc/opkg.conf", before);
            assert_eq!(ensure_opkg_signature_checking(), Ok(changed), "{before:?}");
            let after = fs::read_to_string(&path).unwrap();
            assert!(opkg_enforces_signatures(&after), "{after:?}");
            if changed {
                assert_eq!(after.matches("check_signature").count(), 1, "{after:?}");
                for kept in before.lines().filter(|l| !l.contains("check_signature")) {
                    assert!(after.lines().any(|l| l == kept), "lost {kept:?} from {after:?}");
                }
            } else {
                assert_eq!(after, before, "an already correct file is not rewritten");
            }
            // A second run is a no-op.
            assert_eq!(ensure_opkg_signature_checking(), Ok(false));
        }
        let left: Vec<_> = fs::read_dir(sbx.root.join("etc")).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left.len(), 1, "no temp file left behind: {left:?}");
    }

    #[test]
    fn other_feeds_are_listed_without_the_cellcore_feed() {
        let sbx = crate::paths::TestSandbox::new("ota-otherfeeds");
        assert!(other_configured_feeds().is_empty());
        sbx.write("/etc/opkg.conf", "dest root /\nsrc/gz inline https://a.example/x\n# src/gz off https://a.example/off\n");
        sbx.write("/etc/opkg/customfeeds.conf", "src/gz CellCore-repo https://feed.example/cc\nsrc/gz mine https://b.example/y\n");
        sbx.write("/etc/opkg/distfeeds.conf", "src/gz openwrt_base https://c.example/base\nsrc mine https://b.example/dup\nsrc/gz broken\n");
        sbx.write("/etc/opkg/keys/abcd", "src/gz notaconf https://d.example\n");
        assert_eq!(other_configured_feeds(), ["inline", "mine", "openwrt_base"]);
    }

    #[test]
    fn validate_feed_url_requires_https_or_private_local_http() {
        assert!(validate_feed_url("https://raw.githubusercontent.com/org/repo/main/feed").is_ok());
        assert!(validate_feed_url("https://raw.githubusercontent.com/org/repo/staging/feed").is_ok());
        assert!(validate_feed_url("http://127.0.0.1:8000/feed").is_ok());
        assert!(validate_feed_url("http://localhost:8080/feed").is_ok());
        assert!(validate_feed_url("http://[::1]:8080/feed").is_ok());
        assert!(validate_feed_url("http://192.168.1.50/feed").is_ok());
        assert!(validate_feed_url("http://10.0.0.5:8080/feed").is_ok());
        assert!(validate_feed_url("http://172.16.4.2/feed").is_ok());

        // Public plain HTTP and non-HTTP(S) schemes must be rejected
        assert!(validate_feed_url("http://example.com/feed").is_err());
        assert!(validate_feed_url("http://8.8.8.8/feed").is_err());
        assert!(validate_feed_url("http://172.32.0.1/feed").is_err());
        assert!(validate_feed_url("http://127.0.0.1@evil.com/feed").is_err());
        assert!(validate_feed_url("ftp://example.com/feed").is_err());
        assert!(validate_feed_url("file:///etc/passwd").is_err());
        assert!(validate_feed_url("https://example.com/a'b").is_err());
    }

    // -- Feed download + verification against fake tools ---------------------

    /// A sandbox whose `curl` serves `Packages` / `Packages.sig` from files and
    /// whose `opkg list-installed` reports `installed`.
    fn feed_sandbox(tag: &str, index: &[u8], sig: &str, installed: &str) -> crate::paths::TestSandbox {
        let env = crate::paths::TestSandbox::new(tag);
        env.write("/etc/opkg.conf", "dest root /\noption check_signature\narch all 1\n");
        env.write("/etc/opkg/customfeeds.conf", "src/gz CellCore-repo https://ota-feed.example/cc\n");
        let idx = env.write("/srv/Packages", index);
        let sg = env.write("/srv/Packages.sig", sig);
        env.write_exec(
            "/bin/curl",
            &format!(
                "#!/bin/sh\nfor a in \"$@\"; do url=\"$a\"; done\ncase \"$url\" in\n  https://ota-feed.example/cc/Packages) cat '{}';;\n  https://ota-feed.example/cc/Packages.sig) cat '{}';;\n  *) echo \"unexpected url $url\" >&2; exit 22;;\nesac\n",
                idx.display(),
                sg.display()
            ),
        );
        env.write_exec(
            "/bin/opkg",
            &format!("#!/bin/sh\n[ \"$1\" = list-installed ] && echo \"sdxpinn-cellcore - {installed} - CellCore\"\nexit 0\n"),
        );
        env
    }

    #[tokio::test]
    async fn check_downloads_and_verifies_the_index_with_the_pinned_key() {
        let env = feed_sandbox("ota-check-ok", REPO_INDEX, REPO_INDEX_SIG, "0.0.1-1");
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let (rec, idx) = check_feed_for(PKG).await;
                assert!(rec.ok, "{rec:?}");
                assert_eq!(rec.signature_verified, Some(true));
                assert_eq!(rec.signer_key_id.as_deref(), Some(FEED_KEY_ID));
                assert_eq!(rec.index_sha256, Some(hex::encode(Sha256::digest(REPO_INDEX))));
                let idx = idx.unwrap();
                assert_eq!(idx.feed_url, "https://ota-feed.example/cc");
                assert_eq!(rec.available_version, newest(&index_versions(&idx.text, PKG)));

                // The status view reads the verified record; no opkg list call.
                let info = ota_info(PKG, "0.0.1").await;
                assert_eq!(info["availableVersion"], serde_json::json!(rec.available_version));
                assert_eq!(info["updateAvailable"], true);
                assert_eq!(info["signatureVerified"], true);
                assert_eq!(info["lastChecked"], rec.checked_at);

                // And the plan is bound to those bytes.
                let plan = plan_verified_upgrade(PKG, None, false).await.unwrap();
                assert_eq!(Some(plan.index_sha256.clone()), rec.index_sha256);
                assert!(plan.ipk_url.starts_with("https://ota-feed.example/cc/sdxpinn-cellcore_"));
            })
            .await;
    }

    #[tokio::test]
    async fn upgrade_is_refused_when_the_index_does_not_verify() {
        // A feed host (or MITM) serving a changed index with the old signature.
        let mut tampered = REPO_INDEX.to_vec();
        tampered.extend_from_slice(b"\nPackage: sdxpinn-cellcore\nVersion: 99.0.0-1\nFilename: sdxpinn-cellcore_99.0.0-1_sdxpinn.ipk\nSHA256sum: 0000000000000000000000000000000000000000000000000000000000000000\n");
        let env = feed_sandbox("ota-check-bad", &tampered, REPO_INDEX_SIG, "0.0.1-1");
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let rec = check_feed().await;
                assert!(!rec.ok);
                assert_eq!(rec.signature_verified, Some(false));
                assert!(rec.available_version.is_none() && rec.index_sha256.is_none());
                let err = plan_verified_upgrade(PKG, None, false).await.unwrap_err();
                assert!(err.contains("does not verify"), "{err}");
                let err = trigger_verified_self_upgrade(PKG, None, false).await.unwrap_err();
                assert!(err.contains("does not verify"), "{err}");
                // Nothing was started and the view offers nothing.
                assert!(read_upgrade_status().is_none());
                let info = ota_info(PKG, "0.0.1").await;
                assert!(info["availableVersion"].is_null());
                assert_eq!(info["updateAvailable"], false);
                assert_eq!(info["signatureVerified"], false);
            })
            .await;
    }

    #[tokio::test]
    async fn a_stale_good_verdict_never_authorises_an_upgrade() {
        // An earlier check passed and its record is still on disk; the feed
        // now serves something that does not verify. The upgrade must use the
        // fresh result, not the stored one.
        let env = feed_sandbox("ota-stale", b"Package: sdxpinn-cellcore\nVersion: 99.0.0-1\n", REPO_INDEX_SIG, "0.0.1-1");
        env.write(
            CHECK_STATE_PATH,
            r#"{"checkedAt":1700000000,"ok":true,"signatureVerified":true,"package":"sdxpinn-cellcore","availableVersion":"99.0.0-1"}"#,
        );
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                assert!(plan_verified_upgrade(PKG, None, false).await.is_err());
                let rec = read_check_record().unwrap();
                assert!(!rec.ok && rec.signature_verified == Some(false));
            })
            .await;
    }

    #[tokio::test]
    async fn downgrade_is_refused_unless_forced() {
        let env = feed_sandbox("ota-downgrade", REPO_INDEX, REPO_INDEX_SIG, "999.0.0-1");
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let err = plan_verified_upgrade(PKG, None, false).await.unwrap_err();
                assert!(err.contains("not newer"), "{err}");
                let plan = plan_verified_upgrade(PKG, None, true).await.unwrap();
                assert!(plan.allow_downgrade);
                assert_eq!(plan.from, "999.0.0-1");
            })
            .await;
    }

    #[tokio::test]
    async fn oversized_or_failed_downloads_fail_closed() {
        let big = vec![b'a'; MAX_INDEX_BYTES + 10];
        let env = feed_sandbox("ota-big", &big, REPO_INDEX_SIG, "0.0.1-1");
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let err = fetch_verified_index().await.unwrap_err();
                assert!(err.contains("larger than"), "{err}");
            })
            .await;
        let env = feed_sandbox("ota-dlfail", REPO_INDEX, REPO_INDEX_SIG, "0.0.1-1");
        env.write_exec("/bin/curl", "#!/bin/sh\necho 'curl: (22) 404' >&2\nexit 22\n");
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let err = fetch_verified_index().await.unwrap_err();
                assert!(err.contains("Feed index download failed"), "{err}");
            })
            .await;
    }

    // -- One upgrade at a time ------------------------------------------------

    #[tokio::test]
    async fn the_upgrade_lock_is_exclusive_and_follows_the_installer() {
        let env = crate::paths::TestSandbox::new("ota-lock");
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let lock = acquire_upgrade_lock().await.unwrap();
                let err = acquire_upgrade_lock().await.unwrap_err();
                assert!(err.contains("already running"), "{err}");

                // Handed to an installer as stdin, it stays held after the
                // starter lets go (the daemon is restarted by the upgrade) and
                // is released when the installer exits, without any cleanup.
                let release = env.root.join("release");
                env.write_exec("/bin/sh", "#!/bin/sh\nexec /bin/sh \"$@\"\n");
                let script = r#"while [ ! -e "$1" ]; do sleep 0.05; done"#;
                let stdin = lock.for_installer().unwrap();
                let pid = spawn_detached(script, &[release.to_str().unwrap()], &env.root.join("log"), Some(stdin)).unwrap();
                drop(lock);
                let err = acquire_upgrade_lock().await.unwrap_err();
                assert!(err.contains("already running"), "{err}");
                fs::write(&release, b"").unwrap();
                let mut got = None;
                for _ in 0..100 {
                    if !pid_alive(pid) {
                        got = acquire_upgrade_lock().await.ok();
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                assert!(got.is_some(), "the lock must be free once the installer has exited");
            })
            .await;
    }

    #[tokio::test]
    async fn an_installer_started_by_the_daemon_uses_the_lock_it_was_given() {
        use std::os::fd::AsFd;
        let env = crate::paths::TestSandbox::new("ota-lock-given");
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let lock = acquire_upgrade_lock().await.unwrap();
                let stdin = lock.file.try_clone().unwrap();
                drop(lock);
                let mine = inherited_upgrade_lock(stdin.as_fd()).expect("held through stdin");
                assert!(acquire_upgrade_lock().await.is_err(), "nobody else gets it meanwhile");
                // Another process's stdin: some other file, or the lock file without the lock.
                let other = fs::File::open("/dev/null").unwrap();
                assert!(inherited_upgrade_lock(other.as_fd()).is_none());
                let unlocked = fs::File::open(crate::paths::p(UPGRADE_LOCK_PATH)).unwrap();
                assert!(inherited_upgrade_lock(unlocked.as_fd()).is_none());
                drop((mine, stdin));
                assert!(acquire_upgrade_lock().await.is_ok());
            })
            .await;
    }

    #[tokio::test]
    async fn a_second_upgrade_request_during_the_feed_fetch_starts_nothing() {
        // The index download takes a while (cellular); a second request
        // arrives in that window. Exactly one installer may be started.
        let env = feed_sandbox("ota-two", REPO_INDEX, REPO_INDEX_SIG, "0.0.1-1");
        let curl = fs::read_to_string(env.root.join("bin/curl")).unwrap();
        env.write_exec("/bin/curl", &curl.replacen("#!/bin/sh\n", "#!/bin/sh\nsleep 1\n", 1));
        // The installer's own tools: a download that fails, so the script
        // ends by itself with nothing installed.
        env.write_exec("/bin/sh", &format!("#!/bin/sh\nPATH=\"{}/bin:$PATH\"; export PATH\nexec /bin/sh \"$@\"\n", env.root.display()));
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let (a, b) = tokio::join!(
                    trigger_verified_self_upgrade(PKG, None, false),
                    trigger_verified_self_upgrade(PKG, None, false)
                );
                let (started, refused) = match (a, b) {
                    (Ok(st), Err(e)) | (Err(e), Ok(st)) => (st, e),
                    other => panic!("exactly one request may start an installer: {other:?}"),
                };
                assert!(refused.contains("already running"), "{refused}");
                assert_eq!(started.state, "running");
                let pid = started.pid.unwrap();
                for _ in 0..200 {
                    if !pid_alive(pid) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                assert!(!pid_alive(pid), "installer did not finish");
                // One installer ran: one download line in the log, one result.
                let log = fs::read_to_string(crate::paths::p(UPGRADE_LOG_PATH)).unwrap();
                assert_eq!(log.matches("pinned OTA download").count(), 1, "{log}");
                let st = read_upgrade_status().unwrap();
                assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("none")), "{log}");
                assert_eq!(st.index_sha256, started.index_sha256);
                // And the lock is free again for the next attempt.
                assert!(acquire_upgrade_lock().await.is_ok());
            })
            .await;
    }

    // -- The installer script, executed against fake tools --------------------

    struct Installer {
        dir: std::path::PathBuf,
        ipk: Vec<u8>,
    }

    /// opkg against a fake root. The installed version is the content of
    /// `usr/lib/opkg/status` and the daemon "binary" carries a `# build=`
    /// line, so a snapshot restore (plain file copies) really brings the old
    /// version back. `install_fails` fails before anything is changed;
    /// `install_breaks` replaces the daemon and then fails.
    const FAKE_OPKG: &str = r##"#!/bin/sh
st="$FAKE_STATE"; root="$st/.."
echo "opkg $*" >> "$st/opkg.log"
[ -n "$OPKG_CONF_DIR" ] && echo "conf_dir $OPKG_CONF_DIR" >> "$st/opkg.log"
[ "$1" = "-f" ] && shift 2
bump_pid() { echo $(( $(cat "$st/pid") + 1 )) > "$st/pid"; }
# put <package version> <daemon version>: unpack, record, postinst restart.
put() { echo "# build=$2" >> "$root/usr/sbin/cellcored"; echo "$1" > "$root/usr/lib/opkg/status"; echo "$2" > "$st/running"; bump_pid; }
case "$1" in
  list-installed) echo "sdxpinn-cellcore - $(cat "$root/usr/lib/opkg/status") - CellCore" ;;
  install)
    for a in "$@"; do last="$a"; done
    case "$last" in
      */cellcore.ipk)
        [ -f "$st/rescue_install_fails" ] && exit 1
        put "$(cat "$st/rescue_pkg")" "$(cat "$st/rescue_run")" ;;
      *)
        [ -f "$st/install_fails" ] && exit 1
        [ -f "$st/install_breaks" ] && { echo "# build=$(cat "$st/target_run")" >> "$root/usr/sbin/cellcored"; exit 1; }
        put "$(cat "$st/target_pkg")" "$(cat "$st/target_run")" ;;
    esac ;;
esac
exit 0
"##;

    /// The init script: the daemon that comes up is the one on disk.
    const FAKE_INITD: &str = r#"#!/bin/sh
st="$FAKE_STATE"
echo "init $*" >> "$st/init.log"
sed -n 's/^# build=//p' "$st/../usr/sbin/cellcored" | tail -n 1 > "$st/running"
echo $(( $(cat "$st/pid") + 1 )) > "$st/pid"
exit 0
"#;

    /// `cp` that cannot write the daemon into the snapshot directory while
    /// `snapshot_fails` is set (a full /tmp), and is the real `cp` otherwise.
    const FAKE_CP: &str = r#"#!/bin/sh
if [ -f "$FAKE_STATE/snapshot_fails" ]; then
  for a in "$@"; do case "$a" in */cellcore-ota-rb.*/cellcored) exit 1 ;; esac; done
fi
exec /bin/cp "$@"
"#;

    /// `cellcored verify`: behaviour is chosen per running version through
    /// `mode_<version>`: healthy | down | crashloop | once | legacy.
    const FAKE_DAEMON: &str = r#"#!/bin/sh
st="$FAKE_STATE"
want=""; legacy_args=1; expect_wan=0
while [ $# -gt 0 ]; do
  case "$1" in
    --expect-version) want="$2"; legacy_args=0; shift ;;
    --timeout) legacy_args=0; shift ;;
    --expect-wan) expect_wan="$2"; shift ;;
  esac
  shift
done
run=$(cat "$st/running")
echo "$expect_wan" >> "$st/expect_wan_$run"
wan=$(cat "$st/wan_$run" 2>/dev/null || echo 1)
# wan_up_after_<version> = N: the WAN comes up from the Nth probe on
if [ -f "$st/wan_up_after_$run" ]; then
  k=$(( $(cat "$st/wanprobes_$run" 2>/dev/null || echo 0) + 1 )); echo "$k" > "$st/wanprobes_$run"
  [ "$k" -ge "$(cat "$st/wan_up_after_$run")" ] && wan=1 || wan=0
fi
mode=$(cat "$st/mode_$run" 2>/dev/null || echo healthy)
n=$(( $(cat "$st/probes_$run" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$st/probes_$run"
case "$mode" in
  down) exit 1 ;;
  crashloop) echo $(( $(cat "$st/pid") + 1 )) > "$st/pid" ;;
  once) [ "$n" -le 1 ] || exit 1 ;;
  legacy) [ "$legacy_args" -eq 1 ] || { echo "error=invalid_args" >&2; exit 2; }
          [ "$expect_wan" = "1" ] && [ "$wan" != "1" ] && { echo "error=wan_down" >&2; exit 1; }
          echo "ok=1 version=$run wan_up=$wan iface=rmnet_data0"; exit 0 ;;
esac
if [ -n "$want" ] && [ "$want" != "$run" ]; then echo "error=version_mismatch" >&2; exit 1; fi
if [ "$expect_wan" = "1" ] && [ "$wan" != "1" ]; then echo "error=wan_down version=$run wan_up=0" >&2; exit 1; fi
echo "ok=1 version=$run pid=$(cat "$st/pid") wan_up=$wan iface=rmnet_data0"
"#;

    impl Installer {
        fn new(tag: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("qm-ota-inst-{tag}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let me = Self { dir, ipk: b"new-ipk-bytes".to_vec() };
            for d in ["bin", "state", "usr/sbin", "usr/lib/opkg", "etc/init.d", "etc/cellcore-rescue", "tmp", "www", "feed"] {
                fs::create_dir_all(me.dir.join(d)).unwrap();
            }
            me.exec("bin/opkg", FAKE_OPKG);
            me.exec(
                "bin/curl",
                "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = \"-o\" ] && out=\"$2\"; shift; done\n[ -f \"$FAKE_STATE/download_fails\" ] && exit 22\ncp \"$FAKE_STATE/../feed/new.ipk\" \"$out\"\n",
            );
            // Each `date +%s` advances a fake clock by 5 s; sleeps are instant.
            me.exec(
                "bin/date",
                "#!/bin/sh\nif [ \"$1\" = \"+%s\" ]; then t=$(( $(cat \"$FAKE_STATE/clock\") + 5 )); echo \"$t\" > \"$FAKE_STATE/clock\"; echo \"$t\"; else echo T; fi\n",
            );
            me.exec("bin/sleep", "#!/bin/sh\nexit 0\n");
            me.exec("bin/sync", "#!/bin/sh\nexit 0\n");
            me.exec("bin/cp", FAKE_CP);
            me.exec("usr/sbin/cellcored", &format!("{FAKE_DAEMON}# build=3.0.0\n"));
            me.exec("etc/init.d/cellcored", FAKE_INITD);
            fs::write(me.dir.join("feed/new.ipk"), &me.ipk).unwrap();
            fs::write(me.dir.join("usr/lib/opkg/status"), "3.0.0-1\n").unwrap();
            // The staged rescue package is the running version, as after an
            // OTA or bootstrap.sh install of 3.0.0-1.
            fs::write(me.dir.join("etc/cellcore-rescue/cellcore.ipk"), b"old-rescue").unwrap();
            fs::write(me.dir.join("etc/cellcore-rescue/cellcore.version"), "3.0.0-1\n").unwrap();
            for (k, v) in [
                ("clock", "1000"),
                ("pid", "100"),
                ("running", "3.0.0"),
                ("rescue_pkg", "3.0.0-1"),
                ("rescue_run", "3.0.0"),
                ("target_pkg", "3.1.0-1"),
                ("target_run", "3.1.0"),
            ] {
                me.state(k, v);
            }
            me
        }

        fn exec(&self, rel: &str, body: &str) {
            crate::paths::write_executable(&self.dir.join(rel), body);
        }

        fn state(&self, key: &str, value: &str) {
            fs::write(self.dir.join("state").join(key), value).unwrap();
        }

        fn read(&self, rel: &str) -> String {
            fs::read_to_string(self.dir.join(rel)).unwrap_or_default()
        }

        fn rescue(&self) -> Vec<u8> {
            fs::read(self.dir.join("etc/cellcore-rescue/cellcore.ipk")).unwrap_or_default()
        }

        /// Run the real INSTALL_SCRIPT with this directory as its root.
        fn run(&self, expected_sha: &str, allow_downgrade: bool) -> (UpgradeStatus, String) {
            let root = self.dir.to_str().unwrap();
            let status = format!("{root}/status.json");
            let plan = UpgradePlan {
                pkg: PKG.into(),
                target: "3.1.0-1".into(),
                from: "3.0.0-1".into(),
                meta: VerifiedPkgMeta {
                    package: PKG.into(),
                    version: "3.1.0-1".into(),
                    filename: "sdxpinn-cellcore_3.1.0-1_sdxpinn.ipk".into(),
                    sha256: expected_sha.into(),
                },
                ipk_url: "https://ota-feed.example/cc/sdxpinn-cellcore_3.1.0-1_sdxpinn.ipk".into(),
                index_sha256: "ab".repeat(32),
                allow_downgrade,
            };
            let mut args = plan.installer_args(&status, 42, root);
            args[5] = format!("{root}/feed.conf");
            let path = format!("{root}/bin:{}", std::env::var("PATH").unwrap_or_default());
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(INSTALL_SCRIPT)
                .arg("qm-ota-test")
                .args(&args)
                .env("PATH", path)
                .env("FAKE_STATE", format!("{root}/state"))
                .output()
                .expect("run installer");
            let log = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            let st: UpgradeStatus = serde_json::from_str(&self.read("status.json"))
                .unwrap_or_else(|e| panic!("status json: {e}\n{log}"));
            (st, log)
        }

        fn good_sha(&self) -> String {
            hex::encode(Sha256::digest(&self.ipk))
        }
    }

    impl Drop for Installer {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn installer_succeeds_only_after_consecutive_answers_at_the_target_version() {
        let t = Installer::new("ok");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!(st.state, "succeeded", "{log}");
        assert_eq!(st.rollback.as_deref(), Some("none"));
        assert_eq!(st.installed_after.as_deref(), Some("3.1.0-1"));
        assert_eq!(st.exit_code, Some(0));
        assert_eq!((st.target.as_str(), st.from.as_str(), st.started_at), ("3.1.0-1", "3.0.0-1", 42));
        // The finished record still says which verified index it came from.
        assert_eq!(st.index_sha256, Some("ab".repeat(32)));
        // Five answers from the same pid were required.
        assert_eq!(t.read("state/probes_3.1.0").trim(), "5", "{log}");
        // The rescue package is the new, proven package, labelled as such.
        assert_eq!(t.rescue(), t.ipk);
        assert_eq!(t.read("etc/cellcore-rescue/cellcore.version").trim(), "3.1.0-1");
        let opkg = t.read("state/opkg.log");
        assert!(opkg.contains(&format!("opkg -f {}/feed.conf install {}/tmp/", t.dir.display(), t.dir.display())), "{opkg}");
        // The feed-only install never loads /etc/opkg/*.conf (duplicate src).
        assert!(opkg.contains(&format!("conf_dir {}/tmp/cellcore-ota-confd.", t.dir.display())), "{opkg}");
        assert!(!opkg.contains("--force-downgrade"), "{opkg}");
        assert!(!opkg.contains("upgrade"), "{opkg}");
    }

    #[test]
    fn a_build_that_breaks_the_cellular_wan_is_rolled_back_when_the_wan_was_up() {
        let t = Installer::new("wanbreak");
        t.state("wan_3.1.0", "0");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!(st.state, "failed", "{log}");
        assert_eq!(st.rollback.as_deref(), Some("ok"), "{log}");
        assert!(log.contains("WAN before the upgrade: up"), "{log}");
        assert!(log.contains("with the WAN up"), "{log}");
        assert!(st.message.as_deref().unwrap_or_default().contains("did not pass the health gate"), "{st:?}");
        // the broken build never becomes the rescue package
        assert_eq!(t.rescue(), b"old-rescue");
        assert_eq!(t.read("etc/cellcore-rescue/cellcore.version").trim(), "3.0.0-1");
        // every probe of the new build asked for the WAN
        let asked = t.read("state/expect_wan_3.1.0");
        assert!(!asked.is_empty() && asked.lines().all(|l| l == "1"), "{asked}");
    }

    #[test]
    fn the_wan_is_not_required_when_it_was_down_before_the_upgrade() {
        let t = Installer::new("wandown");
        t.state("wan_3.0.0", "0");
        t.state("wan_3.1.0", "0");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!(st.state, "succeeded", "{log}");
        assert!(log.contains("WAN before the upgrade: down"), "{log}");
        assert!(t.read("state/expect_wan_3.1.0").lines().all(|l| l == "0"));
    }

    #[test]
    fn a_wan_that_returns_within_the_window_passes_the_gate() {
        let t = Installer::new("wanslow");
        // The bearer comes back on the 8th probe (about 30 s of gate time).
        t.state("wan_up_after_3.1.0", "8");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!(st.state, "succeeded", "{log}");
        assert_eq!(t.rescue(), t.ipk);
        assert!(log.contains("passed") && log.contains("with the WAN up"), "{log}");
    }

    #[test]
    fn installer_refuses_a_package_whose_hash_differs_and_changes_nothing() {
        let t = Installer::new("sha");
        let (st, log) = t.run(&"0".repeat(64), false);
        assert_eq!(st.state, "failed", "{log}");
        assert_eq!(st.rollback.as_deref(), Some("none"));
        assert!(st.message.as_deref().unwrap().contains("SHA-256 mismatch"));
        assert_eq!(st.index_sha256, Some("ab".repeat(32)));
        assert_eq!(st.installed_after.as_deref(), Some("3.0.0-1"));
        assert!(!t.read("state/opkg.log").contains(" install "), "nothing may be installed");
        assert_eq!(t.rescue(), b"old-rescue");

        let t = Installer::new("dl");
        t.state("download_fails", "1");
        let (st, _) = t.run(&t.good_sha(), false);
        assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("none")));
        assert!(st.message.as_deref().unwrap().contains("failed to download"));
        assert_eq!(t.rescue(), b"old-rescue");
    }

    #[test]
    fn a_build_that_answers_once_and_then_dies_is_rolled_back_and_keeps_the_rescue_package() {
        let t = Installer::new("once");
        t.state("mode_3.1.0", "once");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!(st.state, "failed", "{log}");
        assert_eq!(st.rollback.as_deref(), Some("ok"), "{log}");
        assert_eq!(st.installed_after.as_deref(), Some("3.0.0-1"));
        assert!(st.message.as_deref().unwrap().contains("rolled back to 3.0.0-1, which is healthy"), "{st:?}");
        // The known-good rescue package was used for the restore and is intact.
        assert_eq!(t.rescue(), b"old-rescue");
        assert!(t.read("state/opkg.log").contains("install --force-downgrade --force-reinstall"), "{log}");
        assert!(t.read("state/init.log").contains("init restart"));
        // The previous version passed the same five-answer gate (plus the one
        // WAN probe made before the upgrade).
        assert_eq!(t.read("state/probes_3.0.0").trim(), "6", "{log}");
    }

    #[test]
    fn a_crash_looping_build_never_passes_the_gate() {
        // Every answer comes from a new process: the daemon keeps restarting.
        let t = Installer::new("loop");
        t.state("mode_3.1.0", "crashloop");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("ok")), "{log}");
        assert!(log.contains("daemon restarted during the health window"), "{log}");
        assert_eq!(t.rescue(), b"old-rescue");
    }

    #[test]
    fn a_daemon_still_reporting_the_old_version_fails_the_gate() {
        // opkg says the target is installed but the old binary is still the
        // one answering (for example the restart did not happen).
        let t = Installer::new("oldver");
        t.state("target_run", "3.0.0");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!(st.state, "failed", "{log}");
        assert_eq!(t.rescue(), b"old-rescue");
    }

    #[test]
    fn a_failed_rollback_is_reported_as_such() {
        let t = Installer::new("rbfail");
        t.state("mode_3.1.0", "down");
        t.state("mode_3.0.0", "down");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!(st.state, "failed", "{log}");
        assert_eq!(st.rollback.as_deref(), Some("failed"), "{log}");
        assert!(st.message.as_deref().unwrap().contains("ROLLBACK FAILED"), "{st:?}");
        assert_eq!(t.rescue(), b"old-rescue");

        // opkg install fails after replacing the daemon, the rescue restore
        // fails too, and the snapshot restore leaves a daemon that does not
        // answer.
        let t = Installer::new("rbfail2");
        t.state("install_breaks", "1");
        t.state("rescue_install_fails", "1");
        t.state("mode_3.0.0", "down");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("failed")), "{log}");
        assert!(log.contains("Restoring pre-upgrade snapshot"), "{log}");

        // Same, but the snapshot restore brings the old daemon back.
        let t = Installer::new("rbsnap");
        t.state("install_breaks", "1");
        t.state("rescue_install_fails", "1");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("ok")), "{log}");
        assert!(st.message.as_deref().unwrap().contains("opkg install failed; rolled back to 3.0.0-1"), "{st:?}");
        assert!(t.read("usr/sbin/cellcored").trim_end().ends_with("# build=3.0.0"), "the old daemon is back on disk");
    }

    #[test]
    fn an_install_that_fails_before_changing_anything_restores_and_restarts_nothing() {
        // For example opkg's own lock is held by another opkg.
        let t = Installer::new("nochange");
        t.state("install_fails", "1");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("none")), "{log}");
        assert!(st.message.as_deref().unwrap().contains("before changing anything"), "{st:?}");
        assert_eq!(st.installed_after.as_deref(), Some("3.0.0-1"));
        assert!(!t.read("state/opkg.log").contains("--force-reinstall"), "{log}");
        assert_eq!(t.read("state/init.log"), "", "the running daemon must not be restarted");
        assert_eq!(t.read("state/pid").trim(), "100", "same daemon process as before");
        assert_eq!(t.rescue(), b"old-rescue");

        // Nothing changed on disk, but the daemon does not answer: restore.
        let t = Installer::new("nochange-down");
        t.state("install_fails", "1");
        t.state("mode_3.0.0", "down");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("failed")), "{log}");
    }

    #[test]
    fn a_rescue_package_of_another_version_is_not_used_while_the_snapshot_works() {
        // The running 3.0.0-1 came from install.sh / a manual opkg install on
        // top of an older OTA: the staged rescue package is still 2.9.0-1.
        for version_file in [Some("2.9.0-1\n"), None] {
            let t = Installer::new("rescue-old");
            t.state("mode_3.1.0", "once");
            t.state("rescue_pkg", "2.9.0-1");
            t.state("rescue_run", "2.9.0");
            match version_file {
                Some(v) => fs::write(t.dir.join("etc/cellcore-rescue/cellcore.version"), v).unwrap(),
                // No version file and a package whose control cannot be read.
                None => fs::remove_file(t.dir.join("etc/cellcore-rescue/cellcore.version")).unwrap(),
            }
            let (st, log) = t.run(&t.good_sha(), false);
            assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("ok")), "{log}");
            assert_eq!(st.installed_after.as_deref(), Some("3.0.0-1"), "{log}");
            assert!(st.message.as_deref().unwrap().contains("rolled back to 3.0.0-1, which is healthy"), "{st:?}");
            assert!(log.contains("using the pre-upgrade snapshot first"), "{log}");
            assert!(!t.read("state/opkg.log").contains("--force-reinstall"), "the older rescue package must not be installed\n{log}");
            // five gate answers plus the WAN probe made before the upgrade
            assert_eq!(t.read("state/probes_3.0.0").trim(), "6", "{log}");
        }
    }

    #[test]
    fn a_last_resort_rescue_of_another_version_is_gated_and_reported_as_that_version() {
        // No usable snapshot, and the only rescue package is older than the
        // version being rolled back from.
        let t = Installer::new("rescue-last");
        t.state("mode_3.1.0", "down");
        t.state("snapshot_fails", "1");
        t.state("rescue_pkg", "2.9.0-1");
        t.state("rescue_run", "2.9.0");
        fs::write(t.dir.join("etc/cellcore-rescue/cellcore.version"), "2.9.0-1\n").unwrap();
        let (st, log) = t.run(&t.good_sha(), false);
        // A healthy 2.9.0 is running: that is a successful rollback, to 2.9.0-1.
        assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("ok")), "{log}");
        assert_eq!(st.installed_after.as_deref(), Some("2.9.0-1"), "{log}");
        let msg = st.message.unwrap();
        assert!(msg.contains("restored 2.9.0-1 from the rescue package") && msg.contains("3.0.0-1"), "{msg}");
        assert!(!msg.contains("ROLLBACK FAILED"), "{msg}");
        assert_eq!(t.read("state/probes_2.9.0").trim(), "5", "{log}");

        // The same restore with a daemon that does not come up is a failure.
        let t = Installer::new("rescue-last-down");
        t.state("mode_3.1.0", "down");
        t.state("mode_2.9.0", "down");
        t.state("snapshot_fails", "1");
        t.state("rescue_pkg", "2.9.0-1");
        t.state("rescue_run", "2.9.0");
        fs::write(t.dir.join("etc/cellcore-rescue/cellcore.version"), "2.9.0-1\n").unwrap();
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!(st.rollback.as_deref(), Some("failed"), "{log}");
    }

    #[test]
    fn rescue_version_is_read_from_the_package_when_no_version_file_exists() {
        // A real ipk (tar.gz holding control.tar.gz) staged by an older
        // installer, without the version file.
        let t = Installer::new("rescue-ipk");
        t.state("mode_3.1.0", "once");
        let build = t.dir.join("ipk-build");
        fs::create_dir_all(&build).unwrap();
        fs::write(build.join("control"), "Package: sdxpinn-cellcore\nVersion: 3.0.0-1\nArchitecture: sdxpinn\n").unwrap();
        let sh = |cmd: &str| assert!(std::process::Command::new("/bin/sh").arg("-c").arg(cmd).current_dir(&build).status().unwrap().success(), "{cmd}");
        sh("tar -czf control.tar.gz ./control && echo 2.0 > debian-binary && tar -czf ../etc/cellcore-rescue/cellcore.ipk debian-binary control.tar.gz");
        fs::remove_file(t.dir.join("etc/cellcore-rescue/cellcore.version")).unwrap();
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("ok")), "{log}");
        assert!(log.contains("Restoring rescue package") && log.contains("(version 3.0.0-1)"), "{log}");
        assert!(t.read("state/opkg.log").contains("install --force-downgrade --force-reinstall"), "{log}");
    }

    #[test]
    fn rollback_to_a_daemon_without_the_new_verify_flags_is_still_checked() {
        let t = Installer::new("legacy");
        t.state("mode_3.1.0", "down");
        t.state("mode_3.0.0", "legacy");
        let (st, log) = t.run(&t.good_sha(), false);
        assert_eq!((st.state.as_str(), st.rollback.as_deref()), ("failed", Some("ok")), "{log}");
    }

    #[test]
    fn forced_downgrade_passes_force_downgrade_to_opkg() {
        let t = Installer::new("force");
        let (st, log) = t.run(&t.good_sha(), true);
        assert_eq!(st.state, "succeeded", "{log}");
        assert!(t.read("state/opkg.log").contains("install --force-downgrade"), "{log}");
    }

    #[test]
    fn install_script_never_runs_a_blanket_upgrade() {
        assert!(!INSTALL_SCRIPT.contains("opkg upgrade"), "must never run blanket opkg upgrade");
        assert!(INSTALL_SCRIPT.contains(&RESCUE_IPK_PATH["/etc/cellcore-rescue/".len()..]));
        assert!(INSTALL_SCRIPT.contains("uclient-fetch -T 60") && INSTALL_SCRIPT.contains("wget -T 60"));
    }

    #[test]
    fn tmpfs_headroom_enforces_48mib_free_after_archive() {
        let p = Path::new("/tmp");
        let archive = 10 * 1024 * 1024;
        // Exactly 48 MiB remaining after archive passes.
        let exact = archive + TMPFS_MIN_HEADROOM_BYTES;
        assert_eq!(validate_tmpfs_headroom(p, exact, archive), Ok(TMPFS_MIN_HEADROOM_BYTES));
        // 1 byte below 48 MiB remaining fails.
        let err = validate_tmpfs_headroom(p, exact - 1, archive).unwrap_err();
        assert!(err.contains("48 MiB RAM headroom"), "{err}");
        // Overflowing archive size fails closed cleanly.
        assert!(validate_tmpfs_headroom(p, u64::MAX - 1, u64::MAX).is_err());
        // Live statvfs on /tmp succeeds for a small archive and rejects an impossible one.
        assert!(check_tmpfs_headroom(Path::new("/tmp"), 1024).is_ok());
        assert!(check_tmpfs_headroom(Path::new("/tmp"), u64::MAX / 2).is_err());
    }

    // -- Universal standalone bundle (.tar.gz) & multi-init tests ------------

    fn build_ustar_entry(name: &str, typeflag: u8, mode: u32, linkname: &str, data: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        let mode_s = format!("{mode:07o}\0");
        hdr[100..108].copy_from_slice(mode_s.as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_s = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_s.as_bytes());
        hdr[136..148].copy_from_slice(b"14524702400\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = typeflag;
        let lb = linkname.as_bytes();
        hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());

        let mut out = Vec::with_capacity(512 + data.len() + 512);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
        out
    }

    fn gzip_tar(raw_entries: Vec<Vec<u8>>) -> Vec<u8> {
        use std::io::Write;
        let mut tar = Vec::new();
        for e in raw_entries {
            tar.extend_from_slice(&e);
        }
        tar.extend_from_slice(&[0u8; 1024]);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&tar).unwrap();
        enc.finish().unwrap()
    }

    fn make_test_usign_keypair() -> (ring::signature::Ed25519KeyPair, [u8; 8], String) {
        use ring::signature::KeyPair;
        let seed = [0x42u8; 32];
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let key_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut pub_blob = Vec::with_capacity(USIGN_PUBKEY_LEN);
        pub_blob.extend_from_slice(b"Ed");
        pub_blob.extend_from_slice(&key_id);
        pub_blob.extend_from_slice(kp.public_key().as_ref());
        let pub_text = format!("untrusted comment: test key\n{}\n", b64_encode(&pub_blob));
        (kp, key_id, pub_text)
    }

    fn sign_usign_test(kp: &ring::signature::Ed25519KeyPair, key_id: &[u8; 8], msg: &[u8]) -> String {
        let sig = kp.sign(msg);
        let mut blob = Vec::with_capacity(USIGN_SIG_LEN);
        blob.extend_from_slice(b"Ed");
        blob.extend_from_slice(key_id);
        blob.extend_from_slice(sig.as_ref());
        format!("untrusted comment: test sig\n{}\n", b64_encode(&blob))
    }

    fn make_signed_test_bundle(
        kp: &ring::signature::Ed25519KeyPair,
        key_id: &[u8; 8],
        version: &str,
        bin_bytes: &[u8],
    ) -> Vec<u8> {
        let login_bytes = b"<html>CellCore</html>";
        let procd_bytes = b"#!/bin/sh /etc/rc.common\nSTART=95\n";
        let systemd_bytes = b"[Unit]\nDescription=CellCore\n";
        let sysv_bytes = b"#!/bin/sh\nexit 0\n";

        let files = vec![
            ("etc/init.d/S99cellcored", sysv_bytes.as_slice(), 0o755),
            ("etc/init.d/cellcored", procd_bytes.as_slice(), 0o755),
            ("etc/systemd/system/cellcored.service", systemd_bytes.as_slice(), 0o644),
            ("usr/sbin/cellcored", bin_bytes, 0o755),
            ("www/login.html", login_bytes.as_slice(), 0o644),
        ];
        let manifest = BundleManifest {
            schema: 1,
            package: PKG.into(),
            version: version.into(),
            arch: "aarch64-musl".into(),
            binary: "usr/sbin/cellcored".into(),
            binary_sha256: hex::encode(Sha256::digest(bin_bytes)),
            files: files
                .iter()
                .map(|(p, d, m)| BundleFileEntry {
                    path: (*p).into(),
                    sha256: hex::encode(Sha256::digest(d)),
                    mode: Some(format!("{m:04o}")),
                    size: Some(d.len() as u64),
                })
                .collect(),
            symlinks: vec![
                BundleSymlinkEntry {
                    path: "usr/bin/cellctl".into(),
                    target: "../sbin/cellcored".into(),
                },
                BundleSymlinkEntry {
                    path: "usr/sbin/r10-modem-ctl".into(),
                    target: "cellcored".into(),
                },
            ],
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let sig_text = sign_usign_test(kp, key_id, &manifest_bytes);

        let mut raw = vec![
            build_ustar_entry("manifest.json", b'0', 0o644, "", &manifest_bytes),
            build_ustar_entry("manifest.json.sig", b'0', 0o644, "", sig_text.as_bytes()),
        ];
        for (p, d, m) in files {
            raw.push(build_ustar_entry(p, b'0', m, "", d));
        }
        raw.push(build_ustar_entry("usr/bin/cellctl", b'2', 0o777, "../sbin/cellcored", b""));
        raw.push(build_ustar_entry("usr/sbin/r10-modem-ctl", b'2', 0o777, "cellcored", b""));
        gzip_tar(raw)
    }

    #[test]
    fn bundle_ed25519_and_sha256_verification_passes_and_fails_closed() {
        let (kp, key_id, pub_text) = make_test_usign_keypair();
        let bin = b"\x7fELFcellcored-4.2.0";
        let gz = make_signed_test_bundle(&kp, &key_id, "4.2.0-1", bin);

        // 1. Valid signed bundle verifies cleanly.
        let verified = verify_and_unpack_bundle_with_key(&gz, Some(&pub_text)).unwrap();
        assert_eq!(verified.manifest.version, "4.2.0-1");
        assert_eq!(verified.signer_key_id, hex::encode(key_id));
        assert_eq!(verified.manifest.binary_sha256, hex::encode(Sha256::digest(bin)));

        // 2. Wrong public key (pinned key) refuses the test-signed bundle.
        let err = verify_and_unpack_bundle_with_key(&gz, Some(FEED_PUBKEY_B64)).unwrap_err();
        assert!(err.contains("not by the pinned CellCore key"), "{err}");

        // 3. Provisioning /etc/cellcore/usign.pub allows verify_and_unpack_bundle() to trust it.
        let sbx = crate::paths::TestSandbox::new("ota-extra-pub");
        sbx.write(EXTRA_USIGN_PUB_PATH, &pub_text);
        let verified_extra = verify_and_unpack_bundle(&gz).unwrap();
        assert_eq!(verified_extra.manifest.version, "4.2.0-1");

        // 4. Tampered binary payload fails SHA-256 check even with valid manifest signature.
        let manifest_entry = verified
            .entries
            .iter()
            .find(|e| e.path == "manifest.json")
            .unwrap();
        let sig_entry = verified
            .entries
            .iter()
            .find(|e| e.path == "manifest.json.sig")
            .unwrap();
        let TarEntryKind::File(m_bytes) = &manifest_entry.kind else { unreachable!() };
        let TarEntryKind::File(s_bytes) = &sig_entry.kind else { unreachable!() };
        let mut tampered_raw = vec![
            build_ustar_entry("manifest.json", b'0', 0o644, "", m_bytes),
            build_ustar_entry("manifest.json.sig", b'0', 0o644, "", s_bytes),
            build_ustar_entry("usr/sbin/cellcored", b'0', 0o755, "", b"\x7fELFTAMPERED"),
        ];
        for e in &verified.entries {
            if matches!(e.path.as_str(), "manifest.json" | "manifest.json.sig" | "usr/sbin/cellcored") {
                continue;
            }
            match &e.kind {
                TarEntryKind::File(d) => tampered_raw.push(build_ustar_entry(&e.path, b'0', e.mode, "", d)),
                TarEntryKind::Symlink(t) => tampered_raw.push(build_ustar_entry(&e.path, b'2', 0o777, t, b"")),
                TarEntryKind::Dir => {}
            }
        }
        let tampered_gz = gzip_tar(tampered_raw);
        let err = verify_and_unpack_bundle_with_key(&tampered_gz, Some(&pub_text)).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");

        // 5. Corrupted signature fails Ed25519 verification.
        let mut bad_sig = s_bytes.clone();
        let idx = bad_sig.len().saturating_sub(4);
        if let Some(b) = bad_sig.get_mut(idx) {
            *b = if *b == b'A' { b'B' } else { b'A' };
        }
        let bad_sig_gz = gzip_tar(vec![
            build_ustar_entry("manifest.json", b'0', 0o644, "", m_bytes),
            build_ustar_entry("manifest.json.sig", b'0', 0o644, "", &bad_sig),
        ]);
        assert!(verify_and_unpack_bundle_with_key(&bad_sig_gz, Some(&pub_text)).is_err());
    }

    #[test]
    fn tar_gz_extraction_rejects_path_traversal_and_unsafe_symlinks() {
        // Traversal in file path
        let gz_trav = gzip_tar(vec![build_ustar_entry("../etc/passwd", b'0', 0o644, "", b"x")]);
        let err = extract_tar_gz_entries(&gz_trav).unwrap_err();
        assert!(err.contains("traversal"), "{err}");

        // Leading slash in file path
        let gz_abs = gzip_tar(vec![build_ustar_entry("/etc/shadow", b'0', 0o644, "", b"x")]);
        assert!(extract_tar_gz_entries(&gz_abs).is_err());

        // Mid-path traversal
        let gz_mid = gzip_tar(vec![build_ustar_entry("www/../../etc/passwd", b'0', 0o644, "", b"x")]);
        assert!(extract_tar_gz_entries(&gz_mid).is_err());

        // Symlink escaping root
        let gz_sym_esc = gzip_tar(vec![build_ustar_entry("usr/bin/evil", b'2', 0o777, "../../../etc/passwd", b"")]);
        let err = extract_tar_gz_entries(&gz_sym_esc).unwrap_err();
        assert!(err.contains("escapes root"), "{err}");

        // Absolute symlink target
        let gz_sym_abs = gzip_tar(vec![build_ustar_entry("usr/bin/evil", b'2', 0o777, "/etc/passwd", b"")]);
        assert!(extract_tar_gz_entries(&gz_sym_abs).is_err());

        // Unsupported special device node (char device '3')
        let gz_dev = gzip_tar(vec![build_ustar_entry("dev/null", b'3', 0o666, "", b"")]);
        assert!(extract_tar_gz_entries(&gz_dev).is_err());

        // Safe relative symlink inside root succeeds
        let gz_ok = gzip_tar(vec![build_ustar_entry("./usr/bin/cellctl", b'2', 0o777, "../sbin/cellcored", b"")]);
        let entries = extract_tar_gz_entries(&gz_ok).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "usr/bin/cellctl");
        assert_eq!(entries[0].kind, TarEntryKind::Symlink("../sbin/cellcored".into()));
    }

    #[test]
    fn init_system_detection_covers_procd_systemd_and_sysvinit() {
        let base = std::env::temp_dir().join(format!("cc-init-det-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // OpenWrt procd
        let r_procd = base.join("procd");
        fs::create_dir_all(r_procd.join("etc")).unwrap();
        fs::write(r_procd.join("etc/rc.common"), "#!/bin/sh\n").unwrap();
        assert_eq!(detect_init_system(&r_procd), InitSystem::Procd);

        // systemd
        let r_sysd = base.join("systemd");
        fs::create_dir_all(r_sysd.join("run/systemd/system")).unwrap();
        assert_eq!(detect_init_system(&r_sysd), InitSystem::Systemd);

        // SysVinit fallback
        let r_sysv = base.join("sysv");
        fs::create_dir_all(r_sysv.join("etc/init.d")).unwrap();
        assert_eq!(detect_init_system(&r_sysv), InitSystem::SysVinit);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn opkg_status_version_update_preserves_other_stanzas_and_skips_non_opkg_roots() {
        let status = "Package: busybox\nVersion: 1.36.1-1\nStatus: install ok installed\n\n\
                      Package: sdxpinn-cellcore\nVersion: 4.1.1-1\nStatus: install user installed\nArchitecture: sdxpinn\n\n\
                      Package: ca-bundle\nVersion: 20240203-1\nStatus: install ok installed\n";
        let updated = update_opkg_status_version(status, "sdxpinn-cellcore", "4.2.0-1").unwrap();
        assert!(updated.contains("Package: busybox\nVersion: 1.36.1-1\n"));
        assert!(updated.contains("Package: sdxpinn-cellcore\nVersion: 4.2.0-1\nStatus: install user installed\n"));
        assert!(updated.contains("Package: ca-bundle\nVersion: 20240203-1\n"));
        assert!(!updated.contains("4.1.1-1"));
        assert!(update_opkg_status_version(status, "nonexistent-pkg", "4.2.0-1").is_none());

        // File-level helper on a temp root
        let base = std::env::temp_dir().join(format!("cc-opkg-st-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        // Absent /usr/lib/opkg/status (Yocto) returns Ok(false).
        assert_eq!(sync_opkg_status_file(&base, "sdxpinn-cellcore", "4.2.0-1"), Ok(false));

        fs::create_dir_all(base.join("usr/lib/opkg")).unwrap();
        fs::write(base.join("usr/lib/opkg/status"), status).unwrap();
        assert_eq!(sync_opkg_status_file(&base, "sdxpinn-cellcore", "4.2.0-1"), Ok(true));
        let disk = fs::read_to_string(base.join("usr/lib/opkg/status")).unwrap();
        assert!(disk.contains("Version: 4.2.0-1"));
        // Idempotent second call
        assert_eq!(sync_opkg_status_file(&base, "sdxpinn-cellcore", "4.2.0-1"), Ok(false));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn apply_bundle_files_and_snapshot_rollback_work_atomically() {
        let (kp, key_id, pub_text) = make_test_usign_keypair();
        let gz = make_signed_test_bundle(&kp, &key_id, "4.2.0-1", b"\x7fELFnew-4.2.0");
        let verified = verify_and_unpack_bundle_with_key(&gz, Some(&pub_text)).unwrap();

        let root = std::env::temp_dir().join(format!("cc-apply-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("usr/sbin")).unwrap();
        fs::create_dir_all(root.join("www")).unwrap();
        fs::create_dir_all(root.join("usr/lib/opkg")).unwrap();
        fs::write(root.join("usr/sbin/cellcored"), b"\x7fELFold-4.1.1").unwrap();
        fs::write(root.join("www/index.html"), b"<html>old</html>").unwrap();
        fs::write(
            root.join("usr/lib/opkg/status"),
            "Package: sdxpinn-cellcore\nVersion: 4.1.1-1\nStatus: install user installed\n",
        )
        .unwrap();

        let rb = root.join("tmp/rb");
        snapshot_for_bundle_rollback(&root, &rb).unwrap();

        apply_bundle_files(&root, &verified, InitSystem::Systemd).unwrap();
        assert_eq!(fs::read(root.join("usr/sbin/cellcored")).unwrap(), b"\x7fELFnew-4.2.0");
        assert_eq!(fs::read(root.join("www/index.html")).unwrap(), b"<html>CellCore</html>");
        assert!(root.join("etc/systemd/system/cellcored.service").is_file());
        assert!(!root.join("etc/init.d/S99cellcored").exists());
        assert!(fs::read_to_string(root.join("usr/lib/opkg/status")).unwrap().contains("4.2.0-1"));

        // opkg's file list follows: what the bundle brought is in it, what is gone is not, and a
        // file of ours that a bundle does not carry stays ours.
        let list = root.join("usr/lib/opkg/info/sdxpinn-cellcore.list");
        fs::create_dir_all(list.parent().unwrap()).unwrap();
        fs::create_dir_all(root.join("etc/init.d")).unwrap();
        fs::write(root.join("etc/init.d/other"), b"x").unwrap();
        fs::write(&list, "/usr/sbin/cellcored\n/www/assets/old-1.js.br\n/etc/init.d/other\n").unwrap();
        sync_opkg_file_list(&root, &verified);
        let now = fs::read_to_string(&list).unwrap();
        let has = |p: &str| now.lines().any(|l| l == p);
        assert!(has("/usr/sbin/cellcored") && has("/www/login.html") && has("/etc/init.d/other"), "{now}");
        assert!(!has("/www/assets/old-1.js.br") && !now.contains("manifest"), "{now}");
        assert_eq!(
            fs::read_link(root.join("usr/bin/cellctl")).unwrap(),
            std::path::PathBuf::from("../sbin/cellcored")
        );

        // Rollback restores previous binary, www, and opkg status cleanly.
        restore_bundle_snapshot(&root, &rb).unwrap();
        assert_eq!(fs::read(root.join("usr/sbin/cellcored")).unwrap(), b"\x7fELFold-4.1.1");
        assert_eq!(fs::read(root.join("www/index.html")).unwrap(), b"<html>old</html>");
        assert!(fs::read_to_string(root.join("usr/lib/opkg/status")).unwrap().contains("4.1.1-1"));

        let _ = fs::remove_dir_all(&root);
    }
}
