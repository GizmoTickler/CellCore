use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};

use super::middleware::json_err;

/// Percent-decode each path segment. `None` for malformed escapes, NUL,
/// or a segment that decodes to `.`/`..` or contains a separator — i.e.
/// anything a downstream server might normalise into a different path.
pub fn safe_path_segments(path: &str) -> Option<Vec<String>> {
    let rest = path.strip_prefix('/')?;
    let mut out = Vec::new();
    for raw in rest.split('/') {
        let bytes = raw.as_bytes();
        let mut dec = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
                dec.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            } else {
                dec.push(bytes[i]);
                i += 1;
            }
        }
        let seg = String::from_utf8(dec).ok()?;
        if seg == "." || seg == ".." || seg.contains(['/', '\\', '\0']) {
            return None;
        }
        out.push(seg);
    }
    Some(out)
}

/// Only the LuCI/ubus entry points may be proxied, and only via a clean path.
pub fn proxy_path_allowed(path: &str) -> bool {
    let Some(segs) = safe_path_segments(path) else {
        return false;
    };
    // empty interior segments ("//") are refused; a single trailing "/" is ok
    let interior = &segs[..segs.len().saturating_sub(1)];
    if interior.iter().any(|s| s.is_empty()) {
        return false;
    }
    match segs.as_slice() {
        [a, ..] if a == "ubus" => true,
        [a, b, ..] if a == "cgi-bin" && b == "luci" => true,
        [a, _, ..] if a == "luci-static" => true,
        _ => false,
    }
}

/// Static files: never serve anything under /cgi-bin (raw CGI sources) and
/// never anything with ambiguous/encoded traversal.
pub fn static_path_allowed(path: &str) -> bool {
    match safe_path_segments(path) {
        Some(segs) => !segs.first().is_some_and(|s| s.eq_ignore_ascii_case("cgi-bin")),
        None => false,
    }
}

/// Longest request path the static file service is asked about. The UI's own
/// paths are far shorter; anything longer is refused before the filesystem
/// sees it (ENAMETOOLONG would otherwise surface as a 500).
pub(super) const STATIC_MAX_PATH: usize = 1024;
/// NAME_MAX: no file on the device can have a longer path component.
pub(super) const STATIC_MAX_SEGMENT: usize = 255;

/// Path checks for the static service. `Err` is the response to send.
#[allow(clippy::result_large_err)]
pub(super) fn static_path_check(path: &str) -> Result<Vec<String>, Response> {
    if path.len() > STATIC_MAX_PATH {
        return Err(StatusCode::URI_TOO_LONG.into_response());
    }
    if !static_path_allowed(path) {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    match safe_path_segments(path) {
        Some(segs) if segs.iter().all(|s| s.len() <= STATIC_MAX_SEGMENT) => Ok(segs),
        _ => Err(StatusCode::NOT_FOUND.into_response()),
    }
}

// ---------------------------------------------------------------------------
// Static files: the UI's small, precompressed asset set served from memory
// ---------------------------------------------------------------------------

/// Response marker: a real static file was served, so the caching headers it
/// carries are kept (see `security_headers_middleware`).
#[derive(Clone, Copy)]
pub(super) struct StaticHit;

/// RAM the cached bodies may use. Only what a browser asks for on the hot
/// path is held: the brotli variant of each file (about 350 KiB for the
/// shipped UI) and the few small files that have no precompressed twin. The
/// gzip and uncompressed twins, fonts and icons are streamed from disk (the
/// page cache keeps them warm, and the kernel can drop them under pressure,
/// which it cannot do with a copy on the daemon's heap). Anything beyond the
/// budget is streamed too.
pub(super) const STATIC_CACHE_MAX_BYTES: usize = 2 * 1024 * 1024;
pub(super) const STATIC_CACHE_MAX_FILES: usize = 2048;
/// Largest single file read into memory (to cache and hash it). The web root
/// is shared with the rest of the system, so anything larger that turns up
/// there is never read whole: it gets a validator from its size and mtime and
/// is streamed from disk in `STATIC_STREAM_CHUNK` pieces.
pub(super) const STATIC_FILE_MAX_IN_RAM: u64 = 4 * 1024 * 1024;
pub(super) const STATIC_STREAM_CHUNK: u64 = 64 * 1024;
pub(super) const STATIC_MAX_DEPTH: usize = 6;
/// A file with no precompressed twin is kept in RAM only when it is this
/// small (the shell, the manifest); larger ones (fonts, icons: fetched once
/// per browser, then cached) are streamed. An uncompressed twin of a
/// precompressed file is never kept: clients without Accept-Encoding are rare.
pub(super) const STATIC_INLINE_IDENTITY_MAX: u64 = 8 * 1024;
/// Text files shipped without a precompressed sibling are gzipped once at
/// load instead of on every request.
pub(super) const STATIC_GZIP_AT_LOAD_MIN: u64 = 256;
pub(super) const STATIC_GZIP_AT_LOAD_MAX: u64 = 512 * 1024;
/// How often the directory is re-checked for a UI upgrade (metadata only).
pub(super) const STATIC_RECHECK: Duration = Duration::from_secs(5);
/// A request for the app shell waits for a re-check when the last one is older
/// than this, so the shell and the hashed chunks it names come from one build.
pub(super) const STATIC_SHELL_RECHECK: Duration = Duration::from_secs(1);
/// A miss under /assets/ re-checks at once (a new build's chunk requested
/// right after an upgrade), but not more often than this.
pub(super) const STATIC_MISS_RECHECK_MIN: Duration = Duration::from_secs(2);
/// Client-side routes that answer with the app shell when requested as a
/// path. The SPA itself uses hash routing; these cover typed or bookmarked
/// URLs. Every other unknown path is a real 404.
pub(super) const SPA_ROUTES: &[&str] = &["login", "overview", "cellular", "network", "diagnostics", "system", "admin"];

pub(super) struct StaticVariant {
    pub(super) etag: HeaderValue,
    pub(super) len: u64,
    /// `None`: over the RAM budget (or a large uncompressed twin); streamed from `path`.
    pub(super) body: Option<axum::body::Bytes>,
    pub(super) path: PathBuf,
    /// mtime (s, ns) at the scan; a streamed file must still match it.
    pub(super) stamp: (i64, i64),
}

/// Maximum decompressed size when lazily expanding a standalone `.br` asset
/// for a client that omits `br` from `Accept-Encoding`.
pub(super) const STATIC_BR_DECOMPRESS_MAX: usize = 4 * 1024 * 1024;

pub(super) struct StaticFile {
    pub(super) content_type: &'static str,
    pub(super) identity: StaticVariant,
    pub(super) br: Option<StaticVariant>,
    pub(super) gzip: Option<StaticVariant>,
    /// True when only `<asset>.br` exists on disk (uncompressed sibling absent).
    pub(super) br_only: bool,
}

#[derive(Default)]
pub(super) struct StaticSet {
    pub(super) files: std::collections::HashMap<String, Arc<StaticFile>>,
    pub(super) fingerprint: [u8; 32],
}

impl StaticSet {
    pub(super) fn index(&self) -> Option<&Arc<StaticFile>> {
        self.files.get("index.html").or_else(|| self.files.get("login.html"))
    }
}

pub(crate) struct StaticCache {
    www: PathBuf,
    set: std::sync::RwLock<Arc<StaticSet>>,
    /// mono_ms at which the last completed directory check started.
    checked_ms: std::sync::atomic::AtomicU64,
    /// A background check is queued or running.
    pub(super) bg_check: std::sync::atomic::AtomicBool,
    reload: tokio::sync::Mutex<()>,
    #[cfg(test)]
    pub(super) listings: std::sync::atomic::AtomicU64,
}

pub(super) fn static_content_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("webmanifest") => "application/manifest+json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("txt") => "text/plain; charset=utf-8",
        Some("xml") => "application/xml",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

pub(super) fn static_is_text(content_type: &str) -> bool {
    content_type.starts_with("text/")
        || matches!(content_type, "application/json" | "application/manifest+json" | "image/svg+xml" | "application/xml")
}

/// (relative path, absolute path, size, mtime s, mtime ns), sorted by path.
pub(super) type StaticEntry = (String, PathBuf, u64, i64, i64);
pub(super) type StaticListing = Vec<StaticEntry>;

/// Top-level names under the web root that are never served from here: the
/// raw CGI sources and LuCI's own tree (served by the proxy).
pub(super) fn static_excluded_top(name: &str) -> bool {
    name.eq_ignore_ascii_case("cgi-bin") || name == "luci-static"
}

/// Metadata only; no file is opened. Symbolic links are followed only to a
/// regular file that is itself servable from inside the web root: a link out
/// of the root (into /tmp, /data, a device node) is not listed, and linked
/// directories are not walked.
pub(super) fn list_static_files(www: &Path) -> StaticListing {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    let Ok(root) = fs::canonicalize(www) else { return out };
    let mut stack = vec![(root.clone(), String::new(), 0usize)];
    while let Some((dir, rel, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let Ok(name) = ent.file_name().into_string() else { continue };
            if name.starts_with('.') || (depth == 0 && static_excluded_top(&name)) {
                continue;
            }
            let mut path = ent.path();
            let Ok(mut meta) = fs::symlink_metadata(&path) else { continue };
            if meta.file_type().is_symlink() {
                let Ok(target) = fs::canonicalize(&path) else { continue };
                let Ok(inside) = target.strip_prefix(&root) else { continue };
                let mut parts = inside.components().map(|c| c.as_os_str().to_string_lossy());
                let servable = match parts.next() {
                    Some(first) => !static_excluded_top(&first) && !first.starts_with('.') && parts.all(|p| !p.starts_with('.')),
                    None => false,
                };
                match fs::symlink_metadata(&target) {
                    Ok(m) if servable && m.is_file() => {
                        meta = m;
                        path = target;
                    }
                    _ => continue,
                }
            }
            let rel_path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            if meta.is_dir() {
                if depth + 1 < STATIC_MAX_DEPTH {
                    stack.push((path, rel_path, depth + 1));
                }
            } else if meta.is_file() && out.len() < STATIC_CACHE_MAX_FILES {
                out.push((rel_path, path, meta.size(), meta.mtime(), meta.mtime_nsec()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub(super) fn static_fingerprint(listing: &StaticListing) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (rel, _, size, s, ns) in listing {
        h.update(rel.as_bytes());
        h.update([0]);
        h.update(size.to_le_bytes());
        h.update(s.to_le_bytes());
        h.update(ns.to_le_bytes());
    }
    h.finalize().into()
}

/// Strong validator: a hash of exactly the bytes this variant sends.
pub(super) fn static_etag(bytes: &[u8]) -> HeaderValue {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(bytes);
    HeaderValue::from_str(&format!("\"{}\"", hex::encode(&d[..12]))).unwrap_or_else(|_| HeaderValue::from_static("\"0\""))
}

/// Validator for a file that is not read at load: its size and mtime.
pub(super) fn static_meta_etag(size: u64, mtime_s: i64, mtime_ns: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("\"m{size:x}-{mtime_s:x}-{mtime_ns:x}\""))
        .unwrap_or_else(|_| HeaderValue::from_static("\"0\""))
}

/// The file's bytes, only if it still has the size the scan saw. Never reads
/// more than `size + 1` bytes, whatever the file has grown to since.
pub(super) fn read_static_exact(path: &Path, size: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let mut bytes = Vec::with_capacity(size as usize);
    fs::File::open(path)?.take(size + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 == size).then_some(bytes))
}

pub(super) fn load_static_set(listing: StaticListing, fingerprint: [u8; 32]) -> StaticSet {
    use std::io::Write;
    let by_rel: std::collections::HashMap<&str, &StaticEntry> = listing.iter().map(|e| (e.0.as_str(), e)).collect();
    let budget = std::cell::Cell::new(STATIC_CACHE_MAX_BYTES as u64);
    // Only a file that will be kept in RAM is read (and hashed for its
    // validator); every other one is described by its metadata alone.
    let load = |entry: &StaticEntry, keep: bool| -> Option<StaticVariant> {
        let (_, path, size, mtime_s, mtime_ns) = entry;
        let stamp = (*mtime_s, *mtime_ns);
        if keep
            && *size <= STATIC_FILE_MAX_IN_RAM
            && *size <= budget.get()
            && let Some(bytes) = read_static_exact(path, *size).ok()?
        {
            budget.set(budget.get() - *size);
            return Some(StaticVariant {
                etag: static_etag(&bytes),
                len: *size,
                body: Some(axum::body::Bytes::from(bytes)),
                path: path.clone(),
                stamp,
            });
        }
        Some(StaticVariant {
            etag: static_meta_etag(*size, *mtime_s, *mtime_ns),
            len: *size,
            body: None,
            path: path.clone(),
            stamp,
        })
    };
    let mut files = std::collections::HashMap::new();
    for entry in &listing {
        let (rel, _, size, ..) = entry;
        // A precompressed sibling is a variant of its base file, not a separate
        // file. When a `.br` asset has no uncompressed sibling on disk (our
        // `.br`-only `/www` packaging), index it directly under its base name.
        if let Some(base) = rel.strip_suffix(".br") {
            if by_rel.contains_key(base) {
                continue;
            }
            let content_type = static_content_type(base);
            let Some(br_variant) = load(entry, true) else {
                continue;
            };
            let gzip = by_rel.get(format!("{base}.gz").as_str()).and_then(|p| load(p, false));
            let identity = StaticVariant {
                etag: br_variant.etag.clone(),
                len: 0,
                body: None,
                path: PathBuf::new(),
                stamp: (0, 0),
            };
            files.insert(
                base.to_string(),
                Arc::new(StaticFile {
                    content_type,
                    identity,
                    br: Some(br_variant),
                    gzip,
                    br_only: true,
                }),
            );
            continue;
        }
        if let Some(base) = rel.strip_suffix(".gz")
            && (by_rel.contains_key(base) || by_rel.contains_key(format!("{base}.br").as_str()))
        {
            continue;
        }
        let content_type = static_content_type(rel);
        let br = by_rel.get(format!("{rel}.br").as_str()).and_then(|p| load(p, true));
        // The gzip twin is held only when it is the best encoding there is.
        let mut gzip = by_rel.get(format!("{rel}.gz").as_str()).and_then(|p| load(p, br.is_none()));
        let has_encoded = br.is_some() || gzip.is_some();
        let gzip_at_load = !has_encoded
            && static_is_text(content_type)
            && (STATIC_GZIP_AT_LOAD_MIN..=STATIC_GZIP_AT_LOAD_MAX).contains(size);
        let keep_identity = !has_encoded && *size <= STATIC_INLINE_IDENTITY_MAX;
        let Some(mut identity) = load(entry, keep_identity || gzip_at_load) else {
            continue;
        };
        if gzip_at_load && let Some(raw) = identity.body.clone() {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            if enc.write_all(&raw).is_ok()
                && let Ok(gz) = enc.finish()
                && gz.len() < raw.len()
            {
                budget.set(budget.get().saturating_sub(gz.len() as u64));
                gzip = Some(StaticVariant {
                    etag: static_etag(&gz),
                    len: gz.len() as u64,
                    body: Some(axum::body::Bytes::from(gz)),
                    path: PathBuf::new(),
                    stamp: (0, 0),
                });
            }
        }
        if !keep_identity && identity.body.is_some() {
            // Read only to be compressed: the original is streamed for the
            // rare client that cannot take gzip. Its validator stays the
            // content hash taken above; size and mtime are still checked.
            budget.set(budget.get() + identity.len);
            identity.body = None;
        }
        files.insert(
            rel.clone(),
            Arc::new(StaticFile {
                content_type,
                identity,
                br,
                gzip,
                br_only: false,
            }),
        );
    }
    StaticSet { files, fingerprint }
}

impl StaticCache {
    pub(crate) fn new(www: PathBuf) -> Self {
        let started = crate::state::mono_ms();
        let listing = list_static_files(&www);
        let fp = static_fingerprint(&listing);
        Self {
            www,
            set: std::sync::RwLock::new(Arc::new(load_static_set(listing, fp))),
            checked_ms: std::sync::atomic::AtomicU64::new(started),
            bg_check: std::sync::atomic::AtomicBool::new(false),
            reload: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            listings: std::sync::atomic::AtomicU64::new(1),
        }
    }

    pub(super) fn current(&self) -> Arc<StaticSet> {
        Arc::clone(&self.set.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub(super) fn check_age(&self) -> Duration {
        match self.checked_ms.load(std::sync::atomic::Ordering::Acquire) {
            // mono_ms() is never 0: no completed check on record.
            0 => Duration::MAX,
            at => Duration::from_millis(crate::state::mono_ms().saturating_sub(at)),
        }
    }

    /// Test seam: make the last check look arbitrarily old.
    #[cfg(test)]
    pub(super) fn forget_last_check(&self) {
        self.checked_ms.store(0, std::sync::atomic::Ordering::Release);
    }

    /// Re-list the directory and, if anything changed, swap in a freshly
    /// loaded set. One at a time; the old set keeps serving meanwhile, so a
    /// tab sees one consistent build. A caller that waited behind another
    /// check does not repeat it: the listing runs only when the last
    /// completed one started at least `min_age` ago, so a burst of requests
    /// costs one walk of the directory.
    pub(super) async fn recheck(&self, min_age: Duration) {
        let _one = self.reload.lock().await;
        if self.check_age() < min_age {
            return;
        }
        let started = crate::state::mono_ms();
        #[cfg(test)]
        self.listings.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let www = self.www.clone();
        let have = self.current().fingerprint;
        let fresh = crate::paths::spawn_blocking(move || {
            let listing = list_static_files(&www);
            let fp = static_fingerprint(&listing);
            (fp != have).then(|| load_static_set(listing, fp))
        })
        .await;
        if let Ok(Some(set)) = fresh {
            *self.set.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(set);
        }
        // Stamped with the start time and only once the result is in place:
        // whoever waited on the lock sees a fresh check and the new set.
        self.checked_ms.store(started, std::sync::atomic::Ordering::Release);
    }

    /// Start one background check unless one is already queued or running.
    pub(super) fn recheck_in_background(self: &Arc<Self>) {
        use std::sync::atomic::Ordering;
        if self.bg_check.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        let bg = Arc::clone(self);
        tokio::spawn(async move {
            bg.recheck(STATIC_RECHECK).await;
            bg.bg_check.store(false, Ordering::Release);
        });
    }
}

/// Body for a variant that is not held in memory: the file is streamed in
/// bounded chunks. `None` when it is no longer the file the scan described
/// (it must not go out under the old validator and length).
pub(super) async fn static_disk_body(variant: &StaticVariant) -> Option<Body> {
    use std::os::unix::fs::MetadataExt;
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(&variant.path).await.ok()?;
    let meta = file.metadata().await.ok()?;
    if !meta.is_file() || meta.len() != variant.len || (meta.mtime(), meta.mtime_nsec()) != variant.stamp {
        return None;
    }
    let stream = futures_util::stream::try_unfold((file, variant.len), |(mut file, left)| async move {
        if left == 0 {
            return Ok(None);
        }
        let mut buf = vec![0u8; left.min(STATIC_STREAM_CHUNK) as usize];
        let n = file.read(&mut buf).await?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "static file shrank while being sent"));
        }
        buf.truncate(n);
        Ok::<_, std::io::Error>(Some((axum::body::Bytes::from(buf), (file, left - n as u64))))
    });
    Some(Body::from_stream(stream))
}

/// True when `Accept-Encoding` lists `enc` (or `*`) with a non-zero weight.
pub(super) fn accepts_encoding(headers: &axum::http::HeaderMap, enc: &str) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|item| {
            let mut parts = item.split(';');
            let name = parts.next().unwrap_or("").trim();
            let refused = parts.any(|p| {
                p.trim()
                    .strip_prefix("q=")
                    .and_then(|q| q.trim().parse::<f32>().ok())
                    .is_some_and(|q| q <= 0.0)
            });
            (name.eq_ignore_ascii_case(enc) || name == "*") && !refused
        })
}

pub(super) fn etag_matches(headers: &axum::http::HeaderMap, etag: &HeaderValue) -> bool {
    let Ok(mine) = etag.to_str() else { return false };
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|c| c == "*" || c.strip_prefix("W/").unwrap_or(c) == mine)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BrDecompressError {
    TooLarge,
    Corrupt,
}

struct BoundedWriter {
    buf: Vec<u8>,
    max: usize,
    exceeded: bool,
}

impl std::io::Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed brotli output exceeds cap",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn decompress_br_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, BrDecompressError> {
    let mut reader = std::io::Cursor::new(compressed);
    let mut writer = BoundedWriter {
        buf: Vec::with_capacity(compressed.len().saturating_mul(2).min(max_bytes)),
        max: max_bytes,
        exceeded: false,
    };
    match brotli_decompressor::BrotliDecompress(&mut reader, &mut writer) {
        Ok(()) => Ok(writer.buf),
        Err(_) if writer.exceeded => Err(BrDecompressError::TooLarge),
        Err(_) => Err(BrDecompressError::Corrupt),
    }
}

async fn read_br_variant_bytes(variant: &StaticVariant) -> Option<axum::body::Bytes> {
    if let Some(b) = &variant.body {
        return Some(b.clone());
    }
    if variant.len > STATIC_FILE_MAX_IN_RAM {
        return None;
    }
    use std::os::unix::fs::MetadataExt;
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(&variant.path).await.ok()?;
    let meta = file.metadata().await.ok()?;
    if !meta.is_file() || meta.len() != variant.len || (meta.mtime(), meta.mtime_nsec()) != variant.stamp {
        return None;
    }
    let mut bytes = Vec::with_capacity(variant.len as usize);
    file.take(variant.len.saturating_add(1)).read_to_end(&mut bytes).await.ok()?;
    (bytes.len() as u64 == variant.len).then(|| axum::body::Bytes::from(bytes))
}

async fn serve_br_decompressed_identity(
    file: &StaticFile,
    br: &StaticVariant,
    immutable: bool,
    method: &Method,
    req_headers: &axum::http::HeaderMap,
) -> Response {
    let Some(compressed) = read_br_variant_bytes(br).await else {
        return static_not_found_plain();
    };
    let raw = match decompress_br_bounded(&compressed, STATIC_BR_DECOMPRESS_MAX) {
        Ok(raw) => raw,
        Err(BrDecompressError::TooLarge) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                "Decompressed asset exceeds limit\n",
            )
                .into_response();
        }
        Err(BrDecompressError::Corrupt) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                "Failed to decompress asset\n",
            )
                .into_response();
        }
    };
    let etag = static_etag(&raw);
    let mut resp = if etag_matches(req_headers, &etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let len = raw.len() as u64;
        let mut r = if *method == Method::HEAD {
            Response::new(Body::empty())
        } else {
            Response::new(Body::from(raw))
        };
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(file.content_type));
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        r
    };
    let h = resp.headers_mut();
    h.insert(header::ETAG, etag);
    h.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if immutable { "public, max-age=31536000, immutable" } else { "no-cache" }),
    );
    resp.extensions_mut().insert(StaticHit);
    resp
}

pub(super) async fn serve_static_file(file: &StaticFile, immutable: bool, method: &Method, req_headers: &axum::http::HeaderMap) -> Response {
    let (variant, encoding) = match (&file.br, &file.gzip) {
        (Some(v), _) if accepts_encoding(req_headers, "br") => (v, Some("br")),
        (_, Some(v)) if accepts_encoding(req_headers, "gzip") => (v, Some("gzip")),
        (Some(br), _) if file.br_only => {
            return serve_br_decompressed_identity(file, br, immutable, method, req_headers).await;
        }
        _ => (&file.identity, None),
    };
    let mut resp = if etag_matches(req_headers, &variant.etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let mut r = if *method == Method::HEAD {
            Response::new(Body::empty())
        } else {
            match &variant.body {
                Some(b) => Response::new(Body::from(b.clone())),
                None => match static_disk_body(variant).await {
                    Some(body) => Response::new(body),
                    None => return static_not_found_plain(),
                },
            }
        };
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(file.content_type));
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(variant.len));
        if let Some(enc) = encoding {
            h.insert(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
        }
        r
    };
    let h = resp.headers_mut();
    h.insert(header::ETAG, variant.etag.clone());
    if file.br.is_some() || file.gzip.is_some() {
        h.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    }
    h.insert(
        header::CACHE_CONTROL,
        // Hashed build output never changes under its name; the shell and the
        // few unhashed files are revalidated (cheap 304 by ETag) on every use.
        HeaderValue::from_static(if immutable { "public, max-age=31536000, immutable" } else { "no-cache" }),
    );
    resp.extensions_mut().insert(StaticHit);
    resp
}

pub(super) fn static_not_found_plain() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Not found\n",
    )
        .into_response()
}

/// Router fallback: static files from the in-memory set, the app shell for
/// `/` and the known client routes, and a real (non-HTML) 404 for the rest.
pub(super) async fn static_handler(cache: Arc<StaticCache>, req: Request) -> Response {
    let path = req.uri().path();
    let segs = match static_path_check(path) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    // An unknown API path answers in the API's own error shape.
    if segs.first().is_some_and(|s| s == "api") {
        return json_err(StatusCode::NOT_FOUND, "Not found");
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET, HEAD")]).into_response();
    }
    let rel = segs.iter().filter(|s| !s.is_empty()).map(String::as_str).collect::<Vec<_>>().join("/");
    let in_assets = segs.first().is_some_and(|s| s == "assets");

    let shell = rel.is_empty() || (segs.len() == 1 && SPA_ROUTES.contains(&rel.as_str()));
    let known = !rel.is_empty() && cache.current().files.contains_key(&rel);
    let age = cache.check_age();
    if shell && !known && age >= STATIC_SHELL_RECHECK {
        // The shell names hashed chunks: answer from the build that is on
        // disk now, not from one an upgrade has just replaced.
        cache.recheck(STATIC_SHELL_RECHECK).await;
    } else if in_assets && !known && age >= STATIC_MISS_RECHECK_MIN {
        // A new build's chunk requested right after an upgrade.
        cache.recheck(STATIC_MISS_RECHECK_MIN).await;
    } else if age >= STATIC_RECHECK {
        cache.recheck_in_background();
    }
    let set = cache.current();

    if let Some(file) = (!rel.is_empty()).then(|| set.files.get(&rel)).flatten() {
        return serve_static_file(file, in_assets, req.method(), req.headers()).await;
    }
    match set.index() {
        Some(index) if shell => serve_static_file(index, false, req.method(), req.headers()).await,
        _ => static_not_found_plain(),
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    const JS_PLAIN: &[u8] = b"export const greeting = \"hello cellcore\";\n";
    // Valid brotli stream of JS_PLAIN (generated with `brotli -q 11`).
    const JS_BR: &[u8] = &[
        143, 20, 128, 101, 120, 112, 111, 114, 116, 32, 99, 111, 110, 115, 116, 32, 103, 114,
        101, 101, 116, 105, 110, 103, 32, 61, 32, 34, 104, 101, 108, 108, 111, 32, 99, 101, 108,
        108, 99, 111, 114, 101, 34, 59, 10, 3,
    ];
    // Valid 14-byte brotli stream expanding to 4 MiB + 1 KiB of 'A'.
    const OVERSIZED_BR: &[u8] = &[159, 255, 3, 64, 248, 37, 130, 226, 177, 64, 32, 119, 255, 7];

    fn temp_www(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cc-static-br-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("assets")).unwrap();
        dir
    }

    #[tokio::test]
    async fn standalone_br_serves_zero_copy_with_br_and_lazy_decompresses_without_br() {
        let dir = temp_www("standalone");
        // Only the `.br` file exists on disk; no uncompressed sibling.
        fs::write(dir.join("assets/app-1234.js.br"), JS_BR).unwrap();

        let cache = Arc::new(StaticCache::new(dir.clone()));
        let set = cache.current();
        assert!(set.files.contains_key("assets/app-1234.js"), "standalone .br indexed under base name");
        assert!(!set.files.contains_key("assets/app-1234.js.br"), "raw .br path not indexed separately");
        let entry = &set.files["assets/app-1234.js"];
        assert!(entry.br_only);
        assert_eq!(entry.content_type, "text/javascript; charset=utf-8");

        // 1. Client advertises `br`: zero-copy brotli response.
        let req = axum::http::Request::builder()
            .uri("/assets/app-1234.js")
            .header(header::ACCEPT_ENCODING, "gzip, br")
            .body(Body::empty())
            .unwrap();
        let resp = static_handler(Arc::clone(&cache), req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CONTENT_ENCODING).unwrap(), "br");
        assert_eq!(resp.headers().get(header::CONTENT_TYPE).unwrap(), "text/javascript; charset=utf-8");
        assert_eq!(resp.headers().get(header::VARY).unwrap(), "accept-encoding");
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], JS_BR);

        // 2. Client omits `br`: lazily decompressed in memory.
        let req = axum::http::Request::builder()
            .uri("/assets/app-1234.js")
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap();
        let resp = static_handler(Arc::clone(&cache), req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(resp.headers().get(header::CONTENT_TYPE).unwrap(), "text/javascript; charset=utf-8");
        assert_eq!(resp.headers().get(header::CONTENT_LENGTH).unwrap(), JS_PLAIN.len().to_string().as_str());
        let plain_etag = resp.headers().get(header::ETAG).unwrap().clone();
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], JS_PLAIN);

        // 3. Conditional GET with decompressed ETag returns 304 Not Modified.
        let req = axum::http::Request::builder()
            .uri("/assets/app-1234.js")
            .header(header::IF_NONE_MATCH, plain_etag)
            .body(Body::empty())
            .unwrap();
        let resp = static_handler(Arc::clone(&cache), req).await;
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);

        // 4. HEAD without `br` returns Content-Length and empty body.
        let req = axum::http::Request::builder()
            .method(Method::HEAD)
            .uri("/assets/app-1234.js")
            .body(Body::empty())
            .unwrap();
        let resp = static_handler(Arc::clone(&cache), req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CONTENT_LENGTH).unwrap(), JS_PLAIN.len().to_string().as_str());
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert!(body.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standalone_br_lazy_decompression_enforces_size_cap() {
        assert_eq!(
            decompress_br_bounded(OVERSIZED_BR, STATIC_BR_DECOMPRESS_MAX),
            Err(BrDecompressError::TooLarge)
        );
        assert_eq!(decompress_br_bounded(JS_BR, 16), Err(BrDecompressError::TooLarge));
        assert_eq!(decompress_br_bounded(JS_BR, JS_PLAIN.len()), Ok(JS_PLAIN.to_vec()));

        let dir = temp_www("cap");
        fs::write(dir.join("assets/bomb.js.br"), OVERSIZED_BR).unwrap();
        let cache = Arc::new(StaticCache::new(dir.clone()));

        let req = axum::http::Request::builder()
            .uri("/assets/bomb.js")
            .body(Body::empty())
            .unwrap();
        let resp = static_handler(Arc::clone(&cache), req).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let _ = fs::remove_dir_all(&dir);
    }
}
