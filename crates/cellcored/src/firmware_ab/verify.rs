use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    time::Duration,
};

use md5::Digest as _;
use sha2::Sha256;

use super::*;

// ---------------------------------------------------------------------------
// Package Inspection (Zip or Unpacked Directory, 100% Read-Only)
// ---------------------------------------------------------------------------

pub(super) enum PackageSource {
    Zip {
        path: PathBuf,
        /// Lowercase normalized path -> exact entry name inside zip + uncompressed size.
        entries: HashMap<String, (String, u64)>,
    },
    Dir(PathBuf),
}

pub fn validate_source_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("firmware package path is required".into());
    }
    if trimmed.contains('\0') {
        return Err("firmware package path contains NUL byte".into());
    }
    let path = PathBuf::from(trimmed);
    for c in path.components() {
        if matches!(c, Component::ParentDir) {
            return Err("firmware package path must not contain '..' traversal".into());
        }
    }
    if !path.exists() {
        return Err(format!("firmware package path not found: {}", path.display()));
    }
    Ok(path)
}

/// Strict path confinement for HTTP API endpoints (`inspect` and `flash`):
/// rejects symlinks, non-regular/non-dir files (device nodes, FIFOs), and any
/// canonical path outside `/tmp/` or `/usrdata/` (respecting `crate::paths::p`).
pub fn validate_http_source_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("firmware package path is required".into());
    }
    if trimmed.contains('\0') {
        return Err("firmware package path contains NUL byte".into());
    }
    if !trimmed.starts_with('/') {
        return Err("firmware package path must be an absolute path under /tmp/ or /usrdata/".into());
    }
    let raw_path = PathBuf::from(trimmed);
    for c in raw_path.components() {
        if matches!(c, Component::ParentDir) {
            return Err("firmware package path must not contain '..' traversal".into());
        }
    }

    let mapped = PathBuf::from(crate::paths::p(trimmed));
    let sym_meta = fs::symlink_metadata(&mapped)
        .map_err(|_| format!("firmware package path not found: {trimmed}"))?;
    if sym_meta.file_type().is_symlink() {
        return Err("firmware package path must not be a symlink".into());
    }
    if !(sym_meta.file_type().is_file() || sym_meta.file_type().is_dir()) {
        return Err("firmware package path must be a regular file or directory".into());
    }

    let canon = fs::canonicalize(&mapped)
        .map_err(|e| format!("failed to canonicalize firmware package path: {e}"))?;
    let canon_meta = fs::metadata(&canon)
        .map_err(|e| format!("failed to stat firmware package path: {e}"))?;
    if !(canon_meta.is_file() || canon_meta.is_dir()) {
        return Err("firmware package path must be a regular file or directory".into());
    }

    let allowed_roots: Vec<PathBuf> = ["/tmp", "/usrdata"]
        .into_iter()
        .map(|root| {
            let p = PathBuf::from(crate::paths::p(root));
            fs::canonicalize(&p).unwrap_or(p)
        })
        .collect();

    if !allowed_roots
        .iter()
        .any(|root| canon.starts_with(root) && canon != *root)
    {
        return Err(
            "firmware package path must reside strictly inside /tmp/ or /usrdata/".into(),
        );
    }

    Ok(canon)
}

pub(super) fn parse_unzip_list(stdout: &str) -> HashMap<String, (String, u64)> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Archive:")
            || trimmed.starts_with("Length")
            || trimmed.starts_with("---")
        {
            continue;
        }
        // Info-ZIP `unzip -l` format: `<len>  <date> <time>   <name>`
        let mut parts = trimmed.splitn(4, char::is_whitespace);
        let Some(len_s) = parts.next() else { continue };
        let Ok(len) = len_s.parse::<u64>() else { continue };
        let rest = parts.collect::<Vec<_>>().join(" ");
        let mut rest_parts = rest.trim_start().splitn(3, char::is_whitespace);
        let Some(_date) = rest_parts.next() else { continue };
        let Some(_time) = rest_parts.next() else { continue };
        let Some(name_raw) = rest_parts.next() else { continue };
        let name = name_raw.trim_start();
        if name.is_empty() || name.ends_with('/') {
            continue;
        }
        let norm = normalize_rel_path(name).to_ascii_lowercase();
        map.insert(norm, (name.to_string(), len));
    }
    map
}

impl PackageSource {
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        if path.is_dir() {
            return Ok(Self::Dir(path.to_path_buf()));
        }
        let p_str = path
            .to_str()
            .ok_or_else(|| "firmware package path is not valid UTF-8".to_string())?;
        let listing = run_tool_timeout("/usr/bin/unzip", &["-l", p_str], Duration::from_secs(30))
            .map_err(|e| format!("failed to list zip archive {}: {e}", path.display()))?;
        let entries = parse_unzip_list(&listing);
        if entries.is_empty() {
            return Err(format!("zip archive {} contains no files", path.display()));
        }
        Ok(Self::Zip {
            path: path.to_path_buf(),
            entries,
        })
    }

    fn kind_label(&self) -> &'static str {
        match self {
            Self::Zip { .. } => "zip",
            Self::Dir(_) => "directory",
        }
    }

    /// Detect optional top-level directory prefix inside a zip or unpacked folder (e.g. `RM551EGL.../md5.txt`).
    fn find_entry_by_suffix(&self, suffix_lower: &str) -> Option<(String, String)> {
        match self {
            Self::Zip { entries, .. } => {
                // Exact match first
                if let Some((orig, _)) = entries.get(suffix_lower) {
                    return Some((String::new(), orig.clone()));
                }
                // One top-level folder prefix `<prefix>/<suffix>`
                let needle = format!("/{suffix_lower}");
                for (norm, (orig, _)) in entries {
                    if let Some(prefix) = norm.strip_suffix(&needle)
                        && !prefix.contains('/')
                    {
                        return Some((format!("{prefix}/"), orig.clone()));
                    }
                }
                None
            }
            Self::Dir(root) => {
                let direct = root.join(suffix_lower);
                if direct.is_file() {
                    return Some((String::new(), suffix_lower.to_string()));
                }
                // Check one level of nested subfolder
                if let Ok(rd) = fs::read_dir(root) {
                    for e in rd.flatten() {
                        if e.path().is_dir() {
                            let cand = e.path().join(suffix_lower);
                            if cand.is_file() {
                                let pfx = format!("{}/", e.file_name().to_string_lossy());
                                return Some((pfx.clone(), format!("{pfx}{suffix_lower}")));
                            }
                        }
                    }
                }
                None
            }
        }
    }

    pub(super) fn find_rawprogram(&self) -> Result<(String, String), String> {
        match self {
            Self::Zip { entries, .. } => {
                let mut candidates: Vec<(String, String)> = Vec::new();
                for (norm, (orig, _)) in entries {
                    let fname = norm.rsplit('/').next().unwrap_or("");
                    if fname.starts_with("rawprogram_nand_") && fname.ends_with("_update.xml") {
                        let prefix = norm
                            .split_once("update/firehose/")
                            .map(|(p, _)| p.to_string())
                            .unwrap_or_default();
                        candidates.push((prefix, orig.clone()));
                    }
                }
                candidates.sort_by(|a, b| a.1.cmp(&b.1));
                candidates
                    .into_iter()
                    .find(|(_, orig)| orig.to_ascii_lowercase().contains("p4k_b256k"))
                    .or_else(|| {
                        entries
                            .iter()
                            .find(|(n, _)| {
                                let f = n.rsplit('/').next().unwrap_or("");
                                f.starts_with("rawprogram_nand_") && f.ends_with("_update.xml")
                            })
                            .map(|(n, (orig, _))| {
                                let pfx = n
                                    .split_once("update/firehose/")
                                    .map(|(p, _)| p.to_string())
                                    .unwrap_or_default();
                                (pfx, orig.clone())
                            })
                    })
                    .ok_or_else(|| {
                        "could not find update/firehose/rawprogram_nand_*_update.xml in zip archive"
                            .into()
                    })
            }
            Self::Dir(root) => {
                let mut search_roots = vec![(String::new(), root.clone())];
                if let Ok(rd) = fs::read_dir(root) {
                    for e in rd.flatten() {
                        if e.path().is_dir() {
                            let pfx = format!("{}/", e.file_name().to_string_lossy());
                            search_roots.push((pfx, e.path()));
                        }
                    }
                }
                for (pfx, base) in search_roots {
                    let fh = base.join("update/firehose");
                    let Ok(rd) = fs::read_dir(&fh) else { continue };
                    let mut matches: Vec<String> = rd
                        .flatten()
                        .filter_map(|e| {
                            let name = e.file_name().to_string_lossy().to_string();
                            let low = name.to_ascii_lowercase();
                            if low.starts_with("rawprogram_nand_") && low.ends_with("_update.xml") {
                                Some(name)
                            } else {
                                None
                            }
                        })
                        .collect();
                    matches.sort();
                    if let Some(chosen) = matches
                        .iter()
                        .find(|m| m.to_ascii_lowercase().contains("p4k_b256k"))
                        .or_else(|| matches.first())
                    {
                        return Ok((pfx.clone(), format!("{pfx}update/firehose/{chosen}")));
                    }
                }
                Err("could not find update/firehose/rawprogram_nand_*_update.xml in firmware directory".into())
            }
        }
    }

    fn read_text(&self, rel: &str) -> Result<String, String> {
        match self {
            Self::Zip { path, .. } => {
                let p_str = path.to_str().ok_or("non-UTF-8 zip path")?;
                run_tool_timeout("/usr/bin/unzip", &["-p", p_str, rel], Duration::from_secs(30))
            }
            Self::Dir(root) => fs::read_to_string(root.join(rel))
                .map_err(|e| format!("read {}: {e}", root.join(rel).display())),
        }
    }

    pub(super) fn resolve_image_entry(&self, prefix: &str, relpath: &str) -> Result<(String, Option<u64>), String> {
        let joined = format!("{prefix}{relpath}");
        match self {
            Self::Zip { entries, .. } => {
                let key = joined.to_ascii_lowercase();
                if let Some((orig, sz)) = entries.get(&key) {
                    return Ok((orig.clone(), Some(*sz)));
                }
                Err(format!("image '{joined}' missing from zip archive"))
            }
            Self::Dir(root) => {
                let full = root.join(&joined);
                if full.is_file() {
                    let sz = fs::metadata(&full).ok().map(|m| m.len());
                    return Ok((joined, sz));
                }
                // Case-insensitive lookup inside parent dir (e.g. NON-HLOS.ubi)
                if let (Some(parent), Some(fname)) = (full.parent(), full.file_name())
                    && let Ok(rd) = fs::read_dir(parent)
                {
                    let want = fname.to_string_lossy().to_ascii_lowercase();
                    for e in rd.flatten() {
                        if e.file_name().to_string_lossy().to_ascii_lowercase() == want
                            && e.path().is_file()
                        {
                            let rel_found = e
                                .path()
                                .strip_prefix(root)
                                .ok()
                                .map(|p| p.to_string_lossy().to_string())
                                .unwrap_or(joined);
                            let sz = e.metadata().ok().map(|m| m.len());
                            return Ok((rel_found, sz));
                        }
                    }
                }
                Err(format!("image '{}' missing from firmware directory", full.display()))
            }
        }
    }
}

pub fn inspect_package(
    source_path: &Path,
    scope: FlashScope,
    allow_project_mismatch: bool,
    allow_no_manifest: bool,
) -> Result<InspectReport, String> {
    let mtds = read_proc_mtd()?;
    let layout = detect_ab_layout(&mtds)?;
    let active_slot = detect_active_slot()?;
    let attached_mtds = read_attached_ubi_mtds();
    let (dev_proj, dev_rev) = read_device_project_info();

    let pkg = PackageSource::open(source_path)?;
    let (prefix, rawprogram_file) = pkg.find_rawprogram()?;
    let raw_xml = pkg.read_text(&rawprogram_file)?;
    let manifest = parse_rawprogram_xml(&raw_xml)?;

    let md5s = if let Some((_, md5_entry)) = pkg.find_entry_by_suffix("md5.txt") {
        let txt = pkg.read_text(&md5_entry)?;
        parse_md5_txt(&txt)
    } else {
        HashMap::new()
    };

    let mut plan = build_flash_plan(
        &layout,
        active_slot,
        scope,
        &manifest,
        &md5s,
        &attached_mtds,
        allow_no_manifest,
        dev_proj.as_deref(),
        dev_rev.as_deref(),
        allow_project_mismatch,
    )?;

    // Resolve each image entry in the package and check uncompressed size <= mtd.size
    for part in &mut plan.partitions {
        let (_, sz) = pkg.resolve_image_entry(&prefix, &part.zip_relpath)?;
        if let Some(bytes) = sz
            && bytes > part.mtd_size
        {
            return Err(format!(
                "image '{}' ({bytes} bytes) exceeds target partition '{}' size ({} bytes)",
                part.zip_relpath, part.target_partition, part.mtd_size
            ));
        }
        part.file_size = sz;
    }

    let tmp_avail_mib = statvfs_avail_mib("/tmp");
    let tmp_space_ok = match &pkg {
        PackageSource::Dir(_) => true,
        PackageSource::Zip { .. } => tmp_avail_mib.is_none_or(|m| m >= MIN_STAGE_FREE_MIB),
    };
    if !tmp_space_ok {
        plan.warnings.push(format!(
            "/tmp has {} MiB free (recommended >= {MIN_STAGE_FREE_MIB} MiB for single-image zip staging)",
            tmp_avail_mib.unwrap_or(0)
        ));
    }

    Ok(InspectReport {
        source_path: source_path.display().to_string(),
        source_kind: pkg.kind_label().to_string(),
        rawprogram_file,
        md5_entries: md5s.len(),
        tmp_avail_mib,
        tmp_space_ok,
        plan,
        package_sha256: None,
    })
}

// ---------------------------------------------------------------------------
// Package identity and typed confirmation (HTTP flash / forced slot switch)
// ---------------------------------------------------------------------------

/// Files of a package directory, sorted by relative path. Symlinks and
/// special files are refused so the identity covers exactly what is read.
pub(super) fn package_dir_files(root: &Path) -> Result<Vec<(String, PathBuf, fs::Metadata)>, String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
        for ent in rd {
            let ent = ent.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let path = ent.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| "package walk left the package directory".to_string())?
                    .to_string_lossy()
                    .into_owned();
                out.push((rel, path, meta));
            } else {
                return Err(format!(
                    "firmware package contains a symlink or special file: {}",
                    path.display()
                ));
            }
            if out.len() > 4096 {
                return Err("firmware package directory has too many files".into());
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

pub(super) fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
    }
    Ok(hex::encode(sha.finalize()))
}

/// SHA-256 identity of a firmware package. For a zip (or any single file) it
/// is the file's SHA-256, the value the upload endpoint reports. For an
/// extracted directory it is the SHA-256 of a listing of every file's
/// relative path, size and SHA-256, in path order.
pub fn package_sha256(source: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(source).map_err(|e| format!("stat {}: {e}", source.display()))?;
    if meta.is_file() {
        return sha256_file(source);
    }
    if !meta.is_dir() {
        return Err("firmware package must be a regular file or a directory".into());
    }
    let mut sha = Sha256::new();
    sha.update(b"cellcore-firmware-dir-v1\n");
    for (rel, path, meta) in package_dir_files(source)? {
        let file_sha = sha256_file(&path)?;
        sha.update(format!("{}\0{rel}\0{file_sha}\n", meta.len()).as_bytes());
    }
    Ok(hex::encode(sha.finalize()))
}

/// Cheap change detector for the window between hashing a package and the
/// flash worker opening it: inode, size and mtime of every file.
pub(super) fn package_fingerprint(source: &Path) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt as _;
    let one = |rel: &str, m: &fs::Metadata| {
        format!("{rel}\0{}\0{}\0{}\0{}.{}\n", m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec())
    };
    let meta = fs::symlink_metadata(source).map_err(|e| format!("stat {}: {e}", source.display()))?;
    if meta.is_file() {
        return Ok(one("", &meta));
    }
    let mut out = String::new();
    for (rel, _, m) in package_dir_files(source)? {
        out.push_str(&one(&rel, &m));
    }
    Ok(out)
}

/// The safety overrides a flash request carries, in audit/UI wording.
pub fn flash_overrides(
    scope: FlashScope,
    allow_project_mismatch: bool,
    allow_no_manifest: bool,
    verify_readback: bool,
) -> Vec<&'static str> {
    let mut v = Vec::new();
    if scope == FlashScope::Full {
        v.push("scope=full (bootloader partitions)");
    }
    if allow_project_mismatch {
        v.push("allowProjectMismatch");
    }
    if allow_no_manifest {
        v.push("allowNoManifest");
    }
    if !verify_readback {
        v.push("verifyReadback=false");
    }
    v
}

/// What the caller must type to start a flash of `target`. A request that
/// widens the blast radius (bootloader scope, or any safety check turned
/// off) needs a different phrase from an ordinary one, so the confirmation
/// for a routine rootfs flash can never be replayed for a risky one.
pub fn flash_confirm_phrase(target: Slot, overrides: &[&str]) -> String {
    if overrides.is_empty() {
        format!("FLASH {}", target.suffix())
    } else {
        format!("FLASH {} WITH OVERRIDES", target.suffix())
    }
}

/// What the caller must type to force-activate a slot whose last flash did
/// not finish cleanly.
pub fn force_switch_confirm_phrase(target: Slot) -> String {
    format!("FORCE SWITCH {}", target.suffix())
}

