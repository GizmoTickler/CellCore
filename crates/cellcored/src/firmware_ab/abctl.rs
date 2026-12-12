use std::{
    collections::HashSet,
    ffi::CString,
    fs,
    io::Read,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use super::*;

// ---------------------------------------------------------------------------
// Hardware & Filesystem Probing
// ---------------------------------------------------------------------------

pub fn read_proc_mtd() -> Result<Vec<MtdPartition>, String> {
    let raw = fs::read_to_string(crate::paths::p("/proc/mtd"))
        .map_err(|e| format!("read /proc/mtd: {e}"))?;
    Ok(parse_proc_mtd(&raw))
}

pub fn read_attached_ubi_mtds() -> HashSet<u32> {
    let mut set = HashSet::new();
    let dir = crate::paths::p("/sys/class/ubi");
    let Ok(entries) = fs::read_dir(&dir) else {
        return set;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with("ubi") || name.contains('_') {
            continue;
        }
        let mtd_file = e.path().join("mtd_num");
        if let Ok(s) = fs::read_to_string(&mtd_file)
            && let Ok(num) = s.trim().parse::<u32>()
        {
            set.insert(num);
        }
    }
    set
}

pub fn read_device_project_info() -> (Option<String>, Option<String>) {
    fs::read_to_string(crate::paths::p("/etc/quectel-project-version"))
        .map(|s| parse_project_version_file(&s))
        .unwrap_or((None, None))
}

pub(super) fn run_tool_timeout(prog: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    let resolved = crate::paths::program(prog);
    let mut child = Command::new(&resolved)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("exec {prog}: {e}"))?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = std::time::Instant::now() + timeout;
    let mut nap_step = 0;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(crate::proc_exec::child_poll_nap(&mut nap_step)),
            Err(e) => return Err(format!("wait {prog}: {e}")),
        }
    };

    let stdout = String::from_utf8_lossy(&out_reader.join().unwrap_or_default()).to_string();
    let stderr = String::from_utf8_lossy(&err_reader.join().unwrap_or_default()).to_string();

    match status {
        None => Err(format!("{prog} timed out after {}s", timeout.as_secs())),
        Some(st) if st.success() => Ok(stdout),
        Some(st) => {
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            Err(format!("{prog} exited {:?}: {detail}", st.code()))
        }
    }
}

/// Check whether `/sbin/abctl` is present on this platform (optional capability;
/// absent on single-bank or non-Quectel Yocto/Fibocom Linux modems).
pub fn is_abctl_available() -> bool {
    Path::new(&crate::paths::program("/sbin/abctl")).exists()
}

pub fn detect_active_slot() -> Result<Slot, String> {
    let from_abctl = if is_abctl_available() {
        run_tool_timeout("/sbin/abctl", &["--boot_slot"], Duration::from_secs(5))
            .ok()
            .and_then(|s| Slot::parse(&s))
    } else {
        None
    };
    let from_cmdline = fs::read_to_string(crate::paths::p("/proc/cmdline"))
        .ok()
        .and_then(|s| parse_cmdline_slot(&s));

    match (from_abctl, from_cmdline) {
        (Some(a), Some(b)) if a != b => Err(format!(
            "active slot disagreement: abctl reports {} while /proc/cmdline reports {}",
            a.suffix(),
            b.suffix()
        )),
        (Some(a), _) => Ok(a),
        (None, Some(b)) => Ok(b),
        (None, None) => Err(
            "unable to determine active boot slot from /sbin/abctl --boot_slot or /proc/cmdline"
                .into(),
        ),
    }
}

pub fn read_ab_unbootable(slot: Slot) -> Option<bool> {
    if !is_abctl_available() {
        return None;
    }
    let idx = slot.index().to_string();
    let out = run_tool_timeout("/sbin/abctl", &["--get_unbootable", &idx], Duration::from_secs(5)).ok()?;
    match out.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

pub fn read_trialboot_status() -> Option<bool> {
    if !is_abctl_available() {
        return None;
    }
    let out = run_tool_timeout("/sbin/abctl", &["--get_trialboot_status"], Duration::from_secs(5)).ok()?;
    match out.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

pub fn read_rci_info() -> Option<RciInfo> {
    if !is_abctl_available() {
        return None;
    }
    let out = run_tool_timeout("/sbin/abctl", &["--print_rci"], Duration::from_secs(5)).ok()?;
    Some(parse_rci_output(&out))
}

pub(super) fn statvfs_avail_bytes(path: &str) -> Option<u64> {
    let mapped = crate::paths::p(path);
    let c = CString::new(Path::new(&mapped).as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let bytes = (st.f_bavail as u128).saturating_mul(st.f_frsize as u128);
    Some(bytes.min(u64::MAX as u128) as u64)
}

pub(super) fn statvfs_avail_mib(path: &str) -> Option<u64> {
    statvfs_avail_bytes(path).map(|b| b / (1024 * 1024))
}

pub(super) fn detect_vendor_ab_init_enabled() -> (bool, bool) {
    let dir = crate::paths::p("/etc/rc.d");
    let Ok(entries) = fs::read_dir(&dir) else {
        return (false, false);
    };
    let mut ab_updater = false;
    let mut mirror_copy = false;
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with('S') {
            continue;
        }
        if name.contains("ab-updater") {
            ab_updater = true;
        }
        if name.contains("mirror_copy") {
            mirror_copy = true;
        }
    }
    (ab_updater, mirror_copy)
}

pub fn detect_conflicting_vendor_ab_procs() -> Vec<String> {
    let mut found = Vec::new();
    let proc_dir = crate::paths::p("/proc");
    let Ok(entries) = fs::read_dir(&proc_dir) else {
        return found;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let comm = fs::read_to_string(e.path().join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let cmdline_raw = fs::read(e.path().join("cmdline")).unwrap_or_default();
        let argv0 = cmdline_raw
            .split(|&b| b == 0)
            .next()
            .map(|s| String::from_utf8_lossy(s).to_string())
            .unwrap_or_default();
        let argv0_base = Path::new(&argv0)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        for target in ["mirror_copy", "ab-updater"] {
            if comm == target || argv0_base == target {
                found.push(format!("{target} (pid {name})"));
                break;
            }
        }
    }
    found.sort();
    found
}

pub fn load_persisted_state() -> PersistedAbFlashState {
    crate::state::load_json_or_default(AB_STATE_PATH)
}

pub fn save_persisted_state(st: &PersistedAbFlashState) -> Result<(), String> {
    crate::state::save_json_atomic(AB_STATE_PATH, st, 0o600)
}

pub fn probe_ab_status(job: AbJobProgress) -> AbStatusResponse {
    let (project_name, project_rev) = read_device_project_info();
    let tmp_avail_mib = statvfs_avail_mib("/tmp");
    let (ab_updater_enabled, mirror_copy_enabled) = detect_vendor_ab_init_enabled();
    let last_state = load_persisted_state();
    let abctl_available = is_abctl_available();

    let mtds = match read_proc_mtd() {
        Ok(m) => m,
        Err(e) => {
            return AbStatusResponse {
                supported: false,
                ab_supported: false,
                abctl_available,
                unsupported_reason: Some(e),
                total_mtds: 0,
                ab_base_count: 0,
                active_slot: detect_active_slot().ok(),
                inactive_slot: None,
                slot_a_unbootable: None,
                slot_b_unbootable: None,
                trial_boot_active: None,
                rci: None,
                project_name,
                project_rev,
                tmp_avail_mib,
                ab_updater_enabled,
                mirror_copy_enabled,
                job,
                last_state,
            };
        }
    };

    let layout = match detect_ab_layout(&mtds) {
        Ok(l) => l,
        Err(reason) => {
            let active = detect_active_slot().ok();
            let dyn_bases = discover_dynamic_ab_bases(&mtds);
            return AbStatusResponse {
                supported: false,
                ab_supported: false,
                abctl_available,
                unsupported_reason: Some(reason),
                total_mtds: mtds.len(),
                ab_base_count: dyn_bases.len(),
                active_slot: active,
                inactive_slot: active.map(Slot::other),
                slot_a_unbootable: read_ab_unbootable(Slot::A),
                slot_b_unbootable: read_ab_unbootable(Slot::B),
                trial_boot_active: read_trialboot_status(),
                rci: read_rci_info(),
                project_name,
                project_rev,
                tmp_avail_mib,
                ab_updater_enabled,
                mirror_copy_enabled,
                job,
                last_state,
            };
        }
    };

    let active_slot = detect_active_slot().ok();
    let ab_supported = abctl_available;
    let unsupported_reason = (!ab_supported).then(|| {
        "Dual-slot MTD partitions detected, but /sbin/abctl is not present on this platform (A/B slot switching disabled)".to_string()
    });
    AbStatusResponse {
        supported: ab_supported,
        ab_supported,
        abctl_available,
        unsupported_reason,
        total_mtds: layout.total_mtds,
        ab_base_count: layout.ab_bases.len(),
        active_slot,
        inactive_slot: active_slot.map(Slot::other),
        slot_a_unbootable: read_ab_unbootable(Slot::A),
        slot_b_unbootable: read_ab_unbootable(Slot::B),
        trial_boot_active: read_trialboot_status(),
        rci: read_rci_info(),
        project_name,
        project_rev,
        tmp_avail_mib,
        ab_updater_enabled,
        mirror_copy_enabled,
        job,
        last_state,
    }
}


// ---------------------------------------------------------------------------
// Exclusive Process Lock & Cleanup Guards
// ---------------------------------------------------------------------------

pub(super) struct AbFlockGuard {
    file: fs::File,
}

impl Drop for AbFlockGuard {
    fn drop(&mut self) {
        // Explicitly unlock before closing: in a multi-threaded daemon (or
        // parallel test suite) another thread may be mid-fork() before
        // O_CLOEXEC takes effect, keeping the open file description alive
        // briefly after close(2). LOCK_UN releases the lock immediately.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub(super) fn acquire_ab_flock() -> Result<AbFlockGuard, String> {
    let lock_path = crate::paths::p(AB_LOCK_PATH);
    if let Some(parent) = Path::new(&lock_path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("open {lock_path}: {e}"))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Err("another A/B firmware flash or slot switch is already in progress".into());
        }
        return Err(format!("flock {lock_path}: {err}"));
    }
    Ok(AbFlockGuard { file })
}

pub(super) struct RemoveFileGuard(pub(super) Option<PathBuf>);
impl Drop for RemoveFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub(super) struct RemoveDirGuard(pub(super) PathBuf);
impl Drop for RemoveDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) struct UbiDetachGuard(pub(super) Option<u32>);
impl Drop for UbiDetachGuard {
    fn drop(&mut self) {
        if let Some(dev) = self.0.take() {
            let d = dev.to_string();
            let _ = run_tool_timeout("/usr/sbin/ubidetach", &["-d", &d], Duration::from_secs(15));
        }
    }
}

pub(super) struct UmountGuard(pub(super) Option<String>);
impl Drop for UmountGuard {
    fn drop(&mut self) {
        if let Some(mnt) = self.0.take() {
            let _ = run_tool_timeout("sync", &[], Duration::from_secs(10));
            for _ in 0..3 {
                if run_tool_timeout("umount", &[&mnt], Duration::from_secs(15)).is_ok() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            let _ = run_tool_timeout("umount", &["-l", &mnt], Duration::from_secs(10));
        }
    }
}

