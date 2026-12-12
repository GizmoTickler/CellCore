use std::{
    fs,
    io::{Read, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use md5::Digest as _;
use sha2::Sha256;

use crate::state::AppState;

use super::*;

// ---------------------------------------------------------------------------
// Streaming Extraction, Hashing, Flashing & Verification
// ---------------------------------------------------------------------------

struct StreamedImage {
    /// Path on disk when staged (None for zip dry-run).
    disk_path: Option<PathBuf>,
    /// True if `disk_path` is a temporary extracted file that must be deleted after use.
    is_staged_temp: bool,
    size: u64,
    md5_hex: String,
    sha256_hex: String,
    magic4: [u8; 4],
}

pub(super) fn stream_hash_and_maybe_stage<R: Read>(
    reader: &mut R,
    out_file: Option<&mut fs::File>,
    max_bytes: u64,
    deadline: Option<(std::os::fd::RawFd, std::time::Instant)>,
) -> Result<(u64, String, String, [u8; 4]), String> {
    let mut md5 = md5::Md5::new();
    let mut sha = Sha256::new();
    let mut magic4 = [0u8; 4];
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    let mut out = out_file;

    loop {
        if let Some((fd, dl)) = deadline {
            loop {
                let now = std::time::Instant::now();
                if now >= dl {
                    return Err(format!(
                        "unzip stream timed out after {}s",
                        UNZIP_STREAM_TIMEOUT.as_secs()
                    ));
                }
                let rem_ms = dl
                    .saturating_duration_since(now)
                    .as_millis()
                    .min(500) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
                if rc > 0 {
                    break;
                }
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(format!("poll image stream: {err}"));
                }
            }
        }
        let n = reader.read(&mut buf).map_err(|e| format!("read image stream: {e}"))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if total < 4 {
            let need = (4 - total) as usize;
            let take = need.min(n);
            magic4[total as usize..total as usize + take].copy_from_slice(&chunk[..take]);
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(format!(
                "image stream exceeded target MTD capacity ({max_bytes} bytes)"
            ));
        }
        md5.update(chunk);
        sha.update(chunk);
        if let Some(f) = out.as_deref_mut() {
            f.write_all(chunk).map_err(|e| format!("write staged image: {e}"))?;
        }
    }
    if let Some(f) = out {
        f.flush().map_err(|e| format!("flush staged image: {e}"))?;
    }
    if total == 0 {
        return Err("image file is empty (0 bytes)".into());
    }
    Ok((
        total,
        hex::encode(md5.finalize()),
        hex::encode(sha.finalize()),
        magic4,
    ))
}

fn prepare_single_image(
    pkg: &PackageSource,
    entry_name: &str,
    stage_dir: &Path,
    part: &PlannedPartition,
    need_disk_file: bool,
) -> Result<StreamedImage, String> {
    match pkg {
        PackageSource::Dir(root) => {
            let full = root.join(entry_name);
            let mut f = fs::File::open(&full)
                .map_err(|e| format!("open {}: {e}", full.display()))?;
            let (size, md5_hex, sha256_hex, magic4) =
                stream_hash_and_maybe_stage(&mut f, None, part.mtd_size, None)?;
            Ok(StreamedImage {
                disk_path: Some(full),
                is_staged_temp: false,
                size,
                md5_hex,
                sha256_hex,
                magic4,
            })
        }
        PackageSource::Zip { path, .. } => {
            let p_str = path.to_str().ok_or("non-UTF-8 zip path")?;
            let mut child = Command::new(crate::paths::program("/usr/bin/unzip"))
                .args(["-p", p_str, entry_name])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("spawn unzip -p for {entry_name}: {e}"))?;

            let mut stdout = child
                .stdout
                .take()
                .ok_or_else(|| "unzip -p missing stdout pipe".to_string())?;
            let mut stderr = child.stderr.take();
            let err_thread = std::thread::spawn(move || {
                let mut s = Vec::new();
                if let Some(p) = stderr.as_mut() {
                    let _ = p.read_to_end(&mut s);
                }
                s
            });

            let staged_path = if need_disk_file {
                crate::ota::check_tmpfs_headroom(stage_dir, part.file_size.unwrap_or(0))?;
                Some(stage_dir.join(format!("{}.img", part.target_partition)))
            } else {
                None
            };
            let mut tmp_file = match &staged_path {
                Some(sp) => {
                    let _ = fs::remove_file(sp);
                    match crate::state::create_private_tmp(sp, 0o600) {
                        Ok(f) => Some(f),
                        Err(e) => {
                            let _ = child.kill();
                            let _ = child.wait();
                            drop(stdout);
                            let _ = err_thread.join();
                            return Err(format!("create staged file {}: {e}", sp.display()));
                        }
                    }
                }
                None => None,
            };

            let deadline = std::time::Instant::now() + UNZIP_STREAM_TIMEOUT;
            let stdout_fd = stdout.as_raw_fd();
            let stream_res = stream_hash_and_maybe_stage(
                &mut stdout,
                tmp_file.as_mut(),
                part.mtd_size,
                Some((stdout_fd, deadline)),
            );
            drop(tmp_file);
            drop(stdout);

            if let Err(e) = stream_res {
                let _ = child.kill();
                let _ = child.wait();
                let _ = err_thread.join();
                if let Some(sp) = &staged_path {
                    let _ = fs::remove_file(sp);
                }
                return Err(e);
            }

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
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = err_thread.join();
                        if let Some(sp) = &staged_path {
                            let _ = fs::remove_file(sp);
                        }
                        return Err(format!("wait unzip -p: {e}"));
                    }
                }
            };
            let err_bytes = err_thread.join().unwrap_or_default();

            let (size, md5_hex, sha256_hex, magic4) = stream_res.unwrap();
            let Some(status) = status else {
                if let Some(sp) = &staged_path {
                    let _ = fs::remove_file(sp);
                }
                return Err(format!(
                    "unzip -p {entry_name} timed out after {}s",
                    UNZIP_STREAM_TIMEOUT.as_secs()
                ));
            };
            if !status.success() {
                if let Some(sp) = &staged_path {
                    let _ = fs::remove_file(sp);
                }
                return Err(format!(
                    "unzip -p {entry_name} failed ({:?}): {}",
                    status.code(),
                    String::from_utf8_lossy(&err_bytes).trim()
                ));
            }
            Ok(StreamedImage {
                disk_path: staged_path,
                is_staged_temp: need_disk_file,
                size,
                md5_hex,
                sha256_hex,
                magic4,
            })
        }
    }
}

pub(super) fn sha256_first_n_bytes(path: &Path, limit: u64) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("open {} for verify: {e}", path.display()))?;
    let mut sha = Sha256::new();
    let mut remaining = limit;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = f
            .read(&mut buf[..want])
            .map_err(|e| format!("read {} for verify: {e}", path.display()))?;
        if n == 0 {
            return Err(format!(
                "short read-back on {}: expected {limit} bytes, got {}",
                path.display(),
                limit - remaining
            ));
        }
        sha.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hex::encode(sha.finalize()))
}

pub(super) fn pick_unused_ubi_dev() -> u32 {
    let sys_ubi = crate::paths::p("/sys/class/ubi");
    for cand in 7u32..=15 {
        let sys_p = PathBuf::from(&sys_ubi).join(format!("ubi{cand}"));
        let dev_p = PathBuf::from(crate::paths::p(&format!("/dev/ubi{cand}")));
        if !sys_p.exists() && !dev_p.exists() {
            return cand;
        }
    }
    7
}

pub(super) fn check_usrdata_space_for_cellcored() -> Result<u64, String> {
    let src_path = PathBuf::from(crate::paths::p("/usr/sbin/cellcored"));
    let src_meta = fs::metadata(&src_path).map_err(|_| {
        format!(
            "cannot preserve CellCore: {} does not exist",
            src_path.display()
        )
    })?;
    if !src_meta.is_file() {
        return Err(format!(
            "cannot preserve CellCore: {} is not a regular file",
            src_path.display()
        ));
    }
    let cellcored_size = src_meta.len();
    let need = cellcored_size.saturating_add(FLASH_SPACE_HEADROOM_BYTES);
    let usrdata_dir = PathBuf::from(crate::paths::p("/usrdata"));
    let avail = statvfs_avail_bytes("/usrdata").ok_or_else(|| {
        format!(
            "cannot preserve CellCore: unable to check available space on {}",
            usrdata_dir.display()
        )
    })?;
    if avail < need {
        return Err(format!(
            "insufficient /usrdata space to preserve CellCore: {} bytes available, need at least {} bytes (cellcored {} + 16 MiB headroom)",
            avail, need, cellcored_size
        ));
    }
    Ok(cellcored_size)
}

fn stage_cellcored_to_usrdata(log: &mut impl FnMut(&str)) -> Result<(), String> {
    let _ = check_usrdata_space_for_cellcored()?;
    let src_path = PathBuf::from(crate::paths::p("/usr/sbin/cellcored"));
    let dst_dir = PathBuf::from(crate::paths::p("/usrdata/bin"));
    fs::create_dir_all(&dst_dir).map_err(|e| format!("mkdir {}: {e}", dst_dir.display()))?;
    let dst_path = dst_dir.join("cellcored");
    let tmp_path = dst_dir.join(format!(".cellcored.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_path);

    let mut src_f = fs::File::open(&src_path).map_err(|e| format!("open {}: {e}", src_path.display()))?;
    let mut tmp_f = crate::state::create_private_tmp(&tmp_path, 0o755)
        .map_err(|e| format!("create {}: {e}", tmp_path.display()))?;
    let mut guard = RemoveFileGuard(Some(tmp_path.clone()));

    let mut src_sha = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut copied: u64 = 0;
    loop {
        let n = src_f.read(&mut buf).map_err(|e| format!("read cellcored: {e}"))?;
        if n == 0 {
            break;
        }
        src_sha.update(&buf[..n]);
        tmp_f
            .write_all(&buf[..n])
            .map_err(|e| format!("write staged /usrdata/bin/cellcored: {e}"))?;
        copied += n as u64;
    }
    tmp_f.sync_all().map_err(|e| format!("sync staged cellcored: {e}"))?;
    drop(tmp_f);

    let expected = hex::encode(src_sha.finalize());
    let actual = sha256_first_n_bytes(&tmp_path, copied)?;
    if actual != expected {
        return Err("SHA-256 mismatch while staging /usrdata/bin/cellcored".into());
    }
    crate::state::atomic_rename_file(&tmp_path, &dst_path)?;
    guard.0 = None;
    log(&format!(
        "Staged verified /usrdata/bin/cellcored ({copied} bytes, sha256={}…)",
        &actual[..12]
    ));
    Ok(())
}

pub(super) fn inject_overlay_hooks_into_mounted_rootfs(
    mnt: &Path,
    log: &mut impl FnMut(&str),
) -> Result<(), String> {
    let rcd_03 = mnt.join("etc/rc.d/S03cellcore-overlay");
    let legacy_13 = mnt.join("etc/rc.d/S13mount-fix-final");
    if rcd_03.exists() || rcd_03.symlink_metadata().is_ok() || legacy_13.exists() {
        log("Inactive rootfs already contains overlay hooks; preserving as-is");
        return Ok(());
    }
    stage_cellcored_to_usrdata(log)?;

    let init03 = mnt.join("etc/init.d/cellcore-overlay");
    let init13 = mnt.join("etc/init.d/cellcore-overlay-rw");
    let rcd13 = mnt.join("etc/rc.d/S13cellcore-overlay-rw");

    if let Some(parent) = init03.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    if let Some(parent) = rcd_03.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }

    crate::state::atomic_write(&init03, OVERLAY_INIT_03.as_bytes(), 0o755)?;
    crate::state::atomic_write(&init13, OVERLAY_INIT_13.as_bytes(), 0o755)?;

    let _ = fs::remove_file(&rcd_03);
    let _ = fs::remove_file(&rcd13);
    std::os::unix::fs::symlink("../init.d/cellcore-overlay", &rcd_03)
        .map_err(|e| format!("symlink {}: {e}", rcd_03.display()))?;
    std::os::unix::fs::symlink("../init.d/cellcore-overlay-rw", &rcd13)
        .map_err(|e| format!("symlink {}: {e}", rcd13.display()))?;

    log("Injected clean-room CellCore overlay hooks into stock inactive rootfs");
    Ok(())
}

fn flash_ubi_partition(
    part: &PlannedPartition,
    img_path: &Path,
    preserve_cellcore: bool,
    log: &mut impl FnMut(&str),
) -> Result<(), String> {
    let mtd_dev = crate::paths::p(&format!("/dev/mtd{}", part.mtd_num));
    let img_str = img_path.to_str().ok_or("non-UTF-8 image path")?;

    log(&format!(
        "Running ubiformat {mtd_dev} -y -f {} ({})...",
        img_path.file_name().unwrap_or_default().to_string_lossy(),
        part.target_partition
    ));
    run_tool_timeout(
        "/usr/sbin/ubiformat",
        &[&mtd_dev, "-y", "-f", img_str],
        Duration::from_secs(600),
    )?;

    let ubi_dev = pick_unused_ubi_dev();
    let mtd_num_s = part.mtd_num.to_string();
    let ubi_dev_s = ubi_dev.to_string();
    let ubi_ctrl = crate::paths::p("/dev/ubi_ctrl");

    log(&format!(
        "Verifying UBI volume on mtd{} via ubiattach (ubi{ubi_dev})...",
        part.mtd_num
    ));
    run_tool_timeout(
        "/usr/sbin/ubiattach",
        &["-m", &mtd_num_s, "-d", &ubi_dev_s, "-b", "10", &ubi_ctrl],
        Duration::from_secs(60),
    )?;
    let mut detach_guard = UbiDetachGuard(Some(ubi_dev));

    run_tool_timeout("/usr/sbin/ubinfo", &["-d", &ubi_dev_s], Duration::from_secs(15))
        .map_err(|e| format!("ubinfo verification failed on mtd{}: {e}", part.mtd_num))?;

    if part.base_label == "system" && preserve_cellcore {
        let mnt_str = crate::paths::p(SYSMNT_DIR);
        fs::create_dir_all(&mnt_str).map_err(|e| format!("mkdir {mnt_str}: {e}"))?;
        let ubi_vol = crate::paths::p(&format!("/dev/ubi{ubi_dev}_0"));
        run_tool_timeout(
            "mount",
            &["-t", "ubifs", &ubi_vol, &mnt_str],
            Duration::from_secs(30),
        )?;
        let mut umount_guard = UmountGuard(Some(mnt_str.clone()));
        let inject_res = inject_overlay_hooks_into_mounted_rootfs(Path::new(&mnt_str), log);
        // Explicitly sync + umount before checking result so mount is always released cleanly.
        let _ = run_tool_timeout("sync", &[], Duration::from_secs(10));
        let mut unmounted = false;
        for _ in 0..3 {
            if run_tool_timeout("umount", &[&mnt_str], Duration::from_secs(15)).is_ok() {
                unmounted = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if unmounted {
            umount_guard.0 = None;
        }
        drop(umount_guard);
        let _ = fs::remove_dir(&mnt_str);
        inject_res?;
    }

    run_tool_timeout("/usr/sbin/ubidetach", &["-d", &ubi_dev_s], Duration::from_secs(20))?;
    detach_guard.0 = None;
    log(&format!("Verified UBI partition '{}' (mtd{})", part.target_partition, part.mtd_num));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn flash_raw_mtd_partition(
    part: &PlannedPartition,
    img_path: &Path,
    img_size: u64,
    expected_sha256: &str,
    stage_dir: &Path,
    verify_readback: bool,
    remove_img_after_flash: bool,
    log: &mut impl FnMut(&str),
) -> Result<(), String> {
    let mtd_dev = crate::paths::p(&format!("/dev/mtd{}", part.mtd_num));
    let img_str = img_path.to_str().ok_or("non-UTF-8 image path")?;
    let mtdimg_bin = crate::paths::program("/usr/bin/mtdimg");

    if Path::new(&mtdimg_bin).exists() {
        log(&format!(
            "Flashing '{}' (mtd{}) via mtdimg ({img_size} bytes)...",
            part.target_partition, part.mtd_num
        ));
        run_tool_timeout(
            "/usr/bin/mtdimg",
            &["--flash", &part.target_partition, img_str],
            Duration::from_secs(300),
        )?;
    } else {
        log(&format!(
            "Flashing '{}' (mtd{}) via flash_erase + nandwrite ({img_size} bytes)...",
            part.target_partition, part.mtd_num
        ));
        run_tool_timeout(
            "/usr/sbin/flash_erase",
            &[&mtd_dev, "0", "0"],
            Duration::from_secs(180),
        )?;
        run_tool_timeout(
            "/usr/sbin/nandwrite",
            &["-p", &mtd_dev, img_str],
            Duration::from_secs(300),
        )?;
    }

    // Free the staged zip temp file BEFORE reading back from NAND so peak /tmp
    // tmpfs usage stays at 1x image size instead of 2x (never delete source files
    // when flashing from an unpacked directory!).
    if remove_img_after_flash {
        let _ = fs::remove_file(img_path);
    }

    if verify_readback {
        let verify_path = stage_dir.join(format!(".verify.{}", part.target_partition));
        let _ = fs::remove_file(&verify_path);
        let _verify_guard = RemoveFileGuard(Some(verify_path.clone()));
        let v_str = verify_path.to_str().ok_or("non-UTF-8 verify path")?;
        let len_s = img_size.to_string();
        // Prefer Quectel's native `/usr/bin/mtdimg --read` (256 KiB bulk reads, ~24x faster
        // on Qualcomm QPIC NAND than `nanddump`'s 4 KiB page-by-page reads).
        if Path::new(&mtdimg_bin).exists() {
            run_tool_timeout(
                "/usr/bin/mtdimg",
                &["-n", &len_s, "--read", &part.target_partition, v_str],
                Duration::from_secs(300),
            )?;
        } else {
            run_tool_timeout(
                "/usr/sbin/nanddump",
                &["-q", "--bb=skipbad", "-l", &len_s, "-f", v_str, &mtd_dev],
                Duration::from_secs(600),
            )?;
        }

        let got_sha = sha256_first_n_bytes(&verify_path, img_size)?;
        if got_sha != expected_sha256 {
            return Err(format!(
                "SHA-256 read-back mismatch on '{}' (mtd{}): expected {expected_sha256}, got {got_sha}",
                part.target_partition, part.mtd_num
            ));
        }
        log(&format!(
            "Verified read-back SHA-256 on '{}' ({}…)",
            part.target_partition,
            &got_sha[..12]
        ));
    }
    Ok(())
}

pub fn execute_flash<F>(
    plan: &FlashPlan,
    source_path: &Path,
    opts: FlashOptions,
    mut on_progress: F,
) -> Result<PersistedAbFlashState, String>
where
    F: FnMut(&str, Option<&str>, usize, usize),
{
    let _flock = acquire_ab_flock()?;
    let pkg = PackageSource::open(source_path)?;
    let (prefix, _) = pkg.find_rawprogram()?;
    let total = plan.partitions.len();
    let mut logs: Vec<String> = Vec::new();
    let mut push_log = |msg: &str, current: Option<&str>, done: usize| {
        let line = format!("[{}] {msg}", crate::state::format_now_hms());
        logs.push(line.clone());
        if logs.len() > MAX_LOG_LINES {
            logs.drain(0..logs.len() - MAX_LOG_LINES);
        }
        on_progress(&line, current, done, total);
    };

    // Re-verify active slot immediately before touching anything
    let live_active = detect_active_slot()?;
    if live_active != plan.active_slot || live_active == plan.target_slot {
        return Err(format!(
            "safety abort: active slot changed before flash (expected {}, live {})",
            plan.active_slot.suffix(),
            live_active.suffix()
        ));
    }

    let source_name = source_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| source_path.display().to_string());

    if !opts.dry_run {
        let conflicts = detect_conflicting_vendor_ab_procs();
        if !conflicts.is_empty() {
            return Err(format!(
                "refusing A/B flash while conflicting vendor updater process is running: {}",
                conflicts.join(", ")
            ));
        }

        let max_planned_img_bytes = plan
            .partitions
            .iter()
            .filter_map(|p| p.file_size)
            .max()
            .unwrap_or(0);
        if matches!(pkg, PackageSource::Zip { .. }) || opts.verify_readback {
            let tmp_root = PathBuf::from(crate::paths::p("/tmp"));
            let _ = fs::create_dir_all(&tmp_root);
            let _ = crate::ota::check_tmpfs_headroom(&tmp_root, max_planned_img_bytes)?;
        }

        if opts.preserve_cellcore && plan.partitions.iter().any(|p| p.base_label == "system") {
            let _ = check_usrdata_space_for_cellcored()?;
        }
    }

    push_log(
        &format!(
            "{} A/B flash: active={} -> target={} scope={} ({total} partitions)",
            if opts.dry_run { "Starting DRY-RUN" } else { "Starting" },
            plan.active_slot.suffix(),
            plan.target_slot.suffix(),
            plan.scope.as_str(),
        ),
        None,
        0,
    );

    let stage_dir = PathBuf::from(crate::paths::p(STAGE_DIR));
    let _stage_guard = if !opts.dry_run {
        let _ = fs::remove_dir_all(&stage_dir);
        fs::create_dir_all(&stage_dir).map_err(|e| format!("mkdir {}: {e}", stage_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700));
        }
        Some(RemoveDirGuard(stage_dir.clone()))
    } else {
        None
    };

    let mut flashed_names = Vec::with_capacity(total);
    let mut dirty_state_persisted = false;

    for (idx, part) in plan.partitions.iter().enumerate() {
        let part_res: Result<(), String> = (|| {
            // Re-assert safety invariants per partition
            if is_never_touch_partition(&part.base_label)
                || is_never_touch_partition(&part.target_partition)
                || !is_known_ab_base(&part.base_label)
                || part.target_partition == plan.active_slot.partition_name(&part.base_label)
            {
                return Err(format!(
                    "safety abort: refused unsafe partition '{}'",
                    part.target_partition
                ));
            }
            let attached = read_attached_ubi_mtds();
            if attached.contains(&part.mtd_num) {
                return Err(format!(
                    "safety abort: /dev/mtd{} ('{}') is currently UBI-attached!",
                    part.mtd_num, part.target_partition
                ));
            }

            let (entry_name, _) = pkg.resolve_image_entry(&prefix, &part.zip_relpath)?;
            push_log(
                &format!(
                    "[{}/{}] Verifying {} -> {} (mtd{})",
                    idx + 1,
                    total,
                    part.zip_relpath,
                    part.target_partition,
                    part.mtd_num
                ),
                Some(&part.target_partition),
                idx,
            );

            let streamed = prepare_single_image(&pkg, &entry_name, &stage_dir, part, !opts.dry_run)?;
            let mut temp_guard = if streamed.is_staged_temp {
                RemoveFileGuard(streamed.disk_path.clone())
            } else {
                RemoveFileGuard(None)
            };

            if let Some(expected_md5) = part.expected_md5.as_deref() {
                if !streamed.md5_hex.eq_ignore_ascii_case(expected_md5) {
                    return Err(format!(
                        "MD5 mismatch for '{}': expected {expected_md5}, got {}",
                        part.zip_relpath, streamed.md5_hex
                    ));
                }
                push_log(
                    &format!(
                        "MD5 OK for {} ({} bytes, md5={}…)",
                        part.target_partition,
                        streamed.size,
                        &streamed.md5_hex[..12]
                    ),
                    Some(&part.target_partition),
                    idx,
                );
            } else {
                push_log(
                    &format!(
                        "No expected MD5 for {} ({} bytes, sha256={}…)",
                        part.target_partition,
                        streamed.size,
                        &streamed.sha256_hex[..12]
                    ),
                    Some(&part.target_partition),
                    idx,
                );
            }

            if part.is_ubi && &streamed.magic4 != b"UBI#" {
                return Err(format!(
                    "invalid UBI magic on '{}' (expected 'UBI#', got {:02x?})",
                    part.zip_relpath, streamed.magic4
                ));
            }

            if opts.dry_run {
                push_log(
                    &format!(
                        "[dry-run] Would flash {} -> /dev/mtd{} ('{}', {} bytes, {})",
                        part.zip_relpath,
                        part.mtd_num,
                        part.target_partition,
                        streamed.size,
                        if part.is_ubi { "ubiformat+verify" } else { "mtdimg+sha256" }
                    ),
                    Some(&part.target_partition),
                    idx + 1,
                );
                flashed_names.push(part.target_partition.clone());
                return Ok(());
            }

            // Persist flashing_in_progress BEFORE erasing the very first NAND partition
            // so a crash or mid-flash failure marks the target slot dirty.
            if !dirty_state_persisted {
                let in_prog = PersistedAbFlashState {
                    status: "flashing_in_progress".into(),
                    last_flash_ts: Some(crate::auth::now_secs()),
                    previous_slot: Some(plan.active_slot),
                    target_slot: Some(plan.target_slot),
                    scope: Some(plan.scope),
                    source_name: Some(source_name.clone()),
                    project_name: plan.project_name.clone(),
                    partitions_flashed: Vec::new(),
                    verified_on_boot: false,
                    message: Some(format!(
                        "Flashing {total} partitions to inactive slot {}...",
                        plan.target_slot.suffix()
                    )),
                    log: Vec::new(),
                };
                save_persisted_state(&in_prog)?;
                dirty_state_persisted = true;
            }

            let disk_path = streamed
                .disk_path
                .as_deref()
                .ok_or("missing staged image path")?;

            let mut step_log = |m: &str| {
                push_log(m, Some(&part.target_partition), idx);
            };
            if part.is_ubi {
                flash_ubi_partition(part, disk_path, opts.preserve_cellcore, &mut step_log)?;
            } else {
                flash_raw_mtd_partition(
                    part,
                    disk_path,
                    streamed.size,
                    &streamed.sha256_hex,
                    &stage_dir,
                    opts.verify_readback,
                    streamed.is_staged_temp,
                    &mut step_log,
                )?;
                if streamed.is_staged_temp {
                    temp_guard.0 = None;
                }
            }

            // Delete the single extracted file immediately before next partition
            drop(temp_guard);
            flashed_names.push(part.target_partition.clone());
            push_log(
                &format!(
                    "Completed [{}/{}] '{}'",
                    idx + 1,
                    total,
                    part.target_partition
                ),
                Some(&part.target_partition),
                idx + 1,
            );
            Ok(())
        })();

        if let Err(err) = part_res {
            if !opts.dry_run && dirty_state_persisted {
                drop(push_log);
                let failed = PersistedAbFlashState {
                    status: "failed".into(),
                    last_flash_ts: Some(crate::auth::now_secs()),
                    previous_slot: Some(plan.active_slot),
                    target_slot: Some(plan.target_slot),
                    scope: Some(plan.scope),
                    source_name: Some(source_name),
                    project_name: plan.project_name.clone(),
                    partitions_flashed: flashed_names,
                    verified_on_boot: false,
                    message: Some(err.clone()),
                    log: logs,
                };
                let _ = save_persisted_state(&failed);
            }
            return Err(err);
        }
    }

    if opts.dry_run {
        push_log(
            &format!(
                "DRY-RUN complete: all {total} images verified cleanly; zero NAND writes performed"
            ),
            None,
            total,
        );
        drop(push_log);
        return Ok(PersistedAbFlashState {
            status: "dry_run_ok".into(),
            last_flash_ts: Some(crate::auth::now_secs()),
            previous_slot: Some(plan.active_slot),
            target_slot: Some(plan.target_slot),
            scope: Some(plan.scope),
            source_name: Some(source_name),
            project_name: plan.project_name.clone(),
            partitions_flashed: flashed_names,
            verified_on_boot: false,
            message: Some("Dry-run passed cleanly; zero NAND writes performed".into()),
            log: logs,
        });
    }

    drop(push_log);
    let mut persisted = PersistedAbFlashState {
        status: "flashed".into(),
        last_flash_ts: Some(crate::auth::now_secs()),
        previous_slot: Some(plan.active_slot),
        target_slot: Some(plan.target_slot),
        scope: Some(plan.scope),
        source_name: Some(source_name),
        project_name: plan.project_name.clone(),
        partitions_flashed: flashed_names,
        verified_on_boot: false,
        message: Some(format!(
            "Flashed {total} partitions to inactive slot {}",
            plan.target_slot.suffix()
        )),
        log: logs.clone(),
    };
    save_persisted_state(&persisted)?;

    if opts.activate_slot {
        let target_idx = plan.target_slot.index().to_string();
        run_tool_timeout("/sbin/abctl", &["--set_active", &target_idx], Duration::from_secs(10))?;
        let act_line = format!(
            "[{}] Activated slot {} (index {target_idx}) via abctl --set_active (previous slot {} kept intact for rollback)",
            crate::state::format_now_hms(),
            plan.target_slot.suffix(),
            plan.active_slot.suffix()
        );
        logs.push(act_line.clone());
        if logs.len() > MAX_LOG_LINES {
            logs.drain(0..logs.len() - MAX_LOG_LINES);
        }
        on_progress(&act_line, None, total, total);
        persisted.status = "activated".into();
        persisted.message = Some(format!(
            "Slot {} flashed and activated; reboot to trial-boot into new firmware",
            plan.target_slot.suffix()
        ));
        persisted.log = logs;
        save_persisted_state(&persisted)?;
    }

    Ok(persisted)
}

pub fn switch_slot(
    target: Option<Slot>,
    reboot_now: bool,
    force: bool,
) -> Result<PersistedAbFlashState, String> {
    let _flock = acquire_ab_flock()?;
    let mtds = read_proc_mtd()?;
    let _ = detect_ab_layout(&mtds)?;
    let current = detect_active_slot()?;
    let dest = target.unwrap_or_else(|| current.other());

    if dest == current {
        return Err(format!(
            "target slot {} is already the active boot slot",
            dest.suffix()
        ));
    }
    let last_state = load_persisted_state();
    if !force
        && last_state.target_slot == Some(dest)
        && matches!(
            last_state.status.as_str(),
            "flashing_in_progress" | "failed"
        )
    {
        return Err(format!(
            "refusing to activate dirty/half-flashed slot {} (last flash status='{}'{}); cleanly flash slot {} before activating (or pass force/--force to override)",
            dest.suffix(),
            last_state.status,
            last_state
                .message
                .as_deref()
                .map(|m| format!(": {m}"))
                .unwrap_or_default(),
            dest.suffix(),
        ));
    }
    match read_ab_unbootable(dest) {
        Some(false) => {}
        Some(true) => {
            return Err(format!(
                "refusing to switch to slot {}: abctl reports it is marked unbootable",
                dest.suffix()
            ));
        }
        None => {
            return Err(format!(
                "refusing to switch to slot {}: could not verify bootability via /sbin/abctl --get_unbootable",
                dest.suffix()
            ));
        }
    }

    let idx = dest.index().to_string();
    run_tool_timeout("/sbin/abctl", &["--set_active", &idx], Duration::from_secs(10))?;

    let mut st = last_state;
    st.status = "switched".into();
    st.last_flash_ts = Some(crate::auth::now_secs());
    st.previous_slot = Some(current);
    st.target_slot = Some(dest);
    st.verified_on_boot = false;
    let msg = format!(
        "Switched next boot slot from {} to {} (slot {} remains intact)",
        current.suffix(),
        dest.suffix(),
        current.suffix()
    );
    st.message = Some(msg.clone());
    st.log
        .push(format!("[{}] {msg}", crate::state::format_now_hms()));
    if st.log.len() > MAX_LOG_LINES {
        st.log.drain(0..st.log.len() - MAX_LOG_LINES);
    }
    save_persisted_state(&st)?;

    if reboot_now {
        let _ = run_tool_timeout("sync", &[], Duration::from_secs(10));
        let _ = run_tool_timeout("/sbin/reboot", &[], Duration::from_secs(10));
    }
    Ok(st)
}

pub fn confirm_current_slot() -> Result<PersistedAbFlashState, String> {
    let _flock = acquire_ab_flock()?;
    let current = detect_active_slot()?;
    run_tool_timeout("/sbin/abctl", &["--set_success"], Duration::from_secs(10))?;

    let mut st = load_persisted_state();
    st.verified_on_boot = true;
    if matches!(st.status.as_str(), "flashed" | "activated" | "switched" | "") {
        st.status = "confirmed".into();
    }
    let msg = format!("Confirmed active slot {} as boot-successful", current.suffix());
    st.message = Some(msg.clone());
    st.log
        .push(format!("[{}] {msg}", crate::state::format_now_hms()));
    if st.log.len() > MAX_LOG_LINES {
        st.log.drain(0..st.log.len() - MAX_LOG_LINES);
    }
    save_persisted_state(&st)?;
    Ok(st)
}

/// Probation-gated boot auto-confirm for a newly booted A/B target slot.
/// Waits until daemon/device uptime reaches `CELLCORE_AB_CONFIRM_DELAY_SECS`
/// (default 90 s, polling every 5 s) and verifies SMD AT (`AT+CFUN?`),
/// QRTR/dataplane health, and HTTP listener liveness before calling
/// `/sbin/abctl --set_success`. If health checks fail, leaves trial-boot active
/// so the bootloader can fall back cleanly instead of locking in a broken slot.
pub fn spawn_boot_auto_confirm(state: AppState) {
    tokio::spawn(async move {
        let check = crate::paths::spawn_blocking(|| -> Option<Slot> {
            let st = load_persisted_state();
            if st.verified_on_boot {
                return None;
            }
            if matches!(st.status.as_str(), "failed" | "flashing_in_progress") {
                return None;
            }
            let target = st.target_slot?;
            let current = detect_active_slot().ok()?;
            (current == target).then_some(current)
        })
        .await;

        let Ok(Some(current_slot)) = check else {
            return;
        };

        let delay_secs = std::env::var("CELLCORE_AB_CONFIRM_DELAY_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_CONFIRM_DELAY_SECS);
        let started = tokio::time::Instant::now();

        state.push_daemon_log(format!(
            "firmware-ab: slot {} trial-boot probation started (waiting {}s before health verification)",
            current_slot.suffix(),
            delay_secs
        ));

        while started.elapsed() < Duration::from_secs(delay_secs) {
            let rem = Duration::from_secs(delay_secs).saturating_sub(started.elapsed());
            tokio::time::sleep(rem.min(Duration::from_secs(5))).await;
        }

        // Verify health checks with a short retry window (up to 6 checks @ 5s = 30s)
        let mut at_ok = false;
        let mut dp_ok = false;
        let mut http_ok = false;
        for attempt in 0..6 {
            at_ok = state.smd.is_healthy()
                && state
                    .smd
                    .exec("AT+CFUN?", crate::smd::Priority::Background, Duration::from_secs(5))
                    .await
                    .is_ok_and(|r| r.ok);
            dp_ok = !crate::dataplane::is_native_mode() || crate::dataplane::is_wds_connected();
            http_ok = state.hb_http_ms.load(std::sync::atomic::Ordering::Acquire) > 0;
            if at_ok && dp_ok && http_ok {
                break;
            }
            if attempt == 0 {
                state.push_daemon_log(format!(
                    "firmware-ab: slot {} probation waiting for healthy subsystem state (at_ok={at_ok}, dp_ok={dp_ok}, http_ok={http_ok})",
                    current_slot.suffix()
                ));
            }
            if attempt < 5 {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }

        if !(at_ok && dp_ok && http_ok) {
            state.push_daemon_log(format!(
                "firmware-ab: probation health check FAILED for slot {} (at_ok={at_ok}, dp_ok={dp_ok}, http_ok={http_ok}); leaving trial-boot active without confirming",
                current_slot.suffix()
            ));
            return;
        }

        let _op_guard = state.ab_flash.op_lock.lock().await;
        let res = crate::paths::spawn_blocking(move || -> Result<Option<String>, String> {
            let st = load_persisted_state();
            if st.verified_on_boot || st.target_slot != Some(current_slot) {
                return Ok(None);
            }
            let updated = confirm_current_slot()?;
            Ok(updated.message)
        })
        .await;
        match res {
            Ok(Ok(Some(msg))) => state.push_daemon_log(format!("firmware-ab: {msg}")),
            Ok(Err(e)) => state.push_daemon_log(format!(
                "firmware-ab: probation confirm failed for slot {}: {e}",
                current_slot.suffix()
            )),
            _ => {}
        }
    });
}

#[cfg(test)]
mod flash_headroom_tests {
    use super::*;

    #[test]
    fn firmware_unpack_headroom_guard_uses_48mib_tmpfs_floor() {
        let tmp = PathBuf::from("/tmp");
        assert!(crate::ota::check_tmpfs_headroom(&tmp, 0).is_ok());
        assert!(crate::ota::check_tmpfs_headroom(&tmp, u64::MAX / 2).is_err());
    }
}

