//! Native, zero-USB, inactive-slot A/B firmware flasher for Quectel RM551E-GL / SDX75
//! dual-slot NAND (`R02A02+`, 58-partition `/proc/mtd`).
//!
//! Safety invariants enforced unconditionally:
//! - Never writes to the active boot slot (`target_slot == active_slot.other()`).
//! - Never writes to any non-A/B partition (`efs2`, `mibib`, `usrdata`, `misc`, `recoveryinfo`, etc.).
//! - Only writes to the explicit 22-partition A/B allowlist, verified against `/proc/mtd`.
//! - Refuses to touch any MTD currently UBI-attached in `/sys/class/ubi/ubi*/mtd_num`.
//! - Streams/extracts ONE image at a time from a `.zip` package to stay well within `/tmp` tmpfs.
//! - Verifies MD5 against `md5.txt` before flashing (fail-closed unless explicitly overridden),
//!   verifies UBI attachability for `.ubi` images, and verifies SHA-256 read-back for raw MTD images.
//! - Never marks the previous slot unbootable so 1-command rollback remains intact.


mod abctl;
mod cli;
mod flash;
mod http;
mod parsers;
mod verify;

#[cfg(test)]
mod tests;

use std::{collections::HashMap, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

#[allow(unused_imports)]
pub use abctl::{
    detect_active_slot, detect_conflicting_vendor_ab_procs, is_abctl_available,
    load_persisted_state, probe_ab_status, read_ab_unbootable, read_attached_ubi_mtds,
    read_device_project_info, read_proc_mtd, read_rci_info, read_trialboot_status,
    save_persisted_state,
};
pub use cli::run_cli;
pub use flash::{confirm_current_slot, execute_flash, spawn_boot_auto_confirm, switch_slot};
#[allow(unused_imports)]
pub use http::{
    FlashBody, InspectBody, StagedFirmwareFile, SwitchBody, delete_firmware_ab_staged, get_firmware_ab,
    get_firmware_ab_staged, post_firmware_ab_confirm, post_firmware_ab_flash,
    post_firmware_ab_inspect, post_firmware_ab_switch, post_firmware_ab_upload,
    sanitize_upload_filename, scan_staged_firmware_zips,
};
#[allow(unused_imports)]
pub use parsers::{
    build_flash_plan, detect_ab_layout, discover_dynamic_ab_bases, parse_cmdline_slot,
    parse_md5_txt, parse_proc_mtd, parse_project_version_file, parse_rawprogram_xml,
    parse_rci_output,
};
#[allow(unused_imports)]
pub use verify::{
    flash_confirm_phrase, flash_overrides, force_switch_confirm_phrase, inspect_package,
    package_sha256, validate_http_source_path, validate_source_path,
};

#[allow(unused_imports)]
use abctl::{
    AbFlockGuard, RemoveDirGuard, RemoveFileGuard, UbiDetachGuard, UmountGuard, acquire_ab_flock,
    detect_vendor_ab_init_enabled, run_tool_timeout, statvfs_avail_bytes, statvfs_avail_mib,
};
#[allow(unused_imports)]
use flash::{
    check_usrdata_space_for_cellcored, inject_overlay_hooks_into_mounted_rootfs,
    pick_unused_ubi_dev, sha256_first_n_bytes, stream_hash_and_maybe_stage,
};
#[allow(unused_imports)]
use parsers::{lookup_md5, normalize_rel_path, resolve_firehose_relpath, xml_attr};
#[allow(unused_imports)]
use verify::{PackageSource, package_dir_files, package_fingerprint, parse_unzip_list, sha256_file};

pub const AB_STATE_PATH: &str = "/etc/cellcore/ab-flash-state.json";
pub const AB_LOCK_PATH: &str = "/var/run/cellcore-ab-flash.lock";
pub const STAGE_DIR: &str = "/tmp/cellcore-ab-stage";
pub const SYSMNT_DIR: &str = "/tmp/cellcore-ab-sysmnt";
pub const UPLOAD_CACHE_DIR: &str = "/usrdata/cache";
pub const MIN_STAGE_FREE_MIB: u64 = 128;
pub const FLASH_SPACE_HEADROOM_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_UPLOAD_ZIP_BYTES: u64 = 250 * 1024 * 1024;
pub const UPLOAD_MIN_HEADROOM_BYTES: u64 = 32 * 1024 * 1024;
const UNZIP_STREAM_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_CONFIRM_DELAY_SECS: u64 = 90;
const MAX_STAGED_ENTRIES: usize = 50;
const MAX_LOG_LINES: usize = 200;

/// Rootfs scope A/B partition bases (2).
pub const ROOTFS_BASES: &[&str] = &["boot", "system"];

/// Baseband / TrustZone / DSP scope A/B partition bases (15).
pub const BASEBAND_BASES: &[&str] = &[
    "modem",
    "ipa_fw",
    "tz",
    "tz_devcfg",
    "cmnlib64",
    "keymaster",
    "apdp",
    "multi_oem",
    "multi_qti",
    "aop",
    "aop_devcfg",
    "qhee",
    "qupfw",
    "shrm",
    "cpucpfw",
];

/// Bootloader scope A/B partition bases (5, included in `full` scope; `sbl` written last).
pub const BOOTLOADER_BASES: &[&str] = &["sbl", "xbl_config", "xbl_ramdump", "abl", "uefi"];

/// Non-A/B critical partitions that MUST NEVER be erased or written by this module.
pub const NEVER_TOUCH_PARTITIONS: &[&str] = &[
    "mibib",
    "efs2",
    "rawdata",
    "sys_rev",
    "cdt",
    "ddr",
    "sec",
    "recoveryinfo",
    "misc",
    "quest",
    "devinfo",
    "fota",
    "usb_qti",
    "usrdata",
];

const OVERLAY_INIT_03: &str = "\
#!/bin/sh /etc/rc.common
START=03
start() {
    [ -x /usrdata/bin/cellcored ] && /usrdata/bin/cellcored overlay pivot
}
";

const OVERLAY_INIT_13: &str = "\
#!/bin/sh /etc/rc.common
START=13
start() {
    [ -x /usrdata/bin/cellcored ] && /usrdata/bin/cellcored overlay remount-rw
}
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Slot {
    #[serde(rename = "_a", alias = "a", alias = "A", alias = "0")]
    A,
    #[serde(rename = "_b", alias = "b", alias = "B", alias = "1")]
    B,
}

impl Slot {
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::A => "_a",
            Self::B => "_b",
        }
    }

    pub const fn index(self) -> u8 {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }

    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    pub fn partition_name(self, base: &str) -> String {
        match self {
            Self::A => base.to_string(),
            Self::B => format!("{base}_b"),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "a" | "_a" | "0" => Some(Self::A),
            "b" | "_b" | "1" => Some(Self::B),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum FlashScope {
    #[default]
    Rootfs,
    Baseband,
    Full,
}

impl FlashScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rootfs => "rootfs",
            Self::Baseband => "baseband",
            Self::Full => "full",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rootfs" => Some(Self::Rootfs),
            "baseband" => Some(Self::Baseband),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn allowed_bases(self) -> Vec<&'static str> {
        match self {
            Self::Rootfs => ROOTFS_BASES.to_vec(),
            Self::Baseband => BASEBAND_BASES.to_vec(),
            Self::Full => {
                let mut v = Vec::with_capacity(
                    ROOTFS_BASES.len() + BASEBAND_BASES.len() + BOOTLOADER_BASES.len(),
                );
                v.extend_from_slice(ROOTFS_BASES);
                v.extend_from_slice(BASEBAND_BASES);
                v.extend_from_slice(BOOTLOADER_BASES);
                v
            }
        }
    }
}

pub fn is_known_ab_base(base: &str) -> bool {
    ROOTFS_BASES.contains(&base) || BASEBAND_BASES.contains(&base) || BOOTLOADER_BASES.contains(&base)
}

pub fn is_never_touch_partition(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let stripped = lower.strip_suffix("_b").unwrap_or(&lower);
    NEVER_TOUCH_PARTITIONS.contains(&lower.as_str()) || NEVER_TOUCH_PARTITIONS.contains(&stripped)
}

fn write_order_rank(base: &str) -> usize {
    match base {
        "boot" => 0,
        "modem" => 1,
        "system" => 2,
        "sbl" => 999,
        other => {
            if let Some(pos) = BASEBAND_BASES.iter().position(|&b| b == other) {
                10 + pos
            } else if let Some(pos) = BOOTLOADER_BASES.iter().position(|&b| b == other) {
                100 + pos
            } else {
                500
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MtdPartition {
    pub num: u32,
    pub size: u64,
    pub erasesize: u64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbLayout {
    pub partitions: HashMap<String, MtdPartition>,
    pub total_mtds: usize,
    pub ab_bases: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RciInfo {
    pub selected_set: Option<u32>,
    pub trial_boot_enable: Option<u32>,
    pub trial_boot_max_attempts: Option<u32>,
    pub trial_boot_failed_attempts: Option<u32>,
    pub image_set_to_boot: Option<u32>,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawProgramEntry {
    pub base_label: String,
    pub zip_relpath: String,
    pub is_ubi: bool,
    pub num_partition_sectors: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawProgramManifest {
    pub project_name: Option<String>,
    pub entries: Vec<RawProgramEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedPartition {
    pub base_label: String,
    pub target_partition: String,
    pub mtd_num: u32,
    pub mtd_size: u64,
    pub erasesize: u64,
    pub zip_relpath: String,
    pub expected_md5: Option<String>,
    pub is_ubi: bool,
    pub file_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlashPlan {
    pub active_slot: Slot,
    pub target_slot: Slot,
    pub scope: FlashScope,
    pub project_name: Option<String>,
    pub device_project_name: Option<String>,
    pub device_project_rev: Option<String>,
    pub partitions: Vec<PlannedPartition>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectReport {
    pub source_path: String,
    pub source_kind: String,
    pub rawprogram_file: String,
    pub md5_entries: usize,
    pub tmp_avail_mib: Option<u64>,
    pub tmp_space_ok: bool,
    pub plan: FlashPlan,
    /// SHA-256 identity of the package ([`package_sha256`]). Filled in by the
    /// HTTP inspect endpoint; a flash request must send this value back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlashOptions {
    pub dry_run: bool,
    pub preserve_cellcore: bool,
    pub activate_slot: bool,
    pub reboot: bool,
    pub verify_readback: bool,
}

impl Default for FlashOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            preserve_cellcore: true,
            activate_slot: false,
            reboot: false,
            verify_readback: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct PersistedAbFlashState {
    pub status: String,
    pub last_flash_ts: Option<u64>,
    pub previous_slot: Option<Slot>,
    pub target_slot: Option<Slot>,
    pub scope: Option<FlashScope>,
    pub source_name: Option<String>,
    pub project_name: Option<String>,
    pub partitions_flashed: Vec<String>,
    pub verified_on_boot: bool,
    pub message: Option<String>,
    pub log: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct AbJobProgress {
    pub running: bool,
    pub dry_run: bool,
    pub phase: String,
    pub current_partition: Option<String>,
    pub completed: usize,
    pub total: usize,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub ok: Option<bool>,
    pub error: Option<String>,
    pub log: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbStatusResponse {
    pub supported: bool,
    #[serde(default)]
    pub ab_supported: bool,
    #[serde(default)]
    pub abctl_available: bool,
    pub unsupported_reason: Option<String>,
    pub total_mtds: usize,
    pub ab_base_count: usize,
    pub active_slot: Option<Slot>,
    pub inactive_slot: Option<Slot>,
    pub slot_a_unbootable: Option<bool>,
    pub slot_b_unbootable: Option<bool>,
    pub trial_boot_active: Option<bool>,
    pub rci: Option<RciInfo>,
    pub project_name: Option<String>,
    pub project_rev: Option<String>,
    pub tmp_avail_mib: Option<u64>,
    pub ab_updater_enabled: bool,
    pub mirror_copy_enabled: bool,
    pub job: AbJobProgress,
    pub last_state: PersistedAbFlashState,
}

pub struct AbFlashState {
    pub op_lock: Arc<Mutex<()>>,
    pub job: RwLock<AbJobProgress>,
}

impl Default for AbFlashState {
    fn default() -> Self {
        Self::new()
    }
}

impl AbFlashState {
    pub fn new() -> Self {
        Self {
            op_lock: Arc::new(Mutex::new(())),
            job: RwLock::new(AbJobProgress {
                phase: "idle".into(),
                ..Default::default()
            }),
        }
    }
}


#[cfg(test)]
pub(crate) const PROC_MTD_R02A02: &str = r#"dev:    size   erasesize  name
mtd0: 00140000 00040000 "sbl"
mtd1: 00140000 00040000 "sbl_b"
mtd2: 00140000 00040000 "mibib"
mtd3: 00600000 00040000 "efs2"
mtd4: 00100000 00040000 "tz"
mtd5: 00100000 00040000 "tz_b"
mtd6: 00040000 00040000 "tz_devcfg"
mtd7: 00040000 00040000 "tz_devcfg_b"
mtd8: 00080000 00040000 "ddr"
mtd9: 00080000 00040000 "aop"
mtd10: 00080000 00040000 "aop_b"
mtd11: 00040000 00040000 "aop_devcfg"
mtd12: 00040000 00040000 "aop_devcfg_b"
mtd13: 00140000 00040000 "qhee"
mtd14: 00140000 00040000 "qhee_b"
mtd15: 00040000 00040000 "qupfw"
mtd16: 00040000 00040000 "qupfw_b"
mtd17: 00040000 00040000 "shrm"
mtd18: 00040000 00040000 "shrm_b"
mtd19: 00080000 00040000 "cpucpfw"
mtd20: 00080000 00040000 "cpucpfw_b"
mtd21: 000c0000 00040000 "xbl_config"
mtd22: 000c0000 00040000 "xbl_config_b"
mtd23: 00100000 00040000 "xbl_ramdump"
mtd24: 00100000 00040000 "xbl_ramdump_b"
mtd25: 00100000 00040000 "abl"
mtd26: 00100000 00040000 "abl_b"
mtd27: 00300000 00040000 "uefi"
mtd28: 00300000 00040000 "uefi_b"
mtd29: 000c0000 00040000 "cmnlib64"
mtd30: 000c0000 00040000 "cmnlib64_b"
mtd31: 000c0000 00040000 "keymaster"
mtd32: 000c0000 00040000 "keymaster_b"
mtd33: 00040000 00040000 "apdp"
mtd34: 00040000 00040000 "apdp_b"
mtd35: 00040000 00040000 "multi_oem"
mtd36: 00040000 00040000 "multi_oem_b"
mtd37: 00040000 00040000 "multi_qti"
mtd38: 00040000 00040000 "multi_qti_b"
mtd39: 00100000 00040000 "ipa_fw"
mtd40: 00100000 00040000 "ipa_fw_b"
mtd41: 00100000 00040000 "rawdata"
mtd42: 00040000 00040000 "sys_rev"
mtd43: 00040000 00040000 "cdt"
mtd44: 00040000 00040000 "sec"
mtd45: 000c0000 00040000 "recoveryinfo"
mtd46: 000c0000 00040000 "misc"
mtd47: 00040000 00040000 "quest"
mtd48: 00040000 00040000 "devinfo"
mtd49: 00200000 00040000 "fota"
mtd50: 00040000 00040000 "usb_qti"
mtd51: 03c00000 00040000 "boot"
mtd52: 03c00000 00040000 "boot_b"
mtd53: 07800000 00040000 "modem"
mtd54: 07800000 00040000 "modem_b"
mtd55: 07380000 00040000 "system"
mtd56: 07380000 00040000 "system_b"
mtd57: 11200000 00040000 "usrdata"
"#;

