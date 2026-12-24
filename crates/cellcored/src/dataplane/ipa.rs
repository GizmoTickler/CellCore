use std::{
    collections::HashMap,
    fs,
    path::Path,
    sync::{Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

use crate::{
    admin::exec::{ExecOpts, KIB, run},
    netlink,
};

use super::*;

/// True when Qualcomm Shortcut Forwarding Engine (`shortcut_fe` / `shortcut_fe_cm`) is currently loaded in the kernel.
pub fn is_sfe_loaded() -> bool {
    for rel in [
        "/sys/module/shortcut_fe_cm",
        "/sys/module/shortcut_fe",
        "/sys/sfe_cm",
        "/sys/sfe_ipv4",
    ] {
        if Path::new(&crate::paths::p(rel)).exists() {
            return true;
        }
    }
    if let Ok(mods) = fs::read_to_string(crate::paths::p("/proc/modules")) {
        return mods.lines().any(|line| {
            let name = line.split_whitespace().next().unwrap_or("");
            matches!(name, "shortcut_fe_cm" | "shortcut_fe" | "shortcut_fe_ipv6")
        });
    }
    false
}

/// Fail-closed hardware guard: true whenever kernel-space `ipa_clientsm` is loaded
/// (`/sys/module/ipa_clientsm`) or `/sys/kernel/debug/ipa/eth/status` reports an
/// active IPA Ethernet pipe (e.g. `RTK8125B` on SDX75). Loading `shortcut-fe`
/// (`SFE`) underneath kernel-space IPA Ethernet DMA rings wedges `eth0`.
pub(crate) fn ipa_clientsm_or_eth_pipe_active() -> bool {
    if Path::new(&crate::paths::p("/sys/module/ipa_clientsm")).exists() {
        return true;
    }
    if let Some(status) = read_trimmed("/sys/kernel/debug/ipa/eth/status") {
        for line in status.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let lower = t.to_ascii_lowercase();
            if lower.starts_with("protocol")
                || lower.starts_with("no ")
                || lower.contains("not active")
                || lower.contains("none")
                || t.chars().all(|c| c == '-' || c == '=' || c == '|' || c.is_whitespace())
            {
                continue;
            }
            return true;
        }
    }
    false
}

pub(crate) fn sfe_mutual_exclusion_warning(
    preserve_ipa_offload: bool,
    ippt: bool,
) -> Option<String> {
    if ipa_clientsm_or_eth_pipe_active() {
        return Some(
            "SFE fastpath refused: kernel-space IPA Ethernet offload (ipa_clientsm / ipa/eth pipe) is active"
                .into(),
        );
    }
    match (preserve_ipa_offload, ippt) {
        (true, true) => Some(
            "SFE fastpath refused: mutually exclusive with IPA hardware offload (preserveIpaOffload) and IP Passthrough (ippt)"
                .into(),
        ),
        (true, false) => Some(
            "SFE fastpath refused: mutually exclusive with IPA hardware offload (preserveIpaOffload)"
                .into(),
        ),
        (false, true) => Some(
            "SFE fastpath refused: mutually exclusive with IP Passthrough (ippt)".into(),
        ),
        (false, false) => None,
    }
}

pub(crate) async fn reconcile_sfe_fastpath_with_guard(
    enable: bool,
    force_unload: bool,
    preserve_ipa_offload: bool,
    ippt: bool,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let opt_bin = "/usr/sbin/data_path_opt";
    if enable {
        if let Some(warn) = sfe_mutual_exclusion_warning(preserve_ipa_offload, ippt) {
            warnings.push(warn);
            if SFE_LOADED_BY_US.load(Ordering::Relaxed) && is_sfe_loaded() {
                if Path::new(&crate::paths::p(opt_bin)).exists() {
                    let _ = run(opt_bin, &["-u", "SFE"], ExecOpts::new(10, 16 * KIB)).await;
                }
                if is_sfe_loaded() {
                    for kmod in ["shortcut_fe_cm", "shortcut_fe_ipv6", "shortcut_fe"] {
                        let _ = run("rmmod", &[kmod], ExecOpts::new(5, 16 * KIB)).await;
                    }
                }
                if !is_sfe_loaded() {
                    SFE_LOADED_BY_US.store(false, Ordering::Relaxed);
                }
            }
            crate::radio_tuning::set_cached_sfe_state(Some(is_sfe_loaded()));
            return warnings;
        }
        if !is_sfe_loaded() {
            if Path::new(&crate::paths::p(opt_bin)).exists() {
                let _ = run(opt_bin, &["-l", "SFE"], ExecOpts::new(10, 16 * KIB)).await;
            }
            if !is_sfe_loaded() {
                for kmod in ["shortcut-fe", "shortcut-fe-ipv6", "shortcut-fe-cm"] {
                    let _ = run("modprobe", &[kmod], ExecOpts::new(5, 16 * KIB)).await;
                }
            }
            if !is_sfe_loaded()
                && let Some(release) = read_trimmed("/proc/sys/kernel/osrelease")
            {
                for ko in ["shortcut-fe.ko", "shortcut-fe-ipv6.ko", "shortcut-fe-cm.ko"] {
                    let rel = format!("/lib/modules/{release}/{ko}");
                    let real = crate::paths::p(&rel);
                    if Path::new(&real).exists() {
                        let _ = run("insmod", &[&real], ExecOpts::new(5, 16 * KIB)).await;
                    }
                }
            }
            if is_sfe_loaded() {
                SFE_LOADED_BY_US.store(true, Ordering::Relaxed);
            } else {
                warnings.push("Failed to load Qualcomm SFE fastpath modules (shortcut-fe)".into());
            }
        } else {
            SFE_LOADED_BY_US.store(true, Ordering::Relaxed);
        }
    } else if force_unload || SFE_LOADED_BY_US.load(Ordering::Relaxed) {
        if is_sfe_loaded() {
            if Path::new(&crate::paths::p(opt_bin)).exists() {
                let _ = run(opt_bin, &["-u", "SFE"], ExecOpts::new(10, 16 * KIB)).await;
            }
            if is_sfe_loaded() {
                for kmod in ["shortcut_fe_cm", "shortcut_fe_ipv6", "shortcut_fe"] {
                    let _ = run("rmmod", &[kmod], ExecOpts::new(5, 16 * KIB)).await;
                }
            }
        }
        if !is_sfe_loaded() {
            SFE_LOADED_BY_US.store(false, Ordering::Relaxed);
        } else {
            warnings.push("Failed to unload Qualcomm SFE fastpath modules".into());
        }
    }
    crate::radio_tuning::set_cached_sfe_state(Some(is_sfe_loaded()));
    warnings
}

/// Reconcile opt-in Qualcomm SFE software fastpath kernel modules.
#[allow(dead_code)]
pub async fn reconcile_sfe_fastpath(enable: bool, force_unload: bool) -> Vec<String> {
    let cfg = hub().config.read().await.clone();
    reconcile_sfe_fastpath_with_guard(enable, force_unload, cfg.preserve_ipa_offload, cfg.ippt).await
}


pub(crate) fn build_ipa_ippass_enable_args(cfg: &DataplaneConfig, mac: &str) -> Vec<String> {
    vec![
        "ippass".into(),
        "enable".into(),
        "dev_type".into(),
        cfg.ippt_dev_type.clone(),
        "vlan".into(),
        cfg.ippt_vlan.to_string(),
        "mac".into(),
        mac.to_string(),
        "skip_nat".into(),
        if cfg.ippt_skip_nat { "1" } else { "0" }.into(),
        "default_pdn".into(),
        "1".into(),
        "dev_name".into(),
        cfg.iface.clone(),
    ]
}

pub(crate) fn build_ipa_ippass_disable_args(dev_type: &str, vlan: u16, iface: &str) -> Vec<String> {
    vec![
        "ippass".into(),
        "disable".into(),
        "dev_type".into(),
        dev_type.to_string(),
        "vlan".into(),
        vlan.to_string(),
        "dev_name".into(),
        iface.to_string(),
    ]
}

pub(crate) fn build_ipa_v6_sharing_enable_args(prefix64: &str, iface: &str) -> Vec<String> {
    vec![
        "idu_ipv6_config".into(),
        "sharing".into(),
        "ipv6_prefix".into(),
        prefix64.to_string(),
        "ipv6_mask".into(),
        "ffff:ffff:ffff:ffff".into(),
        "pdn_name".into(),
        iface.to_string(),
    ]
}

pub(crate) fn build_ipa_v6_sharing_disable_args(iface: &str) -> Vec<String> {
    vec![
        "idu_ipv6_config".into(),
        "disable".into(),
        "ipv6_prefix".into(),
        "0".into(),
        "ipv6_mask".into(),
        "0".into(),
        "pdn_name".into(),
        iface.to_string(),
    ]
}


/// Share the carrier's IPv6 prefix with the LAN in hardware. Sharing twice in a row makes `ipacm`
/// stop reading commands until the gateway restarts, so what was shared before is ended first.
pub(super) async fn share_v6_prefix(prefix64: &str, iface: &str) -> Result<bool, String> {
    if !run_ipa_cli(&build_ipa_v6_sharing_disable_args(iface)).await? {
        return Ok(false);
    }
    run_ipa_cli(&build_ipa_v6_sharing_enable_args(prefix64, iface)).await
}

/// Commands for passthrough and prefix sharing that `ipacm` was sent and has not read.
fn parse_unread_commands(text: &str) -> u64 {
    text.lines()
        .filter(|l| l.contains("IPA_PDN_IP_PASSTHROUGH_MODE_CONFIG") || l.contains("IPA_SET_EXT_ROUTER_MODE_EVENT"))
        .filter_map(|l| {
            let count = |key: &str| l.split_once(key)?.1.split_whitespace().next()?.parse::<u64>().ok();
            Some(count(" W:")?.saturating_sub(count(" R:")?))
        })
        .sum()
}

/// `ipacm` has stopped listening: commands were waiting this time and the last time, too.
fn commands_unread() -> bool {
    static BEFORE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let now = fs::read_to_string(crate::paths::p("/sys/kernel/debug/ipa/msg")).is_ok_and(|t| parse_unread_commands(&t) > 0);
    BEFORE.swap(now, std::sync::atomic::Ordering::Relaxed) && now
}

/// How much of the cellular traffic the hardware carries, from two readings of its own counter
/// and of the interface that sees only what the processor handles.
#[derive(Debug, Default)]
struct ShareMeter {
    base: Option<(u64, u64)>,
    pct: Option<f64>,
}

impl ShareMeter {
    /// Fewer packets than this say nothing.
    const ENOUGH: u64 = 5_000;

    fn read(&mut self, hw: u64, cpu: u64) -> Option<f64> {
        match self.base {
            Some((h, c)) if hw >= h && cpu >= c => {
                let (dh, dc) = (hw - h, cpu - c);
                if dh + dc >= Self::ENOUGH {
                    self.pct = Some((dh as f64 * 1000.0 / (dh + dc) as f64).round() / 10.0);
                    self.base = Some((hw, cpu));
                }
            }
            _ => *self = Self { base: Some((hw, cpu)), pct: None },
        }
        self.pct
    }
}

static SHARE: Mutex<ShareMeter> = Mutex::new(ShareMeter { base: None, pct: None });

pub(super) async fn run_ipa_cli(args: &[String]) -> Result<bool, String> {
    let bin = "/usr/bin/ipa";
    if !Path::new(&crate::paths::p(bin)).exists() {
        return Ok(false);
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(bin, &refs, ExecOpts::new(10, 16 * KIB)).await {
        Ok(out) if out.code == Some(0) => Ok(true),
        Ok(out) => Err(format!(
            "ipa {} exited {}: {}",
            refs.first().copied().unwrap_or(""),
            out.code.map_or_else(|| "signal".to_string(), |c| c.to_string()),
            out.stderr.trim()
        )),
        Err(e) => Err(format!("ipa exec: {e}")),
    }
}

/// A small sysfs / procfs value, trimmed. One `read` call for anything that
/// fits the scalar buffer (`fs::read_to_string` needs a second one to see
/// EOF); longer values fall back to reading the whole file.
pub(super) fn read_trimmed(rel: &str) -> Option<String> {
    let path = crate::paths::p(rel);
    let raw = match crate::parsers::read_sysfs_scalar(Path::new(&path)) {
        Some(s) if s.len() < crate::parsers::SYSFS_SCALAR_MAX => s,
        Some(_) => fs::read_to_string(&path).ok()?,
        None => return None,
    };
    let t = raw.trim();
    (!t.is_empty()).then(|| t.to_string())
}

pub(super) fn read_u64_sys(rel: &str) -> Option<u64> {
    read_trimmed(rel).and_then(|s| s.parse::<u64>().ok())
}

pub(super) fn comm_matches(comm: &str, target: &str) -> bool {
    let c = comm.trim();
    c == target || (target.len() > 15 && c == &target[..15])
}

pub(super) fn read_comm(pid: u32) -> Option<String> {
    // `comm` is at most 16 bytes: one read.
    crate::parsers::read_sysfs_scalar(std::path::Path::new(&crate::paths::p(&format!("/proc/{pid}/comm"))))
}

/// How often the vendor daemons are looked for with a walk of all of `/proc`.
pub(super) const COMM_FULL_RESCAN: Duration = Duration::from_secs(300);

/// Remembers where the processes it was asked about were found, and up to
/// which PID `/proc` has been examined. PIDs are allocated in increasing
/// order, so between two full walks only the PIDs handed out since need a
/// look (a walk is one read per process, about 250 on the modem).
#[derive(Debug, Default)]
pub(crate) struct CommScan {
    targets: Vec<String>,
    pids: Vec<Option<u32>>,
    scanned_to: Option<u32>,
    full_at: Option<Instant>,
}

impl CommScan {
    pub(crate) const fn new() -> Self {
        Self { targets: Vec::new(), pids: Vec::new(), scanned_to: None, full_at: None }
    }

    pub(crate) fn present(&mut self, targets: &[&str], now: Instant) -> Vec<bool> {
        // Read before looking: a process created meanwhile is seen next time.
        let newest = crate::telemetry::newest_pid();
        let same_targets = self.targets.len() == targets.len()
            && self.targets.iter().zip(targets).all(|(a, b)| a == b);
        // A process that was there and is gone may have been one of several.
        let all_alive = self.pids.iter().zip(targets).all(|(pid, t)| {
            pid.is_none_or(|pid| read_comm(pid).is_some_and(|c| comm_matches(&c, t)))
        });
        let window = match (self.scanned_to, newest, self.full_at) {
            (Some(from), Some(to), Some(at))
                if same_targets
                    && all_alive
                    && now.saturating_duration_since(at) < COMM_FULL_RESCAN =>
            {
                Some((from, to))
            }
            _ => None,
        };
        match window {
            Some((from, to)) if from == to => {}
            Some((from, to)) => {
                // A few PIDs below the last one examined are looked at
                // again: `comm` changes at `exec`, after the PID exists.
                let from = from.saturating_sub(crate::telemetry::PROC_RECHECK_BELOW);
                self.scan(targets, |pid| crate::telemetry::pid_in_window(pid, from, to));
            }
            None => {
                self.targets = targets.iter().map(|t| (*t).to_string()).collect();
                self.pids = vec![None; targets.len()];
                self.full_at = Some(now);
                self.scan(targets, |_| true);
            }
        }
        self.scanned_to = newest;
        self.pids.iter().map(Option::is_some).collect()
    }

    fn scan(&mut self, targets: &[&str], wanted: impl Fn(u32) -> bool) {
        let Ok(rd) = fs::read_dir(crate::paths::p("/proc")) else {
            return;
        };
        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            if !wanted(pid) {
                continue;
            }
            let Some(comm) = read_comm(pid) else {
                continue;
            };
            for (idx, t) in targets.iter().enumerate() {
                if self.pids[idx].is_none() && comm_matches(&comm, t) {
                    self.pids[idx] = Some(pid);
                }
            }
        }
    }
}

pub(super) static VENDOR_COMM_SCAN: Mutex<CommScan> = Mutex::new(CommScan::new());

/// Whether a process with each of these names is running.
pub(super) fn proc_comms_present(targets: &[&str]) -> Vec<bool> {
    VENDOR_COMM_SCAN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .present(targets, Instant::now())
}

pub(super) const HIGH_THROUGHPUT_SYSCTLS: &[(&str, &str)] = &[
    ("/proc/sys/net/core/default_qdisc", "fq_codel"),
    ("/proc/sys/net/core/rmem_max", "16777216"),
    ("/proc/sys/net/core/wmem_max", "16777216"),
    ("/proc/sys/net/ipv4/tcp_rmem", "4096 131072 16777216"),
    ("/proc/sys/net/ipv4/tcp_wmem", "4096 65536 16777216"),
    ("/proc/sys/net/core/netdev_max_backlog", "16384"),
    ("/proc/sys/net/core/netdev_budget", "1200"),
    ("/proc/sys/net/core/netdev_budget_usecs", "8000"),
    ("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "0"),
    ("/proc/sys/net/ipv4/tcp_mtu_probing", "1"),
    ("/proc/sys/net/ipv4/tcp_notsent_lowat", "131072"),
    ("/proc/sys/net/core/rps_sock_flow_entries", "32768"),
    ("/proc/sys/net/ipv4/tcp_fastopen", "3"),
    ("/proc/sys/net/netfilter/nf_conntrack_max", "65536"),
    ("/sys/module/nf_conntrack/parameters/hashsize", "16384"),
    ("/sys/class/net/eth0/queues/rx-0/rps_cpus", "c"),
    ("/sys/class/net/eth0/queues/rx-0/rps_flow_cnt", "4096"),
    ("/sys/class/net/eth0/queues/tx-0/xps_cpus", "c"),
    ("/sys/class/net/eth0/gro_flush_timeout", "20000"),
    ("/sys/class/net/eth0/napi_defer_hard_irqs", "2"),
    ("/sys/class/net/rmnet_ipa0/gro_flush_timeout", "20000"),
    ("/sys/class/net/rmnet_ipa0/napi_defer_hard_irqs", "2"),
    ("/sys/class/net/rmnet_ipa0/queues/rx-0/rps_cpus", "c"),
    ("/sys/class/net/rmnet_ipa0/queues/rx-1/rps_cpus", "c"),
    ("/sys/class/net/rmnet_ipa0/queues/rx-2/rps_cpus", "c"),
    ("/sys/class/net/rmnet_ipa0/queues/rx-3/rps_cpus", "c"),
    ("/sys/class/net/rmnet_ipa0/queues/rx-0/rps_flow_cnt", "4096"),
    ("/sys/class/net/rmnet_ipa0/queues/rx-1/rps_flow_cnt", "4096"),
    ("/sys/class/net/rmnet_ipa0/queues/rx-2/rps_flow_cnt", "4096"),
    ("/sys/class/net/rmnet_ipa0/queues/rx-3/rps_flow_cnt", "4096"),
    ("/sys/class/net/rmnet_ipa0/queues/tx-0/xps_cpus", "4"),
    ("/sys/class/net/rmnet_ipa0/queues/tx-1/xps_cpus", "8"),
    ("/sys/class/net/rmnet_ipa0/queues/tx-2/xps_cpus", "4"),
    ("/sys/class/net/rmnet_ipa0/queues/tx-3/xps_cpus", "8"),
    ("/sys/class/net/rmnet_data0/queues/rx-0/rps_cpus", "c"),
    ("/sys/class/net/rmnet_data0/queues/rx-0/rps_flow_cnt", "4096"),
    ("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "performance"),
    ("/sys/devices/system/cpu/cpu1/cpufreq/scaling_governor", "performance"),
    ("/sys/devices/system/cpu/cpu2/cpufreq/scaling_governor", "performance"),
    ("/sys/devices/system/cpu/cpu3/cpufreq/scaling_governor", "performance"),
    ("/sys/power/autosleep", "off"),
];

pub(super) const OPTIONAL_IPA_SYSCTLS: &[(&str, &str)] = &[
    ("/sys/kernel/debug/ipa/clock_scaling_bw_threshold_nominal_mbps", "100"),
    ("/sys/kernel/debug/ipa/clock_scaling_bw_threshold_turbo_mbps", "300"),
];

pub(crate) fn parse_memtotal_mib(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:")
            && let Some(kb_str) = rest.split_whitespace().next()
            && let Ok(kb) = kb_str.parse::<u64>()
        {
            return Some(kb / 1024);
        }
    }
    None
}

pub(super) fn total_ram_mib() -> Option<u64> {
    fs::read_to_string(crate::paths::p("/proc/meminfo"))
        .ok()
        .and_then(|s| parse_memtotal_mib(&s))
}

/// Cap socket buffers to 8 MiB on <= 512 MiB RAM boards (16 MiB on > 512 MiB).
pub(crate) fn socket_buf_max_bytes_for_ram(ram_mib: Option<u64>) -> u64 {
    match ram_mib {
        Some(mib) if mib <= 512 => 8_388_608,
        _ => 16_777_216,
    }
}

pub fn apply_kernel_tuning(profile: KernelTuningProfile, active_iface: Option<&str>) -> Vec<String> {
    let baseline_lock = BASELINE_SYSCTLS.get_or_init(|| Mutex::new(Vec::new()));

    let mut dyn_entries: Vec<(String, &'static str)> = Vec::new();
    if let Some(iface) = active_iface
        && netlink::validate_managed_iface(iface).is_ok()
    {
        for (suffix, val) in [("rps_cpus", "c"), ("rps_flow_cnt", "4096")] {
            let rel = format!("/sys/class/net/{iface}/queues/rx-0/{suffix}");
            if !HIGH_THROUGHPUT_SYSCTLS.iter().any(|(r, _)| *r == rel) {
                dyn_entries.push((rel, val));
            }
        }
        for (leaf, val) in [("gro_flush_timeout", "20000"), ("napi_defer_hard_irqs", "2")] {
            let rel = format!("/sys/class/net/{iface}/{leaf}");
            if !HIGH_THROUGHPUT_SYSCTLS.iter().any(|(r, _)| *r == rel) {
                dyn_entries.push((rel, val));
            }
        }
    }

    let mut warnings = Vec::new();
    match profile {
        KernelTuningProfile::HighThroughput => {
            // Strictly BEFORE applying tuning: load any previously persisted original baseline
            // (so crash-restart reuses the original pre-tuning values rather than capturing
            // already-tuned values!), and only capture values for paths not yet recorded.
            {
                let _state_guard = NATIVE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let mut persisted = load_persisted_native_state_locked().unwrap_or_default();
                for rel in HIGH_THROUGHPUT_SYSCTLS
                    .iter()
                    .chain(OPTIONAL_IPA_SYSCTLS.iter())
                    .map(|(r, _)| *r)
                    .chain(dyn_entries.iter().map(|(r, _)| r.as_str()))
                {
                    if !persisted.baseline_sysctls.iter().any(|(k, _)| k == rel)
                        && let Some(orig) = read_trimmed(rel)
                    {
                        persisted.baseline_sysctls.push((rel.to_string(), orig));
                    }
                }
                {
                    let mut mem = baseline_lock.lock().unwrap_or_else(|e| e.into_inner());
                    *mem = persisted.baseline_sysctls.clone();
                }
                let _ = save_persisted_native_state_locked(&persisted);
            }

            let buf_max = socket_buf_max_bytes_for_ram(total_ram_mib());
            let buf_max_s = buf_max.to_string();
            let tcp_rmem_s = format!("4096 131072 {buf_max}");
            let tcp_wmem_s = format!("4096 65536 {buf_max}");
            for (rel, default_val) in HIGH_THROUGHPUT_SYSCTLS
                .iter()
                .map(|(r, v)| (*r, *v))
                .chain(dyn_entries.iter().map(|(r, v)| (r.as_str(), *v)))
            {
                let real = crate::paths::p(rel);
                if !Path::new(&real).exists() {
                    continue;
                }
                let val: &str = match rel {
                    "/proc/sys/net/core/rmem_max" | "/proc/sys/net/core/wmem_max" => &buf_max_s,
                    "/proc/sys/net/ipv4/tcp_rmem" => &tcp_rmem_s,
                    "/proc/sys/net/ipv4/tcp_wmem" => &tcp_wmem_s,
                    _ => default_val,
                };
                if let Err(e) = fs::write(&real, format!("{val}\n")) {
                    warnings.push(format!("{rel}: {e}"));
                }
            }
            for (rel, val) in OPTIONAL_IPA_SYSCTLS {
                let real = crate::paths::p(rel);
                if Path::new(&real).exists() {
                    let _ = fs::write(&real, format!("{val}\n"));
                }
            }
            tune_nic_offloads_and_irqs(active_iface);
        }
        KernelTuningProfile::Default => {
            let persisted = load_persisted_native_state();
            let pairs = persisted
                .as_ref()
                .filter(|st| !st.baseline_sysctls.is_empty())
                .map(|st| st.baseline_sysctls.clone())
                .unwrap_or_else(|| baseline_lock.lock().unwrap_or_else(|e| e.into_inner()).clone());
            for (rel, orig) in pairs {
                let real = crate::paths::p(&rel);
                if !Path::new(&real).exists() {
                    continue;
                }
                if let Err(e) = fs::write(&real, format!("{orig}\n"))
                    && !rel.starts_with("/sys/kernel/debug/")
                {
                    warnings.push(format!("restore {rel}: {e}"));
                }
            }
            restore_nic_offloads_and_irqs(&mut warnings);
            {
                let _state_guard = NATIVE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(mut st) = load_persisted_native_state_locked() {
                    st.baseline_sysctls.clear();
                    st.baseline_irq_affinities.clear();
                    st.baseline_ethtool_features.clear();
                    if !st.native_active && !st.vendor_daemons_stopped && !st.mwan3_stopped {
                        clear_persisted_native_state_locked();
                    } else {
                        let _ = save_persisted_native_state_locked(&st);
                    }
                }
            }
        }
    }
    warnings
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IrqPinTarget {
    pub irq: String,
    pub cpu_list: &'static str,
    pub cpu_mask: &'static str,
}

/// Plan IRQ pinning from `/proc/interrupts`:
/// - Active `eth0-*` PCIe MSI vectors split across CPU 2 (`4`) and CPU 3 (`8`) instead of both on `c`.
/// - `gsi` (Qualcomm IPAv5 GSI) pinned to CPU 1 (`2`) so it does not collide with `ipcc_0` on CPU 0 (`1`).
pub(crate) fn plan_irq_affinities(interrupts_text: &str) -> Vec<IrqPinTarget> {
    let mut eth0_irqs: Vec<(u64, u64, String)> = Vec::new();
    let mut gsi_irqs: Vec<(u64, String)> = Vec::new();
    for line in interrupts_text.lines() {
        let Some((num_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let irq = num_raw.trim();
        if irq.is_empty() || !irq.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(irq_num) = irq.parse::<u64>() else {
            continue;
        };
        let total_hits: u64 = rest
            .split_whitespace()
            .take_while(|tok| tok.bytes().all(|b| b.is_ascii_digit()))
            .filter_map(|tok| tok.parse::<u64>().ok())
            .sum();
        let last_tok = rest.split_whitespace().last().unwrap_or("");
        if line.contains("eth0-") {
            eth0_irqs.push((total_hits, irq_num, irq.to_string()));
        } else if last_tok == "gsi" || last_tok.starts_with("gsi_") {
            gsi_irqs.push((irq_num, irq.to_string()));
        }
    }

    // Active eth0 vectors first (non-zero hits before idle), deterministic by IRQ number.
    eth0_irqs.sort_by_key(|(hits, irq_num, _)| (*hits == 0, *irq_num));
    gsi_irqs.sort_by_key(|(irq_num, _)| *irq_num);

    let mut plan = Vec::with_capacity(eth0_irqs.len() + gsi_irqs.len());
    for (_, irq) in gsi_irqs {
        plan.push(IrqPinTarget {
            irq,
            cpu_list: "1",
            cpu_mask: "2",
        });
    }
    for (idx, (_, _, irq)) in eth0_irqs.into_iter().enumerate() {
        let (cpu_list, cpu_mask) = if idx % 2 == 0 { ("2", "4") } else { ("3", "8") };
        plan.push(IrqPinTarget {
            irq,
            cpu_list,
            cpu_mask,
        });
    }
    plan
}

pub(super) fn irq_affinity_file_for(irq: &str) -> Option<(String, bool)> {
    let list_rel = format!("/proc/irq/{irq}/smp_affinity_list");
    if Path::new(&crate::paths::p(&list_rel)).exists() {
        return Some((list_rel, true));
    }
    let mask_rel = format!("/proc/irq/{irq}/smp_affinity");
    if Path::new(&crate::paths::p(&mask_rel)).exists() {
        return Some((mask_rel, false));
    }
    None
}

/// Pin `eth0-*` PCIe MSI IRQs split across CPU 2 (`4`) and CPU 3 (`8`), and `gsi` to CPU 1 (`2`),
/// saving original IRQ affinities (persisted on disk + in-memory) so reverting to
/// `KernelTuningProfile::Default` restores them even across crash-restarts.
pub(crate) fn pin_eth0_irqs_to_cpu2_3() -> Vec<(String, &'static str)> {
    let irqs_path = crate::paths::p("/proc/interrupts");
    let Ok(text) = fs::read_to_string(&irqs_path) else {
        return Vec::new();
    };
    let plan = plan_irq_affinities(&text);
    let baseline = BASELINE_IRQ_AFFINITIES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut assigned = Vec::with_capacity(plan.len());
    let mut to_write: Vec<(String, &'static str)> = Vec::with_capacity(plan.len());
    {
        let _state_guard = NATIVE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut persisted = load_persisted_native_state_locked().unwrap_or_default();
        let mut persisted_dirty = false;
        for target in plan {
            if let Some((rel, is_list)) = irq_affinity_file_for(&target.irq) {
                if !persisted.baseline_irq_affinities.contains_key(&rel)
                    && let Some(orig) = read_trimmed(&rel)
                {
                    persisted.baseline_irq_affinities.insert(rel.clone(), orig.clone());
                    persisted_dirty = true;
                    baseline
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(rel.clone())
                        .or_insert(orig);
                } else if let Some(orig) = persisted.baseline_irq_affinities.get(&rel) {
                    baseline
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(rel.clone())
                        .or_insert_with(|| orig.clone());
                }
                let val = if is_list {
                    target.cpu_list
                } else {
                    target.cpu_mask
                };
                to_write.push((rel, val));
            }
            assigned.push((target.irq, target.cpu_list));
        }
        if persisted_dirty {
            let _ = save_persisted_native_state_locked(&persisted);
        }
    }
    for (rel, val) in to_write {
        let _ = fs::write(crate::paths::p(&rel), format!("{val}\n"));
    }
    assigned
}

pub(crate) fn parse_ethtool_gro_features(stdout: &str) -> (Option<bool>, Option<bool>) {
    let mut gro_list = None;
    let mut udp_gro_fwd = None;
    for line in stdout.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.split_whitespace().next().unwrap_or("");
        let parsed = match val {
            "on" => Some(true),
            "off" => Some(false),
            _ => None,
        };
        match key {
            "rx-gro-list" => gro_list = parsed,
            "rx-udp-gro-forwarding" => udp_gro_fwd = parsed,
            _ => {}
        }
    }
    (gro_list, udp_gro_fwd)
}

pub(super) fn tune_nic_offloads_and_irqs(active_iface: Option<&str>) {
    let mut ifaces: Vec<&str> = vec!["eth0"];
    if let Some(iface) = active_iface
        && netlink::validate_managed_iface(iface).is_ok()
        && iface != "eth0"
    {
        ifaces.push(iface);
    }
    let eth_baseline = BASELINE_ETHTOOL_FEATURES.get_or_init(|| Mutex::new(HashMap::new()));
    let known_saved: std::collections::HashSet<String> = load_persisted_native_state()
        .map(|st| st.baseline_ethtool_features.into_keys().collect())
        .unwrap_or_default();
    let mut captured: Vec<(String, EthtoolGroFeatures)> = Vec::new();
    for iface in ifaces {
        let sys_if = crate::paths::p(&format!("/sys/class/net/{iface}"));
        if !Path::new(&sys_if).exists() {
            continue;
        }
        if !known_saved.contains(iface)
            && let Ok(stdout) = crate::proc_exec::run_cmd_blocking_timeout(
                &crate::paths::program("ethtool"),
                &["-k", iface],
                Duration::from_secs(2),
            )
        {
            let feats = parse_ethtool_gro_features(&stdout);
            if feats.0.is_some() || feats.1.is_some() {
                captured.push((iface.to_string(), feats));
            }
        }
        let _ = crate::proc_exec::run_cmd_blocking_timeout(
            &crate::paths::program("ethtool"),
            &["-K", iface, "rx-gro-list", "off", "rx-udp-gro-forwarding", "on"],
            Duration::from_secs(2),
        );
    }
    if !captured.is_empty() {
        let _state_guard = NATIVE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut persisted = load_persisted_native_state_locked().unwrap_or_default();
        let mut dirty = false;
        for (iface, feats) in captured {
            if !persisted.baseline_ethtool_features.contains_key(&iface) {
                persisted.baseline_ethtool_features.insert(iface.clone(), feats);
                dirty = true;
            }
            eth_baseline
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(iface)
                .or_insert(feats);
        }
        if dirty {
            let _ = save_persisted_native_state_locked(&persisted);
        }
    }

    let _ = pin_eth0_irqs_to_cpu2_3();
}

pub(super) fn restore_nic_offloads_and_irqs(warnings: &mut Vec<String>) {
    let persisted = load_persisted_native_state();
    let irq_entries: Vec<(String, String)> = persisted
        .as_ref()
        .filter(|st| !st.baseline_irq_affinities.is_empty())
        .map(|st| {
            st.baseline_irq_affinities
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_else(|| {
            BASELINE_IRQ_AFFINITIES
                .get()
                .map(|b| {
                    b.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default()
        });
    for (rel, orig) in irq_entries {
        let real = crate::paths::p(&rel);
        if Path::new(&real).exists()
            && let Err(e) = fs::write(&real, format!("{orig}\n"))
        {
            warnings.push(format!("restore {rel}: {e}"));
        }
    }

    let eth_entries: Vec<(String, EthtoolGroFeatures)> = persisted
        .as_ref()
        .filter(|st| !st.baseline_ethtool_features.is_empty())
        .map(|st| {
            st.baseline_ethtool_features
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect()
        })
        .unwrap_or_else(|| {
            BASELINE_ETHTOOL_FEATURES
                .get()
                .map(|b| {
                    b.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .map(|(k, v)| (k.clone(), *v))
                        .collect()
                })
                .unwrap_or_default()
        });
    for (iface, (gro_list, udp_gro_fwd)) in eth_entries {
        let sys_if = crate::paths::p(&format!("/sys/class/net/{iface}"));
        if !Path::new(&sys_if).exists() {
            continue;
        }
        let mut args: Vec<&str> = vec!["-K", &iface];
        if let Some(v) = gro_list {
            args.push("rx-gro-list");
            args.push(if v { "on" } else { "off" });
        }
        if let Some(v) = udp_gro_fwd {
            args.push("rx-udp-gro-forwarding");
            args.push(if v { "on" } else { "off" });
        }
        if args.len() > 2 {
            let _ = crate::proc_exec::run_cmd_blocking_timeout(
                &crate::paths::program("ethtool"),
                &args,
                Duration::from_secs(2),
            );
        }
    }
}

pub(crate) fn parse_ipa_eth_driver(status_text: &str) -> Option<String> {
    for line in status_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.to_ascii_lowercase().contains("protocol") {
            continue;
        }
        if let Some(proto) = trimmed.split('|').next().map(str::trim)
            && !proto.is_empty()
        {
            return Some(proto.to_string());
        }
    }
    None
}

pub(crate) fn parse_ioss_statistics(stats_text: &str) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let mut hwp_rx = None;
    let mut exp_rx = None;
    let mut hwp_tx = None;
    let mut exp_tx = None;
    for line in stats_text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let Ok(n) = v.trim().parse::<u64>() else {
            continue;
        };
        match k.trim() {
            "hwp_rx_packets" => hwp_rx = Some(n),
            "exp_rx_packets" => exp_rx = Some(n),
            "hwp_tx_packets" => hwp_tx = Some(n),
            "exp_tx_packets" => exp_tx = Some(n),
            _ => {}
        }
    }
    (hwp_rx, exp_rx, hwp_tx, exp_tx)
}

pub(crate) fn parse_ipa_eth_stats(stats_text: &str) -> (Option<u64>, Option<u64>) {
    let mut cons_util = None;
    let mut prod_util = None;
    for line in stats_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once([':', '=']) else {
            continue;
        };
        let key = lhs.trim();
        let Some(val) = rhs.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        if key.ends_with("ETHERNET_CONS_RingUtilCount") {
            cons_util = Some(val);
        } else if key.ends_with("ETHERNET_PROD_RingUtilCount") {
            prod_util = Some(val);
        }
    }
    (cons_util, prod_util)
}

/// Parse `/sys/kernel/debug/ipa/active_clients` returning active IPA hardware client count.
pub(crate) fn parse_ipa_active_clients(text: &str) -> u32 {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0;
    }
    if let Ok(n) = trimmed.parse::<u32>() {
        return n;
    }
    let mut count = 0u32;
    for line in trimmed.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if lower.starts_with("total") || lower.starts_with("active_clients") {
            if let Some(val) = t
                .split([':', '='])
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<u32>().ok())
            {
                return val;
            }
            continue;
        }
        if lower.starts_with("===")
            || lower.starts_with("---")
            || lower.starts_with("no ")
            || lower == "none"
            || lower.contains("active clients")
        {
            continue;
        }
        count = count.saturating_add(1);
    }
    count
}

fn canonical_tethering_endpoint(raw: &str) -> &str {
    let ep = raw.trim();
    if ep.contains("ETHERNET") {
        if ep.ends_with("_PROD") {
            "ETHERNET_PROD"
        } else if ep.ends_with("_CONS") {
            "ETHERNET_CONS"
        } else {
            "ETHERNET"
        }
    } else {
        ep
    }
}

/// Parse `/sys/kernel/debug/ipa/hw_stats/tethering` into deduplicated offloaded packet totals.
///
/// On Qualcomm SDX75 IPAv5.5, `ETHERNET`, `AQC_ETHERNET`, and `RTK_ETHERNET` blocks alias
/// the same hardware counter slot; grouping by canonical endpoint pair and taking the max
/// avoids triple-counting the same forwarded packets.
pub(crate) fn parse_ipa_tethering_packets(text: &str) -> u64 {
    let mut pair_pkts: HashMap<(String, String), u64> = HashMap::new();
    let mut cur_pair: Option<(String, String)> = None;
    let mut cur_pkts = 0u64;

    let flush = |pair: &mut Option<(String, String)>, pkts: &mut u64, map: &mut HashMap<(String, String), u64>| {
        if let Some(key) = pair.take() {
            let entry = map.entry(key).or_insert(0);
            if *pkts > *entry {
                *entry = *pkts;
            }
        }
        *pkts = 0;
    };

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            flush(&mut cur_pair, &mut cur_pkts, &mut pair_pkts);
            continue;
        }
        if let Some((src, dst_raw)) = t.split_once("->") {
            flush(&mut cur_pair, &mut cur_pkts, &mut pair_pkts);
            let dst = dst_raw.trim_end_matches(':').trim();
            cur_pair = Some((
                canonical_tethering_endpoint(src).to_string(),
                canonical_tethering_endpoint(dst).to_string(),
            ));
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if (lower.starts_with("num_ipv4_pkts") || lower.starts_with("num_ipv6_pkts"))
            && let Some((_, rhs)) = t.split_once([':', '='])
            && let Some(tok) = rhs.split_whitespace().next()
            && let Ok(n) = tok.parse::<u64>()
        {
            cur_pkts = cur_pkts.saturating_add(n);
        }
    }
    flush(&mut cur_pair, &mut cur_pkts, &mut pair_pkts);
    pair_pkts.values().copied().fold(0u64, u64::saturating_add)
}

/// Parse `/sys/kernel/debug/ipa/stats` for `(hw_tx, sw_tx)` packet counters.
pub(crate) fn parse_ipa_core_stats(text: &str) -> (Option<u64>, Option<u64>) {
    let mut hw_tx = None;
    let mut sw_tx = None;
    for line in text.lines() {
        let t = line.trim();
        let Some((lhs, rhs)) = t.split_once('=') else {
            continue;
        };
        let Ok(n) = rhs.trim().parse::<u64>() else {
            continue;
        };
        match lhs.trim() {
            "hw_tx" => hw_tx = Some(n),
            "sw_tx" => sw_tx = Some(n),
            _ => {}
        }
    }
    (hw_tx, sw_tx)
}

/// Sum hardware packet counters from `/sys/kernel/debug/ipa/hw_stats/tethering` (preferred)
/// or fallback `hw_stats/*` files without reading table dump nodes (`ip4_rt`, `ip4_nat`, `ip6_rt`).
pub(crate) fn parse_ipa_hw_stats_packets(text: &str) -> u64 {
    if text.contains("->") && (text.contains("num_ipv4_pkts") || text.contains("num_ipv6_pkts")) {
        return parse_ipa_tethering_packets(text);
    }
    let mut total = 0u64;
    for line in text.lines() {
        let t = line.trim();
        let lower = t.to_ascii_lowercase();
        if !lower.contains("pkt") && !lower.contains("packet") && !lower.contains("count") {
            continue;
        }
        if lower.contains("drop") {
            continue;
        }
        if let Some((_, rhs)) = t.split_once([':', '='])
            && let Some(tok) = rhs.split_whitespace().next()
            && let Ok(n) = tok.parse::<u64>()
        {
            total = total.saturating_add(n);
        }
    }
    total
}

fn collect_ipa_hw_stats_packets() -> Option<u64> {
    // On SDX75 IPAv5.5, `/sys/kernel/debug/ipa/hw_stats/tethering` holds the
    // canonical hardware-offloaded Ethernet/USB/WLAN <-> Q6 WAN counters.
    if let Ok(text) = fs::read_to_string(crate::paths::p("/sys/kernel/debug/ipa/hw_stats/tethering")) {
        return Some(parse_ipa_tethering_packets(&text));
    }
    let dir = crate::paths::p("/sys/kernel/debug/ipa/hw_stats");
    let Ok(rd) = fs::read_dir(&dir) else {
        return None;
    };
    let mut total = 0u64;
    let mut saw_any = false;
    for ent in rd.flatten() {
        let p = ent.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "drop" || name == "enable_drop_stats" || name == "quota" {
            continue;
        }
        if p.is_file()
            && let Ok(text) = fs::read_to_string(&p)
        {
            saw_any = true;
            total = total.saturating_add(parse_ipa_hw_stats_packets(&text));
        }
    }
    saw_any.then_some(total)
}

/// Inputs to the single unified IPA / fastpath offload classifier shared by
/// `/api/v1/dataplane/status` and `/api/v1/dataplane/phy-capacity`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct IpaClassifyInput {
    pub ipa_hw_present: bool,
    pub eth_hwp_rx_packets: Option<u64>,
    pub eth_exp_rx_packets: Option<u64>,
    pub ipa_eth_cons_ring_util: Option<u64>,
    pub cons_delta: Option<u64>,
    pub hw_stats_packets: Option<u64>,
    /// Measured share of the cellular traffic in hardware ([`ShareMeter`]).
    pub measured_pct: Option<f64>,
    pub sfe_loaded: bool,
    pub sw_flowtable_active: bool,
}

/// Single authoritative classifier for `(hw_offload_mode, ipa_state, eth_hardware_offload_pct)`.
///
/// - `hw_offload_mode`: `"ipav5"` | `"sfe"` | `"software"`
/// - `ipa_state`: `"ipa_active"` | `"ipa_dma_ready"` | `"sw_flowtable"` | `"sw_routed"`
/// - `eth_hardware_offload_pct`: `Some(pct)` when active hardware packet counters exist,
///   `None` when standby/unmeasured (never a misleading `0%` on a healthy standby unit).
pub(crate) fn classify_ipa_offload(i: IpaClassifyInput) -> (&'static str, &'static str, Option<f64>) {
    // 1. Legacy IOSS counters (pre-SDX75 kernels where `/sys/kernel/debug/ioss/...` exists).
    match (i.eth_hwp_rx_packets, i.eth_exp_rx_packets) {
        (Some(hwp), Some(exp)) if hwp > 0 => {
            let pct = ((hwp.saturating_sub(exp) as f64) * 100.0 / (hwp as f64)).clamp(0.0, 100.0);
            return ("ipav5", "ipa_active", Some((pct * 10.0).round() / 10.0));
        }
        (Some(hwp), None) if hwp > 0 => {
            return ("ipav5", "ipa_active", Some(100.0));
        }
        _ => {}
    }

    // 2. Native SDX75 IPAv5.5 debugfs counters (`hw_stats/tethering`, `stats` hw_tx/sw_tx, eth ring).
    if i.ipa_hw_present {
        let tethering_active = i.hw_stats_packets.is_some_and(|p| p > 0);
        let cons_ring_active = i.ipa_eth_cons_ring_util.is_some_and(|c| c > 0) && i.cons_delta != Some(0);
        if tethering_active || cons_ring_active {
            // Hardware that carried traffic once, and carries none now.
            let state = if i.measured_pct.is_some_and(|p| p < 1.0) { "sw_routed" } else { "ipa_active" };
            return ("ipav5", state, i.measured_pct);
        }
        if i.sfe_loaded {
            return ("sfe", "sw_flowtable", None);
        }
        if i.sw_flowtable_active {
            return ("software", "sw_flowtable", None);
        }
        return ("ipav5", "ipa_dma_ready", None);
    }

    // 3. No IPA hardware detected: classify software fast-path vs plain kernel routing.
    if i.sfe_loaded {
        ("sfe", "sw_flowtable", None)
    } else if i.sw_flowtable_active {
        ("software", "sw_flowtable", None)
    } else {
        ("software", "sw_routed", None)
    }
}

static LAST_IPA_ETH_CONS_RING_UTIL: Mutex<Option<u64>> = Mutex::new(None);
static LAST_IPA_ETH_CONS_DELTA: Mutex<Option<u64>> = Mutex::new(None);

fn collect_ipa_eth_ring_util_stats() -> (Option<u64>, Option<u64>) {
    let dir = crate::paths::p("/sys/kernel/debug/ipa/eth");
    let Ok(rd) = fs::read_dir(&dir) else {
        return (None, None);
    };
    let mut files: Vec<std::path::PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("_stats"))
        })
        .collect();
    files.sort();
    let mut cons = None;
    let mut prod = None;
    for path in files {
        if let Ok(text) = fs::read_to_string(&path) {
            let (c, p) = parse_ipa_eth_stats(&text);
            if cons.is_none() {
                cons = c;
            }
            if prod.is_none() {
                prod = p;
            }
            if cons.is_some() && prod.is_some() {
                break;
            }
        }
    }
    (cons, prod)
}

pub(super) fn collect_ipa_offload_telemetry(iface: Option<&str>) -> IpaOffloadTelemetry {
    let eth_offload_driver = fs::read_to_string(crate::paths::p("/sys/kernel/debug/ipa/eth/status"))
        .ok()
        .and_then(|s| parse_ipa_eth_driver(&s));

    let (ipa_eth_cons_ring_util, ipa_eth_prod_ring_util) = collect_ipa_eth_ring_util_stats();
    let cons_delta = if let Some(cur) = ipa_eth_cons_ring_util {
        let mut prev = LAST_IPA_ETH_CONS_RING_UTIL
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let delta = prev.map(|p| cur.saturating_sub(p));
        *prev = Some(cur);
        *LAST_IPA_ETH_CONS_DELTA
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = delta;
        delta
    } else {
        *LAST_IPA_ETH_CONS_DELTA
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        None
    };

    // NOTE: Never read `/sys/kernel/debug/ipa/{ip4_rt,ip4_nat,ip6_rt}` — on Qualcomm
    // 5.15 SDX75 kernels those debugfs nodes print the entire routing/NAT tables into
    // `dmesg` (~3 s of kernel CPU per pass) and return 0 bytes to userspace.

    // Retain IOSS parser as fallback for older/non-SDX75 kernels where IOSS debugfs exists.
    let (eth_hwp_rx_packets, eth_exp_rx_packets, eth_hwp_tx_packets, eth_exp_tx_packets) =
        fs::read_to_string(crate::paths::p("/sys/kernel/debug/ioss/devices/eth0/statistics"))
            .ok()
            .map(|s| parse_ioss_statistics(&s))
            .unwrap_or((None, None, None, None));

    let hw_type = read_trimmed("/sys/kernel/debug/ipa/hw_type");
    let active_clients = fs::read_to_string(crate::paths::p("/sys/kernel/debug/ipa/active_clients"))
        .ok()
        .map_or(0, |s| parse_ipa_active_clients(&s));
    let hw_stats_packets = collect_ipa_hw_stats_packets();
    let (ipa_hw_tx_packets, ipa_sw_tx_packets) =
        fs::read_to_string(crate::paths::p("/sys/kernel/debug/ipa/stats"))
            .ok()
            .map(|s| parse_ipa_core_stats(&s))
            .unwrap_or((None, None));
    let ipa_hw_present = hw_type.is_some()
        || eth_offload_driver.is_some()
        || Path::new(&crate::paths::p("/dev/ipa")).exists();
    let (hw_offload_mode, ipa_state, eth_hardware_offload_pct) = classify_ipa_offload(IpaClassifyInput {
        ipa_hw_present,
        eth_hwp_rx_packets,
        eth_exp_rx_packets,
        ipa_eth_cons_ring_util,
        cons_delta,
        hw_stats_packets,
        measured_pct: iface
            .and_then(super::liveness::read_iface_pkt_counters)
            .zip(hw_stats_packets)
            .and_then(|((tx, rx), hw)| SHARE.lock().unwrap_or_else(|e| e.into_inner()).read(hw, tx + rx)),
        sfe_loaded: is_sfe_loaded(),
        sw_flowtable_active: false,
    });

    IpaOffloadTelemetry {
        hw_type,
        clk_rate_mhz: read_u64_sys("/sys/kernel/debug/ipa/clk_rate").map(|hz| hz / 1_000_000),
        clock_scaling_enabled: read_trimmed("/sys/kernel/debug/ipa/enable_clock_scaling").map(|s| s == "1"),
        nominal_mbps: read_u64_sys("/sys/kernel/debug/ipa/clock_scaling_bw_threshold_nominal_mbps"),
        turbo_mbps: read_u64_sys("/sys/kernel/debug/ipa/clock_scaling_bw_threshold_turbo_mbps"),
        napi_chain_enabled: read_trimmed("/sys/kernel/debug/ipa/enable_napi_chain").map(|s| s == "1"),
        eth_offload_driver,
        eth_hwp_rx_packets,
        eth_exp_rx_packets,
        eth_hwp_tx_packets,
        eth_exp_tx_packets,
        eth_hardware_offload_pct,
        hw_offload_mode: hw_offload_mode.to_string(),
        ipa_eth_cons_ring_util,
        ipa_eth_prod_ring_util,
        ipa_ip4_rt_present: false,
        ipa_ip4_nat_present: false,
        ipa_state: ipa_state.to_string(),
        ip4_rt_rules: 0,
        ip6_rt_rules: 0,
        active_clients,
        hw_stats_packets,
        ipa_hw_tx_packets,
        ipa_sw_tx_packets,
        commands_unread: commands_unread(),
    }
}

#[cfg(test)]
pub fn collect_kernel_telemetry(
    profile: KernelTuningProfile,
    warnings: Vec<String>,
    active_iface: Option<&str>,
) -> KernelTelemetry {
    collect_kernel_telemetry_with_procs(profile, warnings, active_iface, None)
}

pub(super) fn collect_kernel_telemetry_with_procs(
    profile: KernelTuningProfile,
    warnings: Vec<String>,
    active_iface: Option<&str>,
    pre_scanned_procs: Option<[bool; 3]>,
) -> KernelTelemetry {
    let mut rps_paths: Vec<String> = [
        "/sys/class/net/eth0/queues/rx-0/rps_cpus",
        "/sys/class/net/eth0/queues/rx-0/rps_flow_cnt",
        "/sys/class/net/rmnet_ipa0/queues/rx-0/rps_cpus",
        "/sys/class/net/rmnet_ipa0/queues/rx-1/rps_cpus",
        "/sys/class/net/rmnet_ipa0/queues/rx-2/rps_cpus",
        "/sys/class/net/rmnet_ipa0/queues/rx-3/rps_cpus",
        "/sys/class/net/rmnet_ipa0/queues/rx-0/rps_flow_cnt",
        "/sys/class/net/rmnet_data0/queues/rx-0/rps_cpus",
        "/sys/class/net/rmnet_data0/queues/rx-0/rps_flow_cnt",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    if let Some(iface) = active_iface
        && netlink::validate_managed_iface(iface).is_ok()
    {
        for suffix in ["rps_cpus", "rps_flow_cnt"] {
            let p = format!("/sys/class/net/{iface}/queues/rx-0/{suffix}");
            if !rps_paths.contains(&p) {
                rps_paths.push(p);
            }
        }
    }
    let mut rps_maps = HashMap::new();
    for rel in rps_paths {
        if let Some(v) = read_trimmed(&rel) {
            let short = rel
                .trim_start_matches("/sys/class/net/")
                .replace("/queues/", ":");
            rps_maps.insert(short, v);
        }
    }
    let mut xps_maps = HashMap::new();
    for rel in [
        "/sys/class/net/eth0/queues/tx-0/xps_cpus",
        "/sys/class/net/rmnet_ipa0/queues/tx-0/xps_cpus",
        "/sys/class/net/rmnet_ipa0/queues/tx-1/xps_cpus",
        "/sys/class/net/rmnet_ipa0/queues/tx-2/xps_cpus",
        "/sys/class/net/rmnet_ipa0/queues/tx-3/xps_cpus",
    ] {
        if let Some(v) = read_trimmed(rel) {
            let short = rel
                .trim_start_matches("/sys/class/net/")
                .replace("/queues/", ":");
            xps_maps.insert(short, v);
        }
    }
    let procs = match pre_scanned_procs {
        Some(p) => p,
        None => {
            let v = proc_comms_present(&["ipacm", "QCMAP_ConnectionManager", "netmgrd"]);
            [v[0], v[1], v[2]]
        }
    };
    KernelTelemetry {
        tcp_congestion_control: read_trimmed("/proc/sys/net/ipv4/tcp_congestion_control")
            .unwrap_or_default(),
        tcp_available_congestion_control: read_trimmed(
            "/proc/sys/net/ipv4/tcp_available_congestion_control",
        )
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default(),
        default_qdisc: read_trimmed("/proc/sys/net/core/default_qdisc").unwrap_or_default(),
        rmem_max: read_u64_sys("/proc/sys/net/core/rmem_max"),
        wmem_max: read_u64_sys("/proc/sys/net/core/wmem_max"),
        tcp_rmem: read_trimmed("/proc/sys/net/ipv4/tcp_rmem").unwrap_or_default(),
        tcp_wmem: read_trimmed("/proc/sys/net/ipv4/tcp_wmem").unwrap_or_default(),
        netdev_max_backlog: read_u64_sys("/proc/sys/net/core/netdev_max_backlog"),
        netdev_budget: read_u64_sys("/proc/sys/net/core/netdev_budget"),
        netdev_budget_usecs: read_u64_sys("/proc/sys/net/core/netdev_budget_usecs"),
        tcp_slow_start_after_idle: read_u64_sys("/proc/sys/net/ipv4/tcp_slow_start_after_idle"),
        tcp_mtu_probing: read_u64_sys("/proc/sys/net/ipv4/tcp_mtu_probing"),
        tcp_notsent_lowat: read_u64_sys("/proc/sys/net/ipv4/tcp_notsent_lowat"),
        rps_sock_flow_entries: read_u64_sys("/proc/sys/net/core/rps_sock_flow_entries"),
        tcp_fastopen: read_u64_sys("/proc/sys/net/ipv4/tcp_fastopen"),
        conntrack_max: read_u64_sys("/proc/sys/net/netfilter/nf_conntrack_max"),
        conntrack_count: read_u64_sys("/proc/sys/net/netfilter/nf_conntrack_count"),
        conntrack_hashsize: read_u64_sys("/sys/module/nf_conntrack/parameters/hashsize"),
        cpu_governor: read_trimmed("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        cpu_cur_freq_mhz: read_u64_sys("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq").map(|khz| khz / 1000),
        cpu_max_freq_mhz: read_u64_sys("/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq").map(|khz| khz / 1000),
        rps_maps,
        xps_maps,
        ipa_dev_present: Path::new(&crate::paths::p("/dev/ipa")).exists(),
        ipacm_running: procs[0],
        qcmap_running: procs[1],
        netmgrd_running: procs[2],
        ipa_offload: collect_ipa_offload_telemetry(active_iface),
        active_tuning: profile,
        tuning_warnings: warnings,
    }
}


pub(super) fn apply_iface_rps_high_throughput(iface: &str) {
    if netlink::validate_managed_iface(iface).is_err() {
        return;
    }
    for (suffix, val) in [("rps_cpus", "c\n"), ("rps_flow_cnt", "4096\n")] {
        let rel = format!("/sys/class/net/{iface}/queues/rx-0/{suffix}");
        let real = crate::paths::p(&rel);
        if Path::new(&real).exists() {
            let _ = fs::write(&real, val);
        }
    }
}


pub(super) async fn collect_kernel_telemetry_async(
    profile: KernelTuningProfile,
    warnings: Vec<String>,
    iface: Option<String>,
    pre_scanned_procs: Option<[bool; 3]>,
) -> KernelTelemetry {
    crate::paths::spawn_blocking(move || {
        collect_kernel_telemetry_with_procs(profile, warnings, iface.as_deref(), pre_scanned_procs)
    })
    .await
    .unwrap_or_default()
}

pub(super) fn kernel_tuning_drifted(active_iface: &str) -> bool {
    if read_u64_sys("/proc/sys/net/netfilter/nf_conntrack_max").is_some_and(|v| v < 65536) {
        return true;
    }
    for cpu in 0..=3 {
        let rel = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor");
        if read_trimmed(&rel).is_some_and(|g| g != "performance") {
            return true;
        }
    }
    if read_trimmed("/sys/power/autosleep").is_some_and(|a| a != "off") {
        return true;
    }
    for rel in [
        "/sys/class/net/eth0/gro_flush_timeout",
        "/sys/class/net/rmnet_ipa0/gro_flush_timeout",
    ] {
        if read_trimmed(rel).is_some_and(|v| v != "20000") {
            return true;
        }
    }
    for q in 0..=3 {
        let rps_rel = format!("/sys/class/net/rmnet_ipa0/queues/rx-{q}/rps_cpus");
        if read_trimmed(&rps_rel).is_some_and(|v| v != "c") {
            return true;
        }
        let cnt_rel = format!("/sys/class/net/rmnet_ipa0/queues/rx-{q}/rps_flow_cnt");
        if read_trimmed(&cnt_rel).is_some_and(|v| v != "4096") {
            return true;
        }
        let expected_xps = if q % 2 == 0 { "4" } else { "8" };
        let xps_rel = format!("/sys/class/net/rmnet_ipa0/queues/tx-{q}/xps_cpus");
        if read_trimmed(&xps_rel).is_some_and(|v| v != expected_xps) {
            return true;
        }
    }
    if netlink::validate_managed_iface(active_iface).is_ok() {
        let rel = format!("/sys/class/net/{active_iface}/queues/rx-0/rps_cpus");
        if let Some(rps) = read_trimmed(&rel)
            && (rps == "0" || rps == "00")
        {
            return true;
        }
        let gro_rel = format!("/sys/class/net/{active_iface}/gro_flush_timeout");
        if read_trimmed(&gro_rel).is_some_and(|v| v != "20000") {
            return true;
        }
    }
    if let Ok(irqs) = fs::read_to_string(crate::paths::p("/proc/interrupts")) {
        for target in plan_irq_affinities(&irqs) {
            if let Some((rel, is_list)) = irq_affinity_file_for(&target.irq)
                && let Some(cur) = read_trimmed(&rel)
            {
                let expected = if is_list {
                    target.cpu_list
                } else {
                    target.cpu_mask
                };
                if cur != expected {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod ipa_v55_tests {
    use super::*;

    /// Real SDX75 RM551E-GL (`mgateway1`) `/sys/kernel/debug/ipa/hw_stats/tethering` fixture.
    /// Note that `ETHERNET`, `AQC_ETHERNET`, and `RTK_ETHERNET` alias the same hardware slot.
    const REAL_SDX75_TETHERING_ACTIVE: &str = concat!(
        "IPA_CLIENT_ETHERNET_PROD->IPA_CLIENT_Q6_UL_NLO_DATA_CONS:\n",
        "num_ipv4_bytes=90123\nnum_ipv6_bytes=0\nnum_ipv4_pkts=396\nnum_ipv6_pkts=0\n\n",
        "IPA_CLIENT_AQC_ETHERNET_PROD->IPA_CLIENT_Q6_UL_NLO_DATA_CONS:\n",
        "num_ipv4_bytes=90123\nnum_ipv6_bytes=0\nnum_ipv4_pkts=396\nnum_ipv6_pkts=0\n\n",
        "IPA_CLIENT_RTK_ETHERNET_PROD->IPA_CLIENT_Q6_UL_NLO_DATA_CONS:\n",
        "num_ipv4_bytes=90123\nnum_ipv6_bytes=0\nnum_ipv4_pkts=396\nnum_ipv6_pkts=0\n\n",
        "IPA_CLIENT_Q6_DL_NLO_DATA_PROD->IPA_CLIENT_ETHERNET_CONS:\n",
        "num_ipv4_bytes=0\nnum_ipv6_bytes=485072\nnum_ipv4_pkts=0\nnum_ipv6_pkts=904\n\n",
        "IPA_CLIENT_Q6_DL_NLO_DATA_PROD->IPA_CLIENT_AQC_ETHERNET_CONS:\n",
        "num_ipv4_bytes=0\nnum_ipv6_bytes=485072\nnum_ipv4_pkts=0\nnum_ipv6_pkts=904\n\n",
        "IPA_CLIENT_Q6_DL_NLO_DATA_PROD->IPA_CLIENT_RTK_ETHERNET_CONS:\n",
        "num_ipv4_bytes=0\nnum_ipv6_bytes=485072\nnum_ipv4_pkts=0\nnum_ipv6_pkts=904\n",
    );

    const REAL_SDX75_TETHERING_IDLE: &str = concat!(
        "IPA_CLIENT_RTK_ETHERNET_PROD->IPA_CLIENT_Q6_UL_NLO_DATA_CONS:\n",
        "num_ipv4_bytes=0\nnum_ipv6_bytes=0\nnum_ipv4_pkts=0\nnum_ipv6_pkts=0\n\n",
        "IPA_CLIENT_Q6_DL_NLO_DATA_PROD->IPA_CLIENT_RTK_ETHERNET_CONS:\n",
        "num_ipv4_bytes=0\nnum_ipv6_bytes=0\nnum_ipv4_pkts=0\nnum_ipv6_pkts=0\n",
    );

    const REAL_SDX75_ETH_STATUS: &str = concat!(
        "       protocol|  instance|  pipe_hdl|                     pipe_enum|   pipe_id|     ch_id\n",
        "       RTK8125B|         0|         0|  IPA_CLIENT_RTK_ETHERNET_PROD|         8|        17\n",
        "       RTK8125B|         0|         1|  IPA_CLIENT_RTK_ETHERNET_CONS|        33|        26\n",
    );

    const REAL_SDX75_ETH_STATS: &str = concat!(
        "IPA_CLIENT_RTK_ETHERNET_CONS_RingUtilCount=0\n",
        "IPA_CLIENT_RTK_ETHERNET_PROD_RingUtilCount=4522250\n",
    );

    const REAL_SDX75_ACTIVE_CLIENTS: &str = "\n---- Active Clients Table ----\n\nTotal active clients count: 2\n";

    const REAL_SDX75_CORE_STATS_ACTIVE: &str = "sw_tx=0\nhw_tx=125878\ntx_compl=125878\nact_clnt=3\n";
    const REAL_SDX75_CORE_STATS_IDLE: &str = "sw_tx=0\nhw_tx=16\ntx_compl=16\nact_clnt=2\n";

    #[test]
    fn parses_real_sdx75_hardware_fixtures_without_reading_table_dumps() {
        // Deduplicates aliased ETHERNET / AQC_ETHERNET / RTK_ETHERNET slots: 396 + 904 = 1300 (not 3900).
        assert_eq!(parse_ipa_tethering_packets(REAL_SDX75_TETHERING_ACTIVE), 1300);
        assert_eq!(parse_ipa_tethering_packets(REAL_SDX75_TETHERING_IDLE), 0);
        assert_eq!(parse_ipa_active_clients(REAL_SDX75_ACTIVE_CLIENTS), 2);
        assert_eq!(parse_ipa_active_clients(""), 0);
        assert_eq!(parse_ipa_core_stats(REAL_SDX75_CORE_STATS_ACTIVE), (Some(125_878), Some(0)));
        assert_eq!(parse_ipa_eth_stats(REAL_SDX75_ETH_STATS), (Some(0), Some(4_522_250)));

        // Production SDX75 fixture (real kernel returns 0 bytes on ip4_rt/ip4_nat/ip6_rt, which we never read).
        let sbx_prod = crate::paths::TestSandbox::new("ipa-v55-prod");
        sbx_prod.write("/sys/kernel/debug/ipa/hw_type", "25\n");
        sbx_prod.write("/sys/kernel/debug/ipa/eth/status", REAL_SDX75_ETH_STATUS);
        sbx_prod.write("/sys/kernel/debug/ipa/eth/RTK8125B_0_stats", REAL_SDX75_ETH_STATS);
        sbx_prod.write("/sys/kernel/debug/ipa/active_clients", REAL_SDX75_ACTIVE_CLIENTS);
        sbx_prod.write("/sys/kernel/debug/ipa/hw_stats/tethering", REAL_SDX75_TETHERING_ACTIVE);
        sbx_prod.write("/sys/kernel/debug/ipa/stats", REAL_SDX75_CORE_STATS_ACTIVE);
        sbx_prod.write("/sys/kernel/debug/ipa/ip4_rt", "");
        sbx_prod.write("/sys/kernel/debug/ipa/ip4_nat", "");
        sbx_prod.write("/sys/kernel/debug/ipa/ip6_rt", "");
        crate::paths::TEST_ENV.sync_scope(sbx_prod.env(), || {
            let ipa = collect_ipa_offload_telemetry(None);
            assert_eq!(ipa.hw_offload_mode, "ipav5");
            assert_eq!(ipa.ipa_state, "ipa_active");
            assert_eq!(ipa.eth_hardware_offload_pct, None, "one reading is no measurement");
            assert_eq!(ipa.hw_stats_packets, Some(1300));
            assert_eq!(ipa.ipa_hw_tx_packets, Some(125_878));
            assert_eq!(ipa.ipa_sw_tx_packets, Some(0));
            assert_eq!(ipa.ipa_eth_prod_ring_util, Some(4_522_250));
            assert_eq!(ipa.active_clients, 2);
        });

        // Staging (SIM-less standby) SDX75 fixture: IPA present, tethering=0 -> ipa_dma_ready, no false 0% software alarm.
        let sbx_stg = crate::paths::TestSandbox::new("ipa-v55-staging");
        sbx_stg.write("/sys/kernel/debug/ipa/hw_type", "25\n");
        sbx_stg.write("/sys/kernel/debug/ipa/eth/status", REAL_SDX75_ETH_STATUS);
        sbx_stg.write("/sys/kernel/debug/ipa/eth/RTK8125B_0_stats", REAL_SDX75_ETH_STATS);
        sbx_stg.write("/sys/kernel/debug/ipa/active_clients", REAL_SDX75_ACTIVE_CLIENTS);
        sbx_stg.write("/sys/kernel/debug/ipa/hw_stats/tethering", REAL_SDX75_TETHERING_IDLE);
        sbx_stg.write("/sys/kernel/debug/ipa/stats", REAL_SDX75_CORE_STATS_IDLE);
        crate::paths::TEST_ENV.sync_scope(sbx_stg.env(), || {
            let ipa = collect_ipa_offload_telemetry(None);
            assert_eq!(ipa.hw_offload_mode, "ipav5");
            assert_eq!(ipa.ipa_state, "ipa_dma_ready");
            assert_eq!(ipa.eth_hardware_offload_pct, None);
            assert_eq!(ipa.hw_stats_packets, Some(0));
        });

        // On mgateway1 the counter stood still while the processor moved 2.5 million packets.
        let mut m = ShareMeter::default();
        assert_eq!(m.read(23_852_991, 37_360_331), None);
        assert_eq!(m.read(23_852_991, 37_361_000), None, "too few to say");
        assert_eq!(m.read(23_852_991, 39_854_386), Some(0.0));
        assert_eq!(m.read(28_880_000, 39_872_000), Some(99.7));
        assert_eq!(m.read(28_880_010, 39_872_010), Some(99.7), "kept while the link is quiet");
        assert_eq!(m.read(176, 368), None, "counters start again with the gateway");
        let i = IpaClassifyInput { ipa_hw_present: true, hw_stats_packets: Some(1300), measured_pct: Some(0.0), ..Default::default() };
        assert_eq!(classify_ipa_offload(i), ("ipav5", "sw_routed", Some(0.0)));

        let msg = "msg[19:                ECM_CONNECT] W:1 R:1\nmsg[44:IPA_PDN_IP_PASSTHROUGH_MODE_CONFIG] W:109 R:0\nmsg[59:IPA_SET_EXT_ROUTER_MODE_EVENT] W:49 R:4\n";
        assert_eq!(parse_unread_commands(msg), 109 + 45);
        assert_eq!(parse_unread_commands(&msg.replace("R:0", "R:109").replace("R:4", "R:49")), 0);

        // Software & SFE fallback classifications
        assert_eq!(
            classify_ipa_offload(IpaClassifyInput {
                sfe_loaded: true,
                ..Default::default()
            }),
            ("sfe", "sw_flowtable", None)
        );
        assert_eq!(
            classify_ipa_offload(IpaClassifyInput {
                sw_flowtable_active: true,
                ..Default::default()
            }),
            ("software", "sw_flowtable", None)
        );
        assert_eq!(
            classify_ipa_offload(IpaClassifyInput::default()),
            ("software", "sw_routed", None)
        );
    }
}
