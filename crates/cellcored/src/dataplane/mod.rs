//! Clean-room native Rust QRTR/QMI + `RTNETLINK` data-plane supervisor, kernel
//! offload/sysctl inspection & tuning, and `/api/v1/dataplane/*` REST API.


pub mod clat;
mod config;
pub mod dhcp_lan;
mod dnsmasq_takeover;
mod evidence;
pub(crate) use evidence::{WanEvidence, assurance_history, assurance_paths, event_stamp, wan_evidence};
pub mod firewall_nft;
mod ipa;
mod ippt_offload;
mod ipv6;
pub mod lan_ra;
mod liveness;
mod modem_profiles;
pub mod multipdn;
mod nat;
pub mod phy_capacity;
mod qmi_loop;
pub mod session_hold;
pub mod slice_lan;
pub mod ul_shaper;
pub mod usb_gadget;

#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    fs,
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, RwLock};

use crate::{
    netlink::{self, NetlinkAddr, NetlinkLink, NetlinkRoute},
    qmi::{
        ServiceEndpoint,
        nas::{
            CqiInfoSnapshot, LteCphyCaInfo, RfBandEntry, RrcStateSnapshot, SignalInfoSnapshot,
            SysInfoSnapshot,
        },
        uim::UimCardStatus,
        wda::{self, WdaDataFormat},
        wds::{PktSrvcStatus, WdsProfileSummary, WdsRuntimeSettings},
    },
    state::{AppState, save_json_atomic, save_json_compact_tmpfs},
};

#[allow(unused_imports)]
pub use config::{
    ConfigReq, ReconnectReq, apply_config_from_backup, routes, validate_full_config,
};
#[cfg(test)]
pub use ipa::collect_kernel_telemetry;
#[allow(unused_imports)]
pub use ipa::{apply_kernel_tuning, is_sfe_loaded, reconcile_sfe_fastpath};

#[allow(unused_imports)]
pub(crate) use config::{
    AppliedCfgSig, bearer_restart_needed, validate_ippt_dev_type, validate_unicast_mac,
};
#[allow(unused_imports)]
pub(crate) use ipa::{
    CommScan, IrqPinTarget, build_ipa_ippass_disable_args, build_ipa_ippass_enable_args,
    build_ipa_v6_sharing_disable_args, build_ipa_v6_sharing_enable_args,
    parse_ethtool_gro_features, parse_ioss_statistics, parse_ipa_eth_driver, parse_ipa_eth_stats,
    parse_memtotal_mib, pin_eth0_irqs_to_cpu2_3, plan_irq_affinities,
    ipa_clientsm_or_eth_pipe_active, reconcile_sfe_fastpath_with_guard,
    sfe_mutual_exclusion_warning,
    socket_buf_max_bytes_for_ram,
};
#[allow(unused_imports)]
pub(crate) use ipv6::{
    SavedResolvSnapshot, apply_native_dns, build_ippt_dnsmasq_conf, build_rfc9096_deprecate_ra,
    collect_runtime_dns, ipv6_bearer_changed, ipv6_bearer_key, ipv6_upper64_prefix,
    mask_ipv6_prefix, reload_odhcpd_if_present, remove_ippt_dnsmasq_conf,
    resolve_dual_stack_link_mtu, restore_native_dns, write_ippt_dnsmasq_conf,
};
#[allow(unused_imports)]
pub(crate) use liveness::{
    DriftCheck, LivenessResult, NetlinkDrift, drift_recheck_due_in, evaluate_liveness_probe_outcome,
    evaluate_native_bearer_health, liveness_probe_interval_ms, liveness_verdict_applies,
    liveness_zombie_min_streak_ms, native_netlink_drift, parse_link_addr_route_filter,
    race_first_success,
};
#[allow(unused_imports)]
pub(crate) use nat::{
    Fw4ForwardPlan, LEGACY_ALG_CT_HELPERS, NatTableMode, build_conntrack_eviction_args,
    build_native_fw4_forward_ops, build_native_fw4_include, build_native_nat_nft_script_ext,
    build_native_nat_nft_script_with_dmz, build_prune_legacy_alg_ops,
    cleanup_orphaned_native_firewall_rules, cleanup_redundant_legacy_filter_tables,
    detect_redundant_legacy_filter_tables, extract_legacy_alg_ct_helper_handles,
    extract_qm_native_ipt_delete_args, extract_qm_native_nft_handles, flow_offload_refusal,
    fw4_chain_covers_iface, ipt_oif_covers_iface, ipt_rules_cover_iface, ipt_tcpmss_covers_dir,
    nft_ifname_pattern_matches, nft_rule_ifname_patterns, plan_native_fw4_forward,
    prune_legacy_fw4_alg_helpers, should_re_stop_vendor_cm, validate_dmz_ip,
};
#[allow(unused_imports)]
pub(crate) use qmi_loop::{bus_event_should_wake, drain_coalesced_indications};

#[allow(unused_imports)]
use config::{get_profiles, get_status, post_config, post_reconnect};
#[allow(unused_imports)]
use ipa::{
    COMM_FULL_RESCAN, apply_iface_rps_high_throughput, collect_ipa_offload_telemetry,
    collect_kernel_telemetry_async, collect_kernel_telemetry_with_procs, kernel_tuning_drifted,
    proc_comms_present, read_trimmed, read_u64_sys, restore_nic_offloads_and_irqs, run_ipa_cli,
    tune_nic_offloads_and_irqs,
};
#[allow(unused_imports)]
use ipv6::{IPPT_DNSMASQ_CONF_PATH, send_rfc9096_deprecate_ra_on_lan};
#[allow(unused_imports)]
use liveness::{
    DRIFT_REAPPLY_MIN_INTERVAL_MS, LIVENESS_PROBE_FAILOVER_MS, LIVENESS_PROBE_RETRY_MS,
    LIVENESS_PROBE_STANDBY_MS, LIVENESS_PROBE_TIMEOUT, LIVENESS_ZOMBIE_MIN_STREAK_FAILOVER_MS,
    LIVENESS_ZOMBIE_MIN_STREAK_STANDBY_MS, LIVENESS_ZOMBIE_THRESHOLD, WDS_STATS_POLL_INTERVAL_MS,
    dump_netlink_filtered, fold_liveness_result, fold_liveness_verdicts, forget_v4_verdicts,
    liveness_probe_due_in,
    native_drift_needs_reapply, probe_family_liveness, rate_limit_drift, spawn_liveness_probe,
};
#[allow(unused_imports)]
use nat::{
    NATIVE_FW4_INCLUDE_PATH, NFT_BIN, NativeNatState, apply_native_nat, effective_flow_offload,
    flush_stale_wan_conntrack_and_reload_odhcpd, heal_native_firewall_if_needed, mwan3_is_active,
    native_nat_refresh_is_atomic, remove_native_fw4_include, start_mwan3, start_vendor_cm_daemons,
    stop_mwan3_if_active, stop_vendor_cm_daemons, sync_native_fw4_include, teardown_native_nat,
};
#[allow(unused_imports)]
use qmi_loop::{
    NativeHandles, ProbeHandles, apply_native_netlink, apply_qmi_indication,
    bring_up_native_family, ensure_native_rmnet_link, flush_rmnet_stale_family,
    flush_rmnet_stale_state, handle_modem_ssr, indication_waits_for_start,
    lan_announcement,
    persist_native_handoff_state, probe_readonly_qmi, qrtr_telemetry_from, recv_bus_wakeup,
    refresh_netlink_into, resolve_effective_mux_id, supervisor_loop, teardown_ipa_and_dns,
    teardown_ipa_and_routes, teardown_native_handles,
};

pub const DATAPLANE_CONFIG_PATH: &str = "/etc/cellcore/dataplane.json";
pub const NATIVE_STATE_PATH: &str = "/var/run/cellcore-native-state.json";
pub const CONFIRM_NATIVE: &str = "NATIVE";
const NATIVE_WDS_START_TIMEOUT: Duration = Duration::from_secs(30);
/// Coalesce back-to-back QMI indications during a drop/handover burst before running
/// a reconnect pass (shortened in v5.5 from 300 ms to 50 ms for faster clean-drop recovery).
const QMI_IND_DEBOUNCE_WINDOW: Duration = Duration::from_millis(50);


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DataplaneMode {
    #[default]
    Coexist,
    Native,
}

impl DataplaneMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Coexist => "coexist",
            Self::Native => "native",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IpFamily {
    Ipv4,
    Ipv6,
    #[default]
    Ipv4v6,
}

impl IpFamily {
    pub fn wants_v4(self) -> bool {
        matches!(self, Self::Ipv4 | Self::Ipv4v6)
    }

    pub fn wants_v6(self) -> bool {
        matches!(self, Self::Ipv6 | Self::Ipv4v6)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum KernelTuningProfile {
    #[default]
    Default,
    HighThroughput,
}

impl KernelTuningProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::HighThroughput => "high-throughput",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DataplaneConfig {
    pub mode: DataplaneMode,
    pub iface: String,
    pub mux_id: u8,
    pub ep_type: u32,
    pub ep_iface_id: u32,
    pub profile_index: u8,
    pub ip_family: IpFamily,
    pub route_table: u32,
    pub ippt: bool,
    pub ippt_mac: Option<String>,
    pub ippt_dev_type: String,
    pub ippt_skip_nat: bool,
    pub ippt_vlan: u16,
    pub manage_dns: bool,
    pub ipv6_prefix_sharing: bool,
    pub preserve_ipa_offload: bool,
    pub kernel_tuning: KernelTuningProfile,
    #[serde(default)]
    pub sfe_fastpath: bool,
    /// Opt-in nftables software flow offload (flowtable) between `br-lan` and the
    /// cellular interface. Off by default; never used together with IPA hardware
    /// offload, SFE or IP Passthrough, and dropped automatically if the kernel refuses it.
    #[serde(default)]
    pub flow_offload: bool,
    /// Optional `Native`-mode routed DMZ DNAT IPv4 target (e.g. `192.168.1.2` for a downstream router),
    /// matching `Coexist` DMZ parity. Ignored when `ippt` is enabled.
    #[serde(default)]
    pub dmz_ip: Option<String>,
}

impl Default for DataplaneConfig {
    fn default() -> Self {
        Self {
            mode: DataplaneMode::Coexist,
            iface: "rmnet_data0".into(),
            mux_id: 1,
            ep_type: wda::EP_TYPE_EMBEDDED,
            ep_iface_id: 1,
            profile_index: 1,
            ip_family: IpFamily::Ipv4v6,
            route_table: netlink::TABLE_MAIN,
            ippt: false,
            ippt_mac: None,
            ippt_dev_type: "eth0".into(),
            ippt_skip_nat: true,
            ippt_vlan: 0,
            manage_dns: true,
            ipv6_prefix_sharing: true,
            preserve_ipa_offload: true,
            kernel_tuning: KernelTuningProfile::Default,
            sfe_fastpath: false,
            flow_offload: false,
            dmz_ip: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QrtrTelemetry {
    pub available: bool,
    pub local_node: Option<u32>,
    pub modem_node: u32,
    pub ssr_count: u64,
    pub last_ssr_epoch: Option<u64>,
    pub services: Vec<ServiceEndpoint>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WdsFamilySnapshot {
    pub state: &'static str,
    pub handle: Option<u32>,
    pub pkt_status: Option<PktSrvcStatus>,
    pub runtime: Option<WdsRuntimeSettings>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpaOffloadTelemetry {
    pub hw_type: Option<String>,
    pub clk_rate_mhz: Option<u64>,
    pub clock_scaling_enabled: Option<bool>,
    pub nominal_mbps: Option<u64>,
    pub turbo_mbps: Option<u64>,
    pub napi_chain_enabled: Option<bool>,
    pub eth_offload_driver: Option<String>,
    pub eth_hwp_rx_packets: Option<u64>,
    pub eth_exp_rx_packets: Option<u64>,
    pub eth_hwp_tx_packets: Option<u64>,
    pub eth_exp_tx_packets: Option<u64>,
    pub eth_hardware_offload_pct: Option<f64>,
    /// Active hardware/fastpath mode: `"ipav5"`, `"sfe"`, or `"software"`.
    pub hw_offload_mode: String,
    pub ipa_eth_cons_ring_util: Option<u64>,
    pub ipa_eth_prod_ring_util: Option<u64>,
    pub ipa_ip4_rt_present: bool,
    pub ipa_ip4_nat_present: bool,
    /// Unified IPAv5.5 / fastpath state: `"ipa_active" | "ipa_dma_ready" | "sw_flowtable" | "sw_routed"`.
    #[serde(default)]
    pub ipa_state: String,
    #[serde(default)]
    pub ip4_rt_rules: u32,
    #[serde(default)]
    pub ip6_rt_rules: u32,
    #[serde(default)]
    pub active_clients: u32,
    /// Deduplicated hardware-offloaded tethering packets from `/sys/kernel/debug/ipa/hw_stats/tethering`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_stats_packets: Option<u64>,
    /// The vendor's offload program no longer reads commands; only a restart of the gateway helps.
    #[serde(default)]
    pub commands_unread: bool,
    /// Packets the processor handed to the modem (`hw_tx` in `/sys/kernel/debug/ipa/stats`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipa_hw_tx_packets: Option<u64>,
    /// IPA software fallback TX packet counter (`sw_tx`) from `/sys/kernel/debug/ipa/stats`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipa_sw_tx_packets: Option<u64>,
}

/// Shared `AF_QIPCRTR` QMI radio snapshot populated in both `Native` and `Coexist` modes
/// whenever the QRTR bus is available, ready for zero-AT telemetry synthesis and PHY capacity.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QrtrRadioSnapshot {
    pub updated_at_ms: u64,
    pub available: bool,
    pub registered: bool,
    pub rat: Option<String>,
    pub operating_mode: Option<String>,
    pub sim_present: Option<bool>,
    pub sim_state: Option<String>,
    pub rsrp_dbm: Option<i16>,
    pub rsrq_db: Option<i16>,
    pub sinr_db: Option<f32>,
    pub rssi_dbm: Option<i8>,
    pub pci: Option<u16>,
    pub arfcn: Option<u32>,
    pub band: Option<String>,
    pub bandwidth_raw: Option<u32>,
    pub tac: Option<u32>,
    pub cell_id: Option<u64>,
    pub tx_power_dbm: Option<f32>,
    pub lte_rsrp_dbm: Option<i16>,
    pub lte_rsrq_db: Option<i8>,
    pub lte_snr_db: Option<f32>,
    pub nr5g_rsrp_dbm: Option<i16>,
    pub nr5g_rsrq_db: Option<i16>,
    pub nr5g_snr_db: Option<f32>,
    pub endc_available: Option<bool>,
    pub restrict_dcnr: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rrc_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cqi: Option<u8>,
}

/// Build a `QrtrRadioSnapshot` from live QMI `DMS`/`UIM`/`NAS` responses.
pub(crate) fn build_qrtr_radio_snapshot(
    updated_at_ms: u64,
    available: bool,
    operating_mode: Option<&str>,
    uim: Option<&UimCardStatus>,
    nas_sys: Option<&SysInfoSnapshot>,
    nas_signal: Option<&SignalInfoSnapshot>,
    nas_bands: &[RfBandEntry],
) -> QrtrRadioSnapshot {
    let primary_slot = uim
        .and_then(|u| u.slots.iter().find(|s| s.card_state == "present").or_else(|| u.slots.first()));
    let sim_present = uim.map(|u| u.slots.iter().any(|s| s.card_state == "present"));
    let sim_state = primary_slot.map(|s| format!("{}/{}", s.card_state, s.app_state));

    let prefer_nr = nas_sys.is_some_and(|s| s.nr5g_ps_attached)
        || nas_signal.is_some_and(|s| s.nr5g_rsrp_dbm.is_some());
    let (rsrp_dbm, rsrq_db, sinr_db) = if let Some(sig) = nas_signal {
        if prefer_nr && sig.nr5g_rsrp_dbm.is_some() {
            (sig.nr5g_rsrp_dbm, sig.nr5g_rsrq_db, sig.nr5g_snr_db)
        } else {
            (
                sig.lte_rsrp_dbm.or(sig.nr5g_rsrp_dbm),
                sig.lte_rsrq_db.map(i16::from).or(sig.nr5g_rsrq_db),
                sig.lte_snr_db.or(sig.nr5g_snr_db),
            )
        }
    } else {
        (None, None, None)
    };

    // Prefer NR5G RF band entry (radio_if 0x0C) when NR is active, else first reported band.
    let primary_band = if prefer_nr {
        nas_bands.iter().find(|b| b.radio_if == 0x0C).or_else(|| nas_bands.first())
    } else {
        nas_bands.first()
    };
    let band_label = primary_band.map(|b| b.band_label());

    QrtrRadioSnapshot {
        updated_at_ms,
        available,
        registered: nas_sys.is_some_and(|s| s.registered),
        rat: nas_sys.map(|s| s.rat.to_string()),
        operating_mode: operating_mode.map(str::to_string),
        sim_present,
        sim_state,
        rsrp_dbm,
        rsrq_db,
        sinr_db,
        rssi_dbm: nas_signal.and_then(|s| s.lte_rssi_dbm),
        pci: None,
        arfcn: primary_band.map(|b| b.arfcn),
        band: band_label,
        bandwidth_raw: primary_band.and_then(|b| b.bandwidth_raw),
        tac: None,
        cell_id: None,
        tx_power_dbm: None,
        lte_rsrp_dbm: nas_signal.and_then(|s| s.lte_rsrp_dbm),
        lte_rsrq_db: nas_signal.and_then(|s| s.lte_rsrq_db),
        lte_snr_db: nas_signal.and_then(|s| s.lte_snr_db),
        nr5g_rsrp_dbm: nas_signal.and_then(|s| s.nr5g_rsrp_dbm),
        nr5g_rsrq_db: nas_signal.and_then(|s| s.nr5g_rsrq_db),
        nr5g_snr_db: nas_signal.and_then(|s| s.nr5g_snr_db),
        endc_available: nas_sys.and_then(|s| s.endc_available),
        restrict_dcnr: nas_sys.and_then(|s| s.restrict_dcnr),
        rrc_state: None,
        cqi: None,
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelTelemetry {
    pub tcp_congestion_control: String,
    pub tcp_available_congestion_control: Vec<String>,
    pub default_qdisc: String,
    pub rmem_max: Option<u64>,
    pub wmem_max: Option<u64>,
    pub tcp_rmem: String,
    pub tcp_wmem: String,
    pub netdev_max_backlog: Option<u64>,
    pub netdev_budget: Option<u64>,
    pub netdev_budget_usecs: Option<u64>,
    pub tcp_slow_start_after_idle: Option<u64>,
    pub tcp_mtu_probing: Option<u64>,
    pub tcp_notsent_lowat: Option<u64>,
    pub rps_sock_flow_entries: Option<u64>,
    pub tcp_fastopen: Option<u64>,
    pub conntrack_max: Option<u64>,
    pub conntrack_count: Option<u64>,
    pub conntrack_hashsize: Option<u64>,
    pub cpu_governor: Option<String>,
    pub cpu_cur_freq_mhz: Option<u64>,
    pub cpu_max_freq_mhz: Option<u64>,
    pub rps_maps: HashMap<String, String>,
    pub xps_maps: HashMap<String, String>,
    pub ipa_dev_present: bool,
    pub ipacm_running: bool,
    pub qcmap_running: bool,
    pub netmgrd_running: bool,
    pub ipa_offload: IpaOffloadTelemetry,
    pub active_tuning: KernelTuningProfile,
    pub tuning_warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DataplaneSnapshot {
    pub updated_at: u64,
    pub mode: DataplaneMode,
    pub supervisor_state: String,
    pub qrtr: QrtrTelemetry,
    pub device_rev: Option<String>,
    pub operating_mode: Option<String>,
    pub uim: Option<UimCardStatus>,
    pub nas_sys: Option<SysInfoSnapshot>,
    pub nas_signal: Option<SignalInfoSnapshot>,
    pub nas_bands: Vec<RfBandEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nas_rrc_state: Option<RrcStateSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nas_cqi: Option<CqiInfoSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nas_lte_cphy_ca: Option<LteCphyCaInfo>,
    pub wda_format: Option<WdaDataFormat>,
    pub wds_v4: WdsFamilySnapshot,
    pub wds_v6: WdsFamilySnapshot,
    pub profiles: Vec<WdsProfileSummary>,
    pub profiles_source: Option<String>,
    pub links: Vec<NetlinkLink>,
    pub addrs: Vec<NetlinkAddr>,
    pub routes: Vec<NetlinkRoute>,
    pub kernel: KernelTelemetry,
    pub applied_dns: Vec<String>,
    pub active_ippt_mac: Option<String>,
    pub ipa_ippt_active: bool,
    pub ipa_v6_sharing_prefix: Option<String>,
    pub ipa_cli_present: bool,
    pub sfe_loaded: bool,
    /// Active hardware/fastpath mode mirrored from IPA/SFE telemetry (`"ipav5"`, `"sfe"`, or `"software"`).
    pub hw_offload_mode: String,
    /// Measured Ethernet/IPA hardware offload percentage (`0.0..=100.0`).
    pub eth_hardware_offload_pct: Option<f64>,
    /// Shared `AF_QIPCRTR` QMI radio snapshot populated in both `Native` and `Coexist` modes.
    pub qrtr_radio: QrtrRadioSnapshot,
    pub indications_received: u64,
    pub reconnect_attempts: u64,
    pub netlink_updates: u64,
    pub last_indication: Option<String>,
    pub lan_ra: lan_ra::LanRaStatus,
    pub v4_usable: Option<bool>,
    pub v6_usable: Option<bool>,
    pub v4_probe_failures: u8,
    pub v6_probe_failures: u8,
    pub wds_tx_drops: Option<u32>,
    pub wds_rx_drops: Option<u32>,
    pub wds_tx_overflows: Option<u32>,
    pub wds_rx_overflows: Option<u32>,
    /// QMI indications lost to a full queue since start (each loss forces a re-poll).
    pub indications_dropped: u64,
    /// Kernel link/address/route events are being received (else: periodic dumps only).
    pub netlink_events_active: bool,
    /// Times an external change to the managed interface forced a netlink re-apply.
    pub netlink_drift_reapplies: u64,
    /// The software flowtable is installed for the native bearer.
    pub flow_offload_active: bool,
    pub warnings: Vec<String>,
}

/// Backoff sequence `{1, 3, 10, 20, 40, 60}` seconds used in `Native` mode after a FAILED
/// attempt (a clean drop reconnects in the same pass without consulting it). The first
/// retry is short so a transient reject costs about a second, never zero: back-to-back
/// PDN requests invite network-side throttling. The tail stays at the old 60 s cap.
#[derive(Debug, Clone)]
pub struct ReconnectBackoff {
    step: usize,
}

impl ReconnectBackoff {
    pub const SCHEDULE_SECS: [u64; 6] = [1, 3, 10, 20, 40, 60];

    pub fn new() -> Self {
        Self { step: 0 }
    }

    pub fn next_delay(&mut self) -> Duration {
        let secs = Self::SCHEDULE_SECS[self.step.min(Self::SCHEDULE_SECS.len() - 1)];
        if self.step + 1 < Self::SCHEDULE_SECS.len() {
            self.step += 1;
        }
        Duration::from_secs(secs)
    }

    pub fn reset(&mut self) {
        self.step = 0;
    }

    #[cfg(test)]
    pub fn current_step(&self) -> usize {
        self.step
    }
}

/// Serializes `dataplane.json` + `network.json` + `firewall_nft` config publication
/// across `post_config` and `sync_ippt_to_dataplane_and_firewall`.
pub(crate) static CONFIG_PUBLISH_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Monotonically incremented SIM epoch shared across supervisor, telemetry, and reconnect queue.
static ACTIVE_SIM_EPOCH: AtomicU64 = AtomicU64::new(1);

pub(crate) fn note_sim_epoch_change(marker: u64) {
    let next = marker.max(1);
    let prev = ACTIVE_SIM_EPOCH.load(Ordering::Acquire);
    if prev != next {
        ACTIVE_SIM_EPOCH.store(next, Ordering::Release);
        let h = hub();
        let cfg = h.config.try_read().ok().map(|c| c.clone());
        let mut q = h.reconnect_queue.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref c) = cfg {
            q.sync_context(next, c);
        } else {
            q.sim_epoch = next;
            q.context_seq = q.context_seq.saturating_add(1);
            q.retire_queued();
        }
    }
}

pub(crate) fn current_sim_epoch() -> u64 {
    ACTIVE_SIM_EPOCH.load(Ordering::Acquire)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ReconnectFamilies {
    pub v4: bool,
    pub v6: bool,
}

impl ReconnectFamilies {
    pub(crate) fn parse(s: &str) -> Self {
        match s {
            "ipv4" => Self { v4: true, v6: false },
            "ipv6" => Self { v4: false, v6: true },
            "all" => Self { v4: true, v6: true },
            _ => Self::default(),
        }
    }

    pub(crate) fn union_with(&mut self, other: Self) {
        self.v4 |= other.v4;
        self.v6 |= other.v6;
    }

    pub(crate) fn as_str(self) -> &'static str {
        match (self.v4, self.v6) {
            (true, true) => "all",
            (true, false) => "ipv4",
            (false, true) => "ipv6",
            (false, false) => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconnectProgress {
    Queued,
    Running,
    Completed,
    Retired,
    StopUnconfirmed,
}

/// All bearer & link-shaping fields whose change retires queued reconnect work
/// (including `A-B-A` reversals). `manage_dns` alone is intentionally excluded.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct BearerContextSig {
    pub mode: DataplaneMode,
    pub iface: String,
    pub mux_id: u8,
    pub ep_type: u32,
    pub ep_iface_id: u32,
    pub profile_index: u8,
    pub ip_family: IpFamily,
    pub route_table: u32,
    pub ippt: bool,
    pub ippt_mac: Option<String>,
    pub ippt_dev_type: String,
    pub ippt_skip_nat: bool,
    pub ippt_vlan: u16,
    pub ipv6_prefix_sharing: bool,
    pub flow_offload: bool,
    pub preserve_ipa_offload: bool,
    pub dmz_ip: Option<String>,
}

impl From<&DataplaneConfig> for BearerContextSig {
    fn from(c: &DataplaneConfig) -> Self {
        Self {
            mode: c.mode,
            iface: c.iface.clone(),
            mux_id: c.mux_id,
            ep_type: c.ep_type,
            ep_iface_id: c.ep_iface_id,
            profile_index: c.profile_index,
            ip_family: c.ip_family,
            route_table: c.route_table,
            ippt: c.ippt,
            ippt_mac: c.ippt_mac.clone(),
            ippt_dev_type: c.ippt_dev_type.clone(),
            ippt_skip_nat: c.ippt_skip_nat,
            ippt_vlan: c.ippt_vlan,
            ipv6_prefix_sharing: c.ipv6_prefix_sharing,
            flow_offload: c.flow_offload,
            preserve_ipa_offload: c.flow_offload && c.preserve_ipa_offload,
            dmz_ip: c.dmz_ip.clone(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct ReconnectBatch {
    pub batch_id: u64,
    pub families: ReconnectFamilies,
    pub supervisor_id: u64,
    pub sim_epoch: u64,
    pub context_seq: u64,
    pub tx: tokio::sync::watch::Sender<ReconnectProgress>,
}

#[derive(Debug)]
pub(crate) struct ReconnectQueue {
    pub next_batch_id: u64,
    pub supervisor_id: u64,
    pub sim_epoch: u64,
    pub context_seq: u64,
    pub last_ctx: BearerContextSig,
    pub queued: Option<ReconnectBatch>,
    pub running: Option<ReconnectBatch>,
}

impl Default for ReconnectQueue {
    fn default() -> Self {
        Self::for_config(&DataplaneConfig::default())
    }
}

impl ReconnectQueue {
    pub(crate) fn for_config(cfg: &DataplaneConfig) -> Self {
        Self {
            next_batch_id: 1,
            supervisor_id: 1,
            sim_epoch: current_sim_epoch(),
            context_seq: 1,
            last_ctx: BearerContextSig::from(cfg),
            queued: None,
            running: None,
        }
    }

    pub(crate) fn retire_queued(&mut self) {
        if let Some(old) = self.queued.take() {
            let _ = old.tx.send(ReconnectProgress::Retired);
        }
    }

    pub(crate) fn set_supervisor_id(&mut self, id: u64) {
        if self.supervisor_id != id {
            self.supervisor_id = id;
            self.context_seq = self.context_seq.saturating_add(1);
            self.retire_queued();
            if let Some(run) = self.running.take() {
                let _ = run.tx.send(ReconnectProgress::Retired);
            }
        }
    }

    pub(crate) fn sync_context(&mut self, sim_epoch: u64, cfg: &DataplaneConfig) {
        let next_ctx = BearerContextSig::from(cfg);
        if self.sim_epoch != sim_epoch || self.last_ctx != next_ctx {
            self.sim_epoch = sim_epoch;
            self.last_ctx = next_ctx;
            self.context_seq = self.context_seq.saturating_add(1);
            self.retire_queued();
        }
    }

    pub(crate) fn enqueue(
        &mut self,
        fam: ReconnectFamilies,
        sim_epoch: u64,
        cfg: &DataplaneConfig,
    ) -> tokio::sync::watch::Receiver<ReconnectProgress> {
        self.sync_context(sim_epoch, cfg);
        if let Some(q) = self.queued.as_mut()
            && q.supervisor_id == self.supervisor_id
            && q.sim_epoch == self.sim_epoch
            && q.context_seq == self.context_seq
        {
            q.families.union_with(fam);
            return q.tx.subscribe();
        }
        self.retire_queued();
        let batch_id = self.next_batch_id;
        self.next_batch_id = self.next_batch_id.saturating_add(1).max(1);
        let (tx, rx) = tokio::sync::watch::channel(ReconnectProgress::Queued);
        self.queued = Some(ReconnectBatch {
            batch_id,
            families: fam,
            supervisor_id: self.supervisor_id,
            sim_epoch: self.sim_epoch,
            context_seq: self.context_seq,
            tx,
        });
        rx
    }

    pub(crate) fn take_next_for_run(
        &mut self,
        supervisor_id: u64,
        sim_epoch: u64,
        cfg: &DataplaneConfig,
    ) -> Option<(u64, ReconnectFamilies)> {
        self.sync_context(sim_epoch, cfg);
        let q = self.queued.take()?;
        if q.supervisor_id != supervisor_id
            || q.sim_epoch != sim_epoch
            || q.context_seq != self.context_seq
        {
            let _ = q.tx.send(ReconnectProgress::Retired);
            return None;
        }
        let _ = q.tx.send(ReconnectProgress::Running);
        let out = (q.batch_id, q.families);
        self.running = Some(q);
        Some(out)
    }

    pub(crate) fn finish_running(
        &mut self,
        batch_id: u64,
        supervisor_id: u64,
        sim_epoch: u64,
        outcome: ReconnectProgress,
    ) {
        let Some(run) = self.running.as_ref() else {
            return;
        };
        if run.batch_id != batch_id {
            return;
        }
        let run = self.running.take().unwrap();
        if run.supervisor_id == supervisor_id && run.sim_epoch == sim_epoch {
            let _ = run.tx.send(outcome);
        } else {
            let _ = run.tx.send(ReconnectProgress::Retired);
        }
    }
}

struct DataplaneHub {
    pub(super) config: RwLock<DataplaneConfig>,
    /// Shared, not copied: readers take the `Arc`, writers replace it or go
    /// through `Arc::make_mut`.
    pub(super) snapshot: RwLock<Arc<DataplaneSnapshot>>,
    pub(super) wake: Notify,
    pub(super) tuning_warnings: Mutex<Vec<String>>,
    pub(super) reconnect_queue: Mutex<ReconnectQueue>,
    pub(super) supervisor_gen: AtomicU64,
    pub(super) shutdown_requested: AtomicBool,
    pub(super) supervisor_running: AtomicBool,
    pub(super) done_notify: Notify,
}

type EthtoolGroFeatures = (Option<bool>, Option<bool>);

/// Persistent Native-mode handoff & pre-tuning sysctl baseline saved to
/// `/var/run/cellcore-native-state.json` so stop, crash-restart, or `opkg remove`
/// (`dataplane-restore`) can cleanly restore `netmgrd`/QCMAP, `mwan3`, DNS,
/// firewall rules, and original pre-tuning sysctls.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct PersistedNativeState {
    pub native_active: bool,
    pub vendor_daemons_stopped: bool,
    pub mwan3_stopped: bool,
    pub iface: Option<String>,
    pub route_table: Option<u32>,
    pub created_rmnet_iface: Option<String>,
    pub saved_resolv: Option<SavedResolvSnapshot>,
    pub ippt_dnsmasq_active: bool,
    pub ipa_ippt_active: bool,
    pub ipa_ippt_dev_type: Option<String>,
    pub ipa_ippt_vlan: u16,
    pub ipa_v6_sharing_active: bool,
    /// Shared and set up like this when the daemon stopped: the next one does not do it again.
    pub ipa_v6_sharing_prefix: Option<String>,
    pub ippt_armed: Option<ippt_offload::Armed>,
    /// Original sysctl values captured strictly BEFORE applying high-throughput tuning.
    pub baseline_sysctls: Vec<(String, String)>,
    pub baseline_irq_affinities: HashMap<String, String>,
    pub baseline_ethtool_features: HashMap<String, EthtoolGroFeatures>,
    /// Preserved across hitless restarts so WAN session uptime and live kernel state survive upgrades.
    pub connected_since_epoch: Option<u64>,
    pub last_v4_ip: Option<String>,
    pub last_v6_ip: Option<String>,
    /// What the running session was started with (`bearer_id`); a held session
    /// is only taken over by a daemon that would start the same one.
    pub bearer_id: Option<String>,
}

/// Created by `prerm` on package removal (`opkg remove`) so `cellcored` tears down
/// native mode and restores vendor QCMAP/netmgrd on exit instead of a hitless handoff.
pub(super) const HITLESS_TEARDOWN_MARKER: &str = "/tmp/cellcore/teardown-on-stop";
static IMMEDIATE_LIVENESS_PROBE: AtomicBool = AtomicBool::new(false);

static HUB: OnceLock<Arc<DataplaneHub>> = OnceLock::new();
static NATIVE_STATE_LOCK: Mutex<()> = Mutex::new(());
static LAST_WRITTEN_NATIVE_STATE: Mutex<Option<(String, PersistedNativeState)>> = Mutex::new(None);
static BASELINE_SYSCTLS: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();
static BASELINE_IRQ_AFFINITIES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static BASELINE_ETHTOOL_FEATURES: OnceLock<Mutex<HashMap<String, EthtoolGroFeatures>>> =
    OnceLock::new();
/// Monotonic milliseconds (`crate::state::mono_ms()`) when the native bearer connected (`0` = disconnected).
static NATIVE_CONNECTED_SINCE: AtomicU64 = AtomicU64::new(0);
/// Session time from before this process, when it took over a held session.
/// Kept apart because `mono_ms()` starts at zero in every process.
static NATIVE_UPTIME_CARRIED_MS: AtomicU64 = AtomicU64::new(0);
/// `mono_ms()` of the supervisor's last kernel telemetry collection (0 = never).
static KERNEL_TELEMETRY_AT_MS: AtomicU64 = AtomicU64::new(0);
/// `mono_ms()` of the last dataplane status request (0 = never).
static STATUS_REQUEST_AT_MS: AtomicU64 = AtomicU64::new(0);

/// A status request, WebSocket client or metrics scrape this recent means
/// someone is looking at what the supervisor collects for display.
const DATAPLANE_WATCH_WINDOW_MS: u64 = 5 * 60 * 1000;
/// Unwatched, the display-only collections run on every Nth supervisor pass
/// (about once a minute) instead of on every pass.
const IDLE_COLLECT_EVERY: u64 = 4;
/// Native mode looks for late-started vendor connection managers on every
/// pass for this many passes (about two minutes: they start late in boot),
/// then on every `IDLE_COLLECT_EVERY`th.
const NATIVE_PROC_SCAN_EAGER_TICKS: u64 = 8;

fn dataplane_watched(state: &AppState) -> bool {
    let last_status = STATUS_REQUEST_AT_MS.load(Ordering::Relaxed);
    state.ws_tx.receiver_count() > 0
        || (last_status != 0
            && crate::state::mono_ms().saturating_sub(last_status) < DATAPLANE_WATCH_WINDOW_MS)
}

/// Whether this pass walks `/proc` for the vendor daemons in native mode.
pub(crate) fn native_proc_scan_due(native_tick: u64, have_cached: bool) -> bool {
    !have_cached
        || native_tick <= NATIVE_PROC_SCAN_EAGER_TICKS
        || native_tick % IDLE_COLLECT_EVERY == 1
}

/// Whether this pass re-reads the kernel tuning/offload telemetry (about 50
/// sysfs and procfs files). Nothing acts on it: it is shown on the dataplane
/// page, so an unwatched daemon refreshes it once a minute.
pub(crate) fn kernel_telemetry_due(loop_tick: u64, watched: bool, have_previous: bool) -> bool {
    watched || !have_previous || loop_tick % IDLE_COLLECT_EVERY == 1
}
static NATIVE_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Passthrough is on: the carrier's IPv4 address belongs to the device behind the gateway.
static PASSTHROUGH: AtomicBool = AtomicBool::new(false);
static NATIVE_WDS_V4_CONNECTED: evidence::Connection = evidence::Connection::new(cellcore_model::Family::V4);
static NATIVE_WDS_V6_CONNECTED: evidence::Connection = evidence::Connection::new(cellcore_model::Family::V6);
/// Per-family active data-plane usability: `0 = unknown`, `1 = down`, `2 = usable`.
static WDS_V4_USABLE: AtomicU8 = AtomicU8::new(0);
static WDS_V6_USABLE: AtomicU8 = AtomicU8::new(0);
static FORCE_FW_HEAL: AtomicBool = AtomicBool::new(false);
static SFE_LOADED_BY_US: AtomicBool = AtomicBool::new(false);
static HW_OFFLOAD_ACTIVE: AtomicBool = AtomicBool::new(false);
static LEGACY_NFT_CLEANUP_PENDING: AtomicBool = AtomicBool::new(true);

/// Cheap zero-clone check used by the network/vitals loop to see whether hardware
/// or fastpath offload is active without cloning the full `DataplaneSnapshot`.
pub fn is_hw_offload_active() -> bool {
    HW_OFFLOAD_ACTIVE.load(Ordering::Acquire)
}

pub(crate) fn set_hw_offload_active(active: bool) {
    HW_OFFLOAD_ACTIVE.store(active, Ordering::Release);
}

/// Schedule one-shot legacy nft table & ALG helper cleanup after daemon firewall apply.
pub(crate) fn request_legacy_nft_cleanup() {
    LEGACY_NFT_CLEANUP_PENDING.store(true, Ordering::Release);
}

pub(crate) fn take_legacy_nft_cleanup_pending() -> bool {
    LEGACY_NFT_CLEANUP_PENDING.swap(false, Ordering::AcqRel)
}

fn load_persisted_native_state_locked() -> Option<PersistedNativeState> {
    let p = crate::paths::p(NATIVE_STATE_PATH);
    let raw = fs::read_to_string(&p).ok()?;
    serde_json::from_str::<PersistedNativeState>(&raw).ok()
}

fn save_persisted_native_state_locked(st: &PersistedNativeState) -> Result<(), String> {
    let p = crate::paths::p(NATIVE_STATE_PATH);
    {
        let last = LAST_WRITTEN_NATIVE_STATE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((ref last_p, ref last_st)) = *last
            && last_p == &p
            && last_st == st
            && Path::new(&p).exists()
        {
            return Ok(());
        }
    }
    save_json_compact_tmpfs(&p, st, 0o600)?;
    *LAST_WRITTEN_NATIVE_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some((p, st.clone()));
    Ok(())
}

fn clear_persisted_native_state_locked() {
    let p = crate::paths::p(NATIVE_STATE_PATH);
    let _ = fs::remove_file(&p);
    let mut last = LAST_WRITTEN_NATIVE_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if last.as_ref().is_some_and(|(lp, _)| lp == &p) {
        *last = None;
    }
}

pub fn load_persisted_native_state() -> Option<PersistedNativeState> {
    let _guard = NATIVE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    load_persisted_native_state_locked()
}

#[cfg(test)]
pub fn save_persisted_native_state(st: &PersistedNativeState) -> Result<(), String> {
    let _guard = NATIVE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    save_persisted_native_state_locked(st)
}

pub fn clear_persisted_native_state() {
    let _guard = NATIVE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_persisted_native_state_locked();
}

/// True when at least one native QMI WDS family (IPv4 or IPv6) is currently connected.
pub fn is_wds_connected() -> bool {
    NATIVE_WDS_V4_CONNECTED.load(Ordering::Acquire)
        || NATIVE_WDS_V6_CONNECTED.load(Ordering::Acquire)
}

/// The gateway has no carrier IPv4 address of its own, so nothing it sends itself over IPv4 is
/// answered. Its own checks and tests have to go over IPv6.
pub fn passthrough() -> bool {
    PASSTHROUGH.load(Ordering::Acquire)
}

pub fn is_wds_v4_connected() -> bool {
    NATIVE_WDS_V4_CONNECTED.load(Ordering::Acquire)
}

pub fn is_wds_v6_connected() -> bool {
    NATIVE_WDS_V6_CONNECTED.load(Ordering::Acquire)
}

/// Latest active data-plane IPv4 liveness probe state (`None` = unknown, `Some(false)` = down, `Some(true)` = usable).
pub fn wds_v4_usable() -> Option<bool> {
    match WDS_V4_USABLE.load(Ordering::Acquire) {
        2 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

/// Latest active data-plane IPv6 liveness probe state (`None` = unknown, `Some(false)` = down, `Some(true)` = usable).
pub fn wds_v6_usable() -> Option<bool> {
    match WDS_V6_USABLE.load(Ordering::Acquire) {
        2 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

fn set_wds_family_usable(is_v6: bool, val: Option<bool>) {
    let code = match val {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    if is_v6 {
        WDS_V6_USABLE.store(code, Ordering::Release);
    } else {
        WDS_V4_USABLE.store(code, Ordering::Release);
    }
}

/// Read-only cached snapshot for diagnostics & health endpoints (no QMI/AT/sysfs I/O).
pub async fn current_snapshot() -> Arc<DataplaneSnapshot> {
    Arc::clone(&*hub().snapshot.read().await)
}

/// Read-only cached `AF_QIPCRTR` QMI radio snapshot (no QMI/AT/sysfs I/O).
#[allow(dead_code)]
pub async fn current_qrtr_radio_snapshot() -> QrtrRadioSnapshot {
    hub().snapshot.read().await.qrtr_radio.clone()
}

/// Immediately wake the native supervisor to re-assert native fw4/nft/iptables rules
/// (e.g. right after an external or hardening `fw4 reload`).
pub fn request_native_firewall_heal() {
    FORCE_FW_HEAL.store(true, Ordering::Release);
    if let Some(h) = HUB.get() {
        h.wake.notify_one();
    }
}

/// Immediately wake the QMI supervisor loop on an idle <-> active cellular WAN
/// traffic edge so `0x005A` (`in_traffic`), `0x00D2` (`rrc_state`), and `0x0133`
/// (`cqi_info`) refresh without waiting for the 15 s idle timer.
pub fn notify_radio_poll() {
    if let Some(h) = HUB.get() {
        h.wake.notify_one();
    }
}

/// Request an immediate active liveness probe (e.g. when a backup router signals
/// failover `role active` over HTTPS) so a dead standby session is caught in seconds.
pub fn trigger_immediate_liveness_probe() {
    IMMEDIATE_LIVENESS_PROBE.store(true, Ordering::Release);
    if let Some(h) = HUB.get() {
        h.wake.notify_one();
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn set_native_wds_state_for_test(native_mode: bool, v4: bool, v6: bool) {
    NATIVE_MODE_ACTIVE.store(native_mode, Ordering::Release);
    NATIVE_WDS_V4_CONNECTED.store(v4, Ordering::Release);
    NATIVE_WDS_V6_CONNECTED.store(v6, Ordering::Release);
}


/// True while `DataplaneMode::Native` is active (or stopping QCMAP/netmgrd), so `at_fwd`
/// commands backed by QCMAP (`AT+QMAP`, `+QMAPWAC`, `+QDMZ`, `+QIP6CFG`) are never written
/// to `/dev/smd11` where `atfwd-daemon` would wedge waiting for the stopped daemon.
pub fn is_native_mode() -> bool {
    NATIVE_MODE_ACTIVE.load(Ordering::Relaxed)
}

/// The data session CellCore runs itself on this interface.
pub struct NativeSession {
    pub uptime_secs: u64,
    pub dns: Vec<String>,
}

pub async fn native_session_on(iface: &str) -> Option<NativeSession> {
    let uptime_secs = native_wan_uptime_secs()?;
    if hub().config.read().await.iface != iface {
        return None;
    }
    let snap = current_snapshot().await;
    Some(NativeSession { uptime_secs, dns: ipv6::collect_runtime_dns(snap.wds_v4.runtime.as_ref(), snap.wds_v6.runtime.as_ref()) })
}

/// Monotonic seconds since the native cellular bearer became connected (`None` when not connected in native mode).
pub fn native_wan_uptime_secs() -> Option<u64> {
    let since_ms = NATIVE_CONNECTED_SINCE.load(Ordering::Relaxed);
    let carried_ms = NATIVE_UPTIME_CARRIED_MS.load(Ordering::Relaxed);
    (since_ms > 0)
        .then(|| (crate::state::mono_ms().saturating_sub(since_ms).saturating_add(carried_ms) / 1000).max(1))
}

#[derive(Debug, Clone, Default)]
pub struct NativeBearerOverlay {
    pub iface: String,
    pub profile_index: u8,
    pub connected: bool,
    pub ipv4: Option<String>,
    pub ipv4_gateway: Option<String>,
    pub ipv4_dns1: Option<String>,
    pub ipv4_dns2: Option<String>,
    pub ipv6: Option<String>,
    pub ipv6_gateway: Option<String>,
    pub ipv6_dns1: Option<String>,
    pub ipv6_dns2: Option<String>,
    pub ipv6_prefix_length: Option<u8>,
}

/// Live QMI WDS bearer settings in `Native` mode for merging into `modem.bearers`
/// (ensures 464XLAT CLAT `192.0.0.2` and live IPv6/DNS appear cleanly in Addressing).
pub async fn native_bearer_overlay() -> Option<NativeBearerOverlay> {
    let h = hub();
    let cfg = h.config.read().await.clone();
    if !native_is_driven(cfg.mode == DataplaneMode::Native, h.supervisor_running.load(Ordering::Acquire)) {
        // Not native, or native only on paper (safe mode): the bearers the
        // modem reports are the real ones.
        return None;
    }
    let snap = h.snapshot.read().await;
    let r4 = snap.wds_v4.runtime.as_ref();
    let r6 = snap.wds_v6.runtime.as_ref();
    let connected = snap.wds_v4.state == "connected"
        || snap.wds_v6.state == "connected"
        || snap.supervisor_state == "native-connected";
    Some(NativeBearerOverlay {
        iface: cfg.iface,
        profile_index: cfg.profile_index,
        connected,
        ipv4: r4.and_then(|r| r.ipv4_addr.clone()),
        ipv4_gateway: r4.and_then(|r| r.ipv4_gateway.clone()),
        ipv4_dns1: r4.and_then(|r| r.ipv4_dns1.clone()),
        ipv4_dns2: r4.and_then(|r| r.ipv4_dns2.clone()),
        ipv6: r6.and_then(|r| r.ipv6_addr.clone()),
        ipv6_gateway: r6.and_then(|r| r.ipv6_gateway.clone()),
        ipv6_dns1: r6.and_then(|r| r.ipv6_dns1.clone()),
        ipv6_dns2: r6.and_then(|r| r.ipv6_dns2.clone()),
        ipv6_prefix_length: r6.and_then(|r| r.ipv6_prefix_len),
    })
}

/// Queue a full native bearer reconnect if `Native` mode is active.
///
/// `false` when nothing will act on the request: the configuration is not
/// native, or no supervisor is running (safe mode, shutdown). The caller
/// then takes the vendor path (`ubus call network.interface.wan up`).
pub async fn trigger_native_reconnect_if_active() -> bool {
    trigger_native_reconnect_on(&hub()).await
}

/// The list of modem data profiles is read again at the next look.
static PROFILES_STALE: AtomicBool = AtomicBool::new(false);

/// The APN of modem profile 1 was written: a running session only takes it when it starts again.
/// Says so when it does not concern the session at all.
pub async fn apn_changed() -> Option<String> {
    PROFILES_STALE.store(true, Ordering::Release);
    let h = hub();
    let index = h.config.read().await.profile_index;
    if is_native_mode() && index != 1 {
        h.wake.notify_one();
        return Some(format!(
            "The APN was written to modem profile 1, but the data session uses profile {index} (Data connection)."
        ));
    }
    trigger_native_reconnect_if_active().await;
    None
}

async fn trigger_native_reconnect_on(h: &DataplaneHub) -> bool {
    enqueue_native_reconnect_on(h, ReconnectFamilies { v4: true, v6: true })
        .await
        .is_some()
}

pub(crate) async fn enqueue_native_reconnect_with_progress(
    fam: ReconnectFamilies,
) -> Option<tokio::sync::watch::Receiver<ReconnectProgress>> {
    enqueue_native_reconnect_on(&hub(), fam).await
}

async fn enqueue_native_reconnect_on(
    h: &DataplaneHub,
    fam: ReconnectFamilies,
) -> Option<tokio::sync::watch::Receiver<ReconnectProgress>> {
    let cfg = h.config.read().await.clone();
    let native = cfg.mode == DataplaneMode::Native;
    if !native_is_driven(native, h.supervisor_running.load(Ordering::Acquire)) {
        return None;
    }
    let rx = {
        let mut q = h.reconnect_queue.lock().unwrap_or_else(|e| e.into_inner());
        q.enqueue(fam, current_sim_epoch(), &cfg)
    };
    h.wake.notify_one();
    Some(rx)
}

pub(crate) fn update_reconnect_context_for_config(cfg: &DataplaneConfig) {
    let h = hub();
    h.reconnect_queue
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sync_context(current_sim_epoch(), cfg);
}

/// The native data plane exists only while its supervisor runs. A native
/// *configuration* with no supervisor (safe mode hands the data path back to
/// the vendor connection manager) must not be treated as native by WAN
/// status, recovery or reconnect.
fn native_is_driven(config_native: bool, supervisor_running: bool) -> bool {
    config_native && supervisor_running
}

/// What [`NATIVE_MODE_ACTIVE`] starts as when the hub is first touched
/// (which may be a status read, long before or entirely without
/// [`start`]): never native in safe mode.
fn native_flag_at_init(config_native: bool, safe_mode: bool) -> bool {
    config_native && !safe_mode
}

/// A configuration change to `Native` takes effect through the supervisor;
/// with none running it is only stored, for the next normal start.
fn mark_native_configured(h: &DataplaneHub) {
    if h.supervisor_running.load(Ordering::Acquire) {
        NATIVE_MODE_ACTIVE.store(true, Ordering::Relaxed);
    }
}

fn new_hub(cfg: DataplaneConfig) -> DataplaneHub {
    let snap = DataplaneSnapshot {
        mode: cfg.mode,
        supervisor_state: if crate::safemode::active() { "safe-mode".into() } else { "initializing".into() },
        ..Default::default()
    };
    let reconnect_queue = Mutex::new(ReconnectQueue::for_config(&cfg));
    DataplaneHub {
        config: RwLock::new(cfg),
        snapshot: RwLock::new(Arc::new(snap)),
        wake: Notify::new(),
        tuning_warnings: Mutex::new(Vec::new()),
        reconnect_queue,
        supervisor_gen: AtomicU64::new(0),
        shutdown_requested: AtomicBool::new(false),
        supervisor_running: AtomicBool::new(false),
        done_notify: Notify::new(),
    }
}

#[cfg(test)]
pub(super) static HUB_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn hub() -> Arc<DataplaneHub> {
    HUB.get_or_init(|| {
        let cfg = load_config();
        NATIVE_MODE_ACTIVE.store(
            native_flag_at_init(cfg.mode == DataplaneMode::Native, crate::safemode::active()),
            Ordering::Relaxed,
        );
        Arc::new(new_hub(cfg))
    })
    .clone()
}

pub fn load_config() -> DataplaneConfig {
    crate::state::load_json_or_default(DATAPLANE_CONFIG_PATH)
}

pub fn save_config(cfg: &DataplaneConfig) -> Result<(), String> {
    let p = crate::paths::p(DATAPLANE_CONFIG_PATH);
    save_json_atomic(&p, cfg, 0o600)
}

pub fn start(state: &AppState) {
    let h = hub();
    let cfg = load_config();
    NATIVE_MODE_ACTIVE.store(cfg.mode == DataplaneMode::Native, Ordering::Relaxed);
    let st = state.clone();
    tokio::spawn(async move {
        if cfg.kernel_tuning == KernelTuningProfile::HighThroughput {
            let iface = cfg.iface.clone();
            let warns = tokio::task::spawn_blocking(move || {
                apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some(&iface))
            })
            .await
            .unwrap_or_default();
            *h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()) = warns;
        }
        if cfg.sfe_fastpath {
            let _ = reconcile_sfe_fastpath_with_guard(
                true,
                false,
                cfg.preserve_ipa_offload,
                cfg.ippt,
            )
            .await;
        }
        tokio::spawn(lan_ra::run_task(st.clone()));
        supervisor_loop(st, h).await;
    });
}


#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct DataplaneMetricsView {
    pub mode: &'static str,
    pub wds_v4_connected: bool,
    pub wds_v6_connected: bool,
    pub wds_v4_usable: Option<bool>,
    pub wds_v6_usable: Option<bool>,
    pub wds_tx_drops: Option<u32>,
    pub wds_rx_drops: Option<u32>,
    pub wds_tx_overflows: Option<u32>,
    pub wds_rx_overflows: Option<u32>,
    pub ipa_clk_mhz: Option<u64>,
    pub ipa_hardware_offload_pct: Option<u8>,
    pub qrtr_ssr_total: u64,
    pub tuning_warnings: usize,
    pub indications_total: u64,
    pub netlink_updates_total: u64,
    pub sfe_loaded: bool,
    pub reconnect_attempts_total: u64,
    pub ioss_hwp_rx: Option<u64>,
    pub ioss_hwp_tx: Option<u64>,
    pub ioss_exp_rx: Option<u64>,
    pub ioss_exp_tx: Option<u64>,
}

pub async fn metrics_view() -> DataplaneMetricsView {
    let h = hub();
    let mode = h.config.read().await.mode.as_str();
    let snap = h.snapshot.read().await;
    let tuning_warnings = h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()).len();
    DataplaneMetricsView {
        mode,
        wds_v4_connected: snap.wds_v4.state == "connected",
        wds_v6_connected: snap.wds_v6.state == "connected",
        wds_v4_usable: snap.v4_usable,
        wds_v6_usable: snap.v6_usable,
        wds_tx_drops: snap.wds_tx_drops,
        wds_rx_drops: snap.wds_rx_drops,
        wds_tx_overflows: snap.wds_tx_overflows,
        wds_rx_overflows: snap.wds_rx_overflows,
        ipa_clk_mhz: snap.kernel.ipa_offload.clk_rate_mhz,
        ipa_hardware_offload_pct: snap
            .kernel
            .ipa_offload
            .eth_hardware_offload_pct
            .map(|v| v.round().clamp(0.0, 100.0) as u8),
        qrtr_ssr_total: snap.qrtr.ssr_count,
        tuning_warnings,
        indications_total: snap.indications_received,
        netlink_updates_total: snap.netlink_updates,
        sfe_loaded: snap.sfe_loaded,
        reconnect_attempts_total: snap.reconnect_attempts,
        ioss_hwp_rx: snap.kernel.ipa_offload.eth_hwp_rx_packets,
        ioss_hwp_tx: snap.kernel.ipa_offload.eth_hwp_tx_packets,
        ioss_exp_rx: snap.kernel.ipa_offload.eth_exp_rx_packets,
        ioss_exp_tx: snap.kernel.ipa_offload.eth_exp_tx_packets,
    }
}


/// Restore vendor CM daemons (`netmgrd`/QCMAP), `mwan3`, DNS, firewall rules,
/// and original pre-tuning sysctls from `/var/run/cellcore-native-state.json`.
/// Safe to invoke on clean shutdown, crash recovery, or `opkg remove` (`postrm`).
pub async fn restore_from_persisted_state() -> Result<Vec<String>, String> {
    let mut actions = Vec::new();
    if lan_ra::restore_odhcpd().await {
        actions.push("Restored odhcpd".into());
    }
    let Some(st) = load_persisted_native_state() else {
        return Ok(actions);
    };
    let mut warnings = Vec::new();

    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
    set_wds_family_usable(false, None);
    set_wds_family_usable(true, None);
    NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);

    if st.native_active {
        cleanup_orphaned_native_firewall_rules(&mut warnings, true).await;
        actions.push("Cleaned native nft/iptables/ip6tables rules".into());

        if let Some(ref iface) = st.iface {
            if st.ipa_ippt_active {
                let dt = st.ipa_ippt_dev_type.as_deref().unwrap_or("eth0");
                let args = build_ipa_ippass_disable_args(dt, st.ipa_ippt_vlan, iface);
                let _ = run_ipa_cli(&args).await;
                actions.push(format!("Disabled IPA IPPT on {iface}"));
            }
            if st.ipa_v6_sharing_active {
                let args = build_ipa_v6_sharing_disable_args(iface);
                let _ = run_ipa_cli(&args).await;
                actions.push(format!("Disabled IPA IPv6 prefix sharing on {iface}"));
            }
            let tbl = st.route_table.unwrap_or(netlink::TABLE_MAIN);
            flush_rmnet_stale_state(iface.clone(), tbl).await;
            actions.push(format!("Flushed stale rmnet state on {iface}"));
        }

        if (st.ippt_dnsmasq_active || Path::new(&crate::paths::p(IPPT_DNSMASQ_CONF_PATH)).exists())
            && remove_ippt_dnsmasq_conf().await.unwrap_or(false)
        {
            actions.push("Removed IPPT dnsmasq override".into());
        }

        let mut saved_resolv = st.saved_resolv.clone();
        if saved_resolv.is_some() {
            let _ = restore_native_dns(&mut saved_resolv).await;
            actions.push("Restored pre-native resolv.conf files".into());
        }

        if let Some(created_iface) = st.created_rmnet_iface.clone() {
            let del = created_iface.clone();
            if let Ok(Ok(())) = tokio::task::spawn_blocking(move || netlink::delete_rmnet_link(&del)).await {
                actions.push(format!("Deleted daemon-created rmnet link {created_iface}"));
            }
        }
    }

    if !st.baseline_sysctls.is_empty()
        || !st.baseline_irq_affinities.is_empty()
        || !st.baseline_ethtool_features.is_empty()
    {
        let iface_opt = st.iface.clone();
        let _ = crate::paths::spawn_blocking(move || {
            apply_kernel_tuning(KernelTuningProfile::Default, iface_opt.as_deref())
        })
        .await;
        actions.push("Restored pre-tuning original kernel sysctls and IRQ/NIC baselines".into());
    }

    if st.vendor_daemons_stopped || st.native_active {
        start_vendor_cm_daemons().await;
        actions.push("Restored vendor netmgrd/QCMAP daemons".into());
    }
    if st.mwan3_stopped {
        start_mwan3().await;
        actions.push("Restored mwan3".into());
    }

    NATIVE_MODE_ACTIVE.store(false, Ordering::Release);
    clear_persisted_native_state();
    Ok(actions)
}

/// Clean shutdown hook invoked on `SIGTERM`/`SIGINT` in `main.rs`:
/// stops the supervisor and restores vendor QCMAP/`netmgrd`, `mwan3`, and original
/// pre-tuning sysctls whenever Native mode was active.
pub async fn shutdown_cleanly(state: &AppState) {
    // The package is being removed: the LAN needs its own DHCP server again.
    if Path::new(&crate::paths::p(HITLESS_TEARDOWN_MARKER)).exists() && dhcp_lan::stop_and_restore_dnsmasq().await {
        state.push_daemon_log("dhcp: started dnsmasq again");
    }
    let Some(h) = HUB.get().cloned() else {
        if load_persisted_native_state().is_some_and(|s| s.native_active) {
            let _ = restore_from_persisted_state().await;
        }
        return;
    };
    let was_native = NATIVE_MODE_ACTIVE.load(Ordering::Acquire)
        || load_persisted_native_state().is_some_and(|s| s.native_active);
    h.shutdown_requested.store(true, Ordering::Release);
    h.wake.notify_one();

    // Registered before the check: `notify_waiters` stores no permit, so a
    // supervisor exiting between the check and the wait would be missed.
    let supervisor_done = h.done_notify.notified();
    if h.supervisor_running.load(Ordering::Acquire) {
        let _ = tokio::time::timeout(Duration::from_secs(12), supervisor_done).await;
    }

    let force_teardown = Path::new(&crate::paths::p(HITLESS_TEARDOWN_MARKER)).exists();
    if force_teardown && was_native && load_persisted_native_state().is_some_and(|s| s.native_active) {
        state.push_daemon_log("dataplane: restoring vendor QCMAP/netmgrd, mwan3, and sysctls on shutdown");
        let _ = restore_from_persisted_state().await;
        let _ = std::fs::remove_file(crate::paths::p(HITLESS_TEARDOWN_MARKER));
    }
}

/// CLI entrypoint for `cellcored dataplane-restore` / `cellctl dataplane-restore`
/// (also invoked by `postrm` on `opkg remove` to reverse Native mode cleanly).
pub fn run_dataplane_restore_cli() -> i32 {
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("dataplane-restore: runtime init failed: {e}");
            return 1;
        }
    };
    match rt.block_on(restore_from_persisted_state()) {
        Ok(mut actions) => {
            if rt.block_on(dhcp_lan::restore_dnsmasq_if_unserved()) {
                actions.push("Restored dnsmasq".into());
            }
            if rt.block_on(crate::timesync::restore_sysntpd()) {
                actions.push("Restored sysntpd".into());
            }
            if actions.is_empty() {
                println!("ok=1 restored=0 note=no_persisted_native_state");
            } else {
                for a in &actions {
                    println!("ok=1 action={a}");
                }
            }
            0
        }
        Err(e) => {
            eprintln!("dataplane-restore failed: {e}");
            1
        }
    }
}
