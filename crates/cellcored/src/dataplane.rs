//! Clean-room native Rust QRTR/QMI + `RTNETLINK` data-plane supervisor, kernel
//! offload/sysctl inspection & tuning, and `/api/v1/dataplane/*` REST API.

use std::{
    collections::HashMap,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, RwLock, mpsc};

use crate::{
    admin::{bad, require_confirm, server},
    admin::exec::{ExecOpts, KIB, run},
    auth::now_secs,
    http::HttpCtx,
    netlink::{self, NetlinkAddr, NetlinkLink, NetlinkRoute},
    qmi::{
        self, QmiError, QmiIndication, SVC_DMS, SVC_NAS, SVC_UIM, SVC_WDA, SVC_WDS,
        ServiceEndpoint,
        dms,
        nas::{self, RfBandEntry, SignalInfoSnapshot, SysInfoSnapshot},
        qrtr::{QrtrBus, QrtrBusEvent, QrtrServiceClient},
        uim::{self, UimCardStatus},
        wda::{self, WdaDataFormat},
        wds::{
            self, PktConnStatus, PktSrvcStatus, StartParams, WDS_PKT_SRVC_STATUS_IND,
            WdsProfileSummary, WdsRuntimeSettings,
        },
    },
    state::{AppState, atomic_write_tmpfs, save_json_atomic, save_json_compact_tmpfs},
};

pub const DATAPLANE_CONFIG_PATH: &str = "/etc/cellcore/dataplane.json";
pub const NATIVE_STATE_PATH: &str = "/var/run/cellcore-native-state.json";
pub const CONFIRM_NATIVE: &str = "NATIVE";
const NATIVE_WDS_START_TIMEOUT: Duration = Duration::from_secs(30);
const QMI_IND_DEBOUNCE_WINDOW: Duration = Duration::from_millis(300);

pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/dataplane/status", get(get_status))
        .route("/api/v1/dataplane/profiles", get(get_profiles))
        .route("/api/v1/dataplane/config", post(post_config))
        .route("/api/v1/dataplane/reconnect", post(post_reconnect))
}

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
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
    pub eth_hardware_offload_pct: Option<u8>,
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
    pub indications_received: u64,
    pub reconnect_attempts: u64,
    pub netlink_updates: u64,
    pub last_indication: Option<String>,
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

struct DataplaneHub {
    config: RwLock<DataplaneConfig>,
    snapshot: RwLock<DataplaneSnapshot>,
    wake: Notify,
    tuning_warnings: Mutex<Vec<String>>,
    reconnect_queue: Mutex<Option<String>>,
    shutdown_requested: AtomicBool,
    supervisor_running: AtomicBool,
    done_notify: Notify,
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
    /// Original sysctl values captured strictly BEFORE applying high-throughput tuning.
    pub baseline_sysctls: Vec<(String, String)>,
    pub baseline_irq_affinities: HashMap<String, String>,
    pub baseline_ethtool_features: HashMap<String, EthtoolGroFeatures>,
}

static HUB: OnceLock<Arc<DataplaneHub>> = OnceLock::new();
static NATIVE_STATE_LOCK: Mutex<()> = Mutex::new(());
static LAST_WRITTEN_NATIVE_STATE: Mutex<Option<(String, PersistedNativeState)>> = Mutex::new(None);
static BASELINE_SYSCTLS: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();
static BASELINE_IRQ_AFFINITIES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static BASELINE_ETHTOOL_FEATURES: OnceLock<Mutex<HashMap<String, EthtoolGroFeatures>>> =
    OnceLock::new();
/// Monotonic milliseconds (`crate::state::mono_ms()`) when the native bearer connected (`0` = disconnected).
static NATIVE_CONNECTED_SINCE: AtomicU64 = AtomicU64::new(0);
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
        || crate::obs::metrics::scraped_within(DATAPLANE_WATCH_WINDOW_MS)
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
static NATIVE_WDS_V4_CONNECTED: AtomicBool = AtomicBool::new(false);
static NATIVE_WDS_V6_CONNECTED: AtomicBool = AtomicBool::new(false);
/// Per-family active data-plane usability: `0 = unknown`, `1 = down`, `2 = usable`.
static WDS_V4_USABLE: AtomicU8 = AtomicU8::new(0);
static WDS_V6_USABLE: AtomicU8 = AtomicU8::new(0);
static FORCE_FW_HEAL: AtomicBool = AtomicBool::new(false);
static SFE_LOADED_BY_US: AtomicBool = AtomicBool::new(false);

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
pub async fn current_snapshot() -> DataplaneSnapshot {
    hub().snapshot.read().await.clone()
}

/// Immediately wake the native supervisor to re-assert native fw4/nft/iptables rules
/// (e.g. right after an external or hardening `fw4 reload`).
pub fn request_native_firewall_heal() {
    FORCE_FW_HEAL.store(true, Ordering::Release);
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

const IPPT_DNSMASQ_CONF_PATH: &str = "/tmp/dnsmasq.d/99-cellcore-ippt.conf";

/// True when Qualcomm Shortcut Forwarding Engine (`shortcut_fe`) is currently loaded in the kernel.
pub fn is_sfe_loaded() -> bool {
    Path::new(&crate::paths::p("/sys/module/shortcut_fe")).exists()
        || Path::new(&crate::paths::p("/sys/sfe_ipv4")).exists()
}

pub(crate) fn sfe_mutual_exclusion_warning(
    preserve_ipa_offload: bool,
    ippt: bool,
) -> Option<String> {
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

/// True while `DataplaneMode::Native` is active (or stopping QCMAP/netmgrd), so `at_fwd`
/// commands backed by QCMAP (`AT+QMAP`, `+QMAPWAC`, `+QDMZ`, `+QIP6CFG`) are never written
/// to `/dev/smd11` where `atfwd-daemon` would wedge waiting for the stopped daemon.
pub fn is_native_mode() -> bool {
    NATIVE_MODE_ACTIVE.load(Ordering::Relaxed)
}

/// Monotonic seconds since the native cellular bearer became connected (`None` when not connected in native mode).
pub fn native_wan_uptime_secs() -> Option<u64> {
    let since_ms = NATIVE_CONNECTED_SINCE.load(Ordering::Relaxed);
    (since_ms > 0).then(|| (crate::state::mono_ms().saturating_sub(since_ms) / 1000).max(1))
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

async fn trigger_native_reconnect_on(h: &DataplaneHub) -> bool {
    let native = h.config.read().await.mode == DataplaneMode::Native;
    if !native_is_driven(native, h.supervisor_running.load(Ordering::Acquire)) {
        return false;
    }
    *h.reconnect_queue.lock().unwrap_or_else(|e| e.into_inner()) = Some("all".into());
    h.wake.notify_one();
    true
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
    DataplaneHub {
        config: RwLock::new(cfg),
        snapshot: RwLock::new(snap),
        wake: Notify::new(),
        tuning_warnings: Mutex::new(Vec::new()),
        reconnect_queue: Mutex::new(None),
        shutdown_requested: AtomicBool::new(false),
        supervisor_running: AtomicBool::new(false),
        done_notify: Notify::new(),
    }
}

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

pub(crate) fn validate_unicast_mac(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(format!("invalid MAC address {raw:?} (expected xx:xx:xx:xx:xx:xx)"));
    }
    let mut octets = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        octets[i] = u8::from_str_radix(p, 16).map_err(|_| format!("invalid MAC octet {p:?}"))?;
    }
    if octets == [0; 6] {
        return Err("MAC address cannot be 00:00:00:00:00:00".into());
    }
    if octets == [0xff; 6] {
        return Err("MAC address cannot be broadcast ff:ff:ff:ff:ff:ff".into());
    }
    if (octets[0] & 0x01) != 0 {
        return Err("MAC address must be unicast (multicast bit is set)".into());
    }
    Ok(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    ))
}

pub(crate) fn validate_ippt_dev_type(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    if matches!(norm.as_str(), "eth0" | "eth1" | "usb" | "any") {
        return Ok(norm);
    }
    Err(format!("invalid ipptDevType {raw:?} (expected eth0, eth1, usb, or any)"))
}

pub(crate) fn mask_ipv6_prefix(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let len = prefix_len.min(128);
    let bits = u128::from(addr);
    let mask = if len == 0 {
        0u128
    } else {
        u128::MAX << (128 - u32::from(len))
    };
    Ipv6Addr::from(bits & mask)
}

/// Construct a standards-compliant RFC 4861 / RFC 9096 ICMPv6 Router Advertisement
/// deprecating an old IPv6 prefix (`preferred_lifetime = 0`, `valid_lifetime = 300 s`,
/// `L=1, A=1`, router lifetime `1800 s`). Checksum bytes are zeroed so the Linux kernel
/// fills the ICMPv6 checksum on `AF_INET6`/`SOCK_RAW`/`IPPROTO_ICMPV6`.
pub(crate) fn build_rfc9096_deprecate_ra(old_prefix: Ipv6Addr, prefix_len: u8) -> Vec<u8> {
    let plen = prefix_len.min(128);
    let masked = mask_ipv6_prefix(old_prefix, plen);
    let mut pkt = Vec::with_capacity(48);
    // ICMPv6 Router Advertisement header (16 bytes)
    pkt.push(134); // Type = 134 (Router Advertisement)
    pkt.push(0); // Code = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Checksum (computed by kernel)
    pkt.push(64); // Cur Hop Limit
    pkt.push(0); // Flags (M=0, O=0)
    pkt.extend_from_slice(&1800u16.to_be_bytes()); // Router Lifetime = 1800 s
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reachable Time
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Retrans Timer
    // Prefix Information Option (PIO, 32 bytes, Type=3, Length=4 -> 32 bytes)
    pkt.push(3); // Type = 3 (Prefix Information)
    pkt.push(4); // Length = 4 (in 8-octet units = 32 bytes)
    pkt.push(plen); // Prefix Length
    pkt.push(0xC0); // Flags: L=1 (0x80) | A=1 (0x40)
    pkt.extend_from_slice(&300u32.to_be_bytes()); // Valid Lifetime = 300 s
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Preferred Lifetime = 0 s (deprecated)
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reserved2
    pkt.extend_from_slice(&masked.octets()); // Prefix (16 bytes)
    pkt
}

async fn send_rfc9096_deprecate_ra_on_lan(old_prefix: Ipv6Addr) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let ifindex = unsafe { libc::if_nametoindex(c"br-lan".as_ptr()) };
        if ifindex == 0 {
            return Err("br-lan interface not found".to_string());
        }
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_INET6,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::IPPROTO_ICMPV6,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "ICMPv6 raw socket failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let hops: libc::c_int = 255;
        let rc_hops = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_HOPS,
                (&hops as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc_hops < 0 {
            return Err(format!(
                "IPV6_MULTICAST_HOPS failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mif: libc::c_uint = ifindex;
        let rc_if = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_IF,
                (&mif as *const libc::c_uint).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
        if rc_if < 0 {
            return Err(format!(
                "IPV6_MULTICAST_IF(br-lan) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut dst: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        dst.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        dst.sin6_addr.s6_addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).octets();
        dst.sin6_scope_id = ifindex;
        let ra = build_rfc9096_deprecate_ra(old_prefix, 64);
        for i in 0..2 {
            let sent = unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    ra.as_ptr().cast::<libc::c_void>(),
                    ra.len(),
                    0,
                    (&dst as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                return Err(format!(
                    "sendto(ff02::1) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if i == 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("RFC 9096 RA task panicked: {e}"))?
}

const LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Healthy cadence while the modem is the idle backup.
const LIVENESS_PROBE_STANDBY_MS: u64 = 60_000;
/// Healthy cadence while the modem is carrying the house.
const LIVENESS_PROBE_FAILOVER_MS: u64 = 5_000;
/// Cadence once a probe has failed, until the family recovers or is declared a zombie.
const LIVENESS_PROBE_RETRY_MS: u64 = 5_000;
const LIVENESS_ZOMBIE_THRESHOLD: u8 = 3;
/// A failure streak must also last this long before the PDN is called a zombie: a
/// reconnect can hand out a new address and kill every LAN flow, while a short radio
/// stall (handover failure, RRC re-establishment, a tunnel) is survived by TCP
/// retransmission. Shorter while the modem carries the house, longer in standby.
const LIVENESS_ZOMBIE_MIN_STREAK_FAILOVER_MS: u64 = 30_000;
const LIVENESS_ZOMBIE_MIN_STREAK_STANDBY_MS: u64 = 60_000;
const WDS_STATS_POLL_INTERVAL_MS: u64 = 30_000;

/// Pure state transition for per-family active liveness probes.
/// `streak_ms` is how long the current failure streak has lasted (0 for its first
/// failure) and `min_streak_ms` how long it must last before a reconnect is forced.
/// Returns `(usable, next_failures, trigger_zombie_reconnect)`.
pub(crate) fn evaluate_liveness_probe_outcome(
    prev_failures: u8,
    probe_ok: bool,
    streak_ms: u64,
    min_streak_ms: u64,
) -> (Option<bool>, u8, bool) {
    if probe_ok {
        (Some(true), 0, false)
    } else {
        let next = prev_failures.saturating_add(1);
        (Some(false), next, next >= LIVENESS_ZOMBIE_THRESHOLD && streak_ms >= min_streak_ms)
    }
}

/// Minimum duration of a failure streak before the zombie verdict.
pub(crate) fn liveness_zombie_min_streak_ms(failover_active: bool) -> u64 {
    if failover_active {
        LIVENESS_ZOMBIE_MIN_STREAK_FAILOVER_MS
    } else {
        LIVENESS_ZOMBIE_MIN_STREAK_STANDBY_MS
    }
}

/// Interval until the next liveness probe round. A family that has already failed a
/// probe is re-checked quickly, so recovery is seen within seconds and a dead bearer is
/// confirmed as soon as its failure streak is long enough (`liveness_zombie_min_streak_ms`).
pub(crate) fn liveness_probe_interval_ms(failover_active: bool, pending_failures: bool) -> u64 {
    if pending_failures {
        LIVENESS_PROBE_RETRY_MS
    } else if failover_active {
        LIVENESS_PROBE_FAILOVER_MS
    } else {
        LIVENESS_PROBE_STANDBY_MS
    }
}

async fn tcp_connect_probe_bound(addr: SocketAddr, iface: &str, timeout: Duration) -> bool {
    let sock = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
    };
    let Ok(sock) = sock else {
        return false;
    };
    let mut ifname = iface.as_bytes().to_vec();
    ifname.push(0);
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            ifname.as_ptr().cast::<libc::c_void>(),
            ifname.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return false;
    }
    tokio::time::timeout(timeout, sock.connect(addr))
        .await
        .is_ok_and(|res| res.is_ok())
}

/// Resolve as soon as either probe succeeds; `false` only when both have failed.
/// A round therefore costs one probe timeout at worst, not the sum of both.
pub(crate) async fn race_first_success<A, B>(a: A, b: B) -> bool
where
    A: std::future::Future<Output = bool>,
    B: std::future::Future<Output = bool>,
{
    tokio::pin!(a);
    tokio::pin!(b);
    tokio::select! {
        ok = &mut a => ok || b.await,
        ok = &mut b => ok || a.await,
    }
}

async fn probe_family_liveness(iface: &str, is_v6: bool) -> bool {
    let targets: [SocketAddr; 2] = if is_v6 {
        [
            SocketAddr::from((Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), 443)),
            SocketAddr::from((Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), 443)),
        ]
    } else {
        [
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
            SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 443)),
        ]
    };
    race_first_success(
        tcp_connect_probe_bound(targets[0], iface, LIVENESS_PROBE_TIMEOUT),
        tcp_connect_probe_bound(targets[1], iface, LIVENESS_PROBE_TIMEOUT),
    )
    .await
}

/// Result of one background liveness round. `*_session` names the WDS session each
/// verdict was measured against, so a verdict for a bearer that has since been
/// replaced is never counted against its successor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LivenessResult {
    pub v4: Option<bool>,
    pub v6: Option<bool>,
    pub v4_session: u64,
    pub v6_session: u64,
}

pub(crate) fn ipv6_upper64_prefix(addr: &str) -> Option<String> {
    let v6: Ipv6Addr = addr.trim().parse().ok()?;
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || v6.is_unicast_link_local() {
        return None;
    }
    let s = v6.segments();
    Some(format!("{:04x}:{:04x}:{:04x}:{:04x}", s[0], s[1], s[2], s[3]))
}

/// Stable identity for an IPv6 cellular bearer.
/// Qualcomm QMI `WDS_GET_RUNTIME_SETTINGS` can return a freshly randomized lower-64
/// privacy IID on every poll while the assigned `/64` prefix is unchanged; comparing
/// `(upper64_prefix, prefix_len)` avoids 15-second address/route/NAT teardown churn.
pub(crate) fn ipv6_bearer_key(rt: &WdsRuntimeSettings) -> Option<(String, u8)> {
    let addr = rt.ipv6_addr.as_deref()?;
    let plen = rt.ipv6_prefix_len.unwrap_or(64);
    let key = ipv6_upper64_prefix(addr).unwrap_or_else(|| addr.trim().to_string());
    Some((key, plen))
}

pub(crate) fn ipv6_bearer_changed(
    v6_rt: Option<&WdsRuntimeSettings>,
    last_v6_key: Option<&(String, u8)>,
) -> bool {
    v6_rt.and_then(ipv6_bearer_key).as_ref() != last_v6_key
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

pub(crate) fn collect_runtime_dns(
    v4: Option<&WdsRuntimeSettings>,
    v6: Option<&WdsRuntimeSettings>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_if_ip = |opt: Option<&String>| {
        if let Some(raw) = opt
            && let Ok(ip) = raw.trim().parse::<IpAddr>()
        {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    };
    if let Some(r4) = v4 {
        push_if_ip(r4.ipv4_dns1.as_ref());
        push_if_ip(r4.ipv4_dns2.as_ref());
    }
    if let Some(r6) = v6 {
        push_if_ip(r6.ipv6_dns1.as_ref());
        push_if_ip(r6.ipv6_dns2.as_ref());
    }
    out
}

const RESOLV_PATHS: [&str; 2] = [
    "/tmp/resolv.conf.d/resolv.conf.auto",
    "/tmp/resolv.conf.d/resolv.conf.lan.auto",
];

pub(crate) type SavedResolvSnapshot = Vec<(String, Option<Vec<u8>>)>;

async fn reload_dnsmasq_if_present() {
    let init = "/etc/init.d/dnsmasq";
    if Path::new(&crate::paths::p(init)).exists() {
        let _ = run(init, &["reload"], ExecOpts::new(15, 16 * KIB)).await;
    }
}

pub(crate) async fn apply_native_dns(
    saved_resolv: &mut Option<SavedResolvSnapshot>,
    dns: &[String],
) -> Result<bool, String> {
    if dns.is_empty() {
        return Ok(false);
    }
    let need_snap = saved_resolv.is_none();
    let mut body = String::from("# Managed by cellcored native dataplane\n");
    for s in dns {
        body.push_str("nameserver ");
        body.push_str(s);
        body.push('\n');
    }
    let snap_out = crate::paths::spawn_blocking(move || -> Result<Option<SavedResolvSnapshot>, String> {
        let snap = if need_snap {
            let mut s = Vec::with_capacity(RESOLV_PATHS.len());
            for &rel in &RESOLV_PATHS {
                s.push((rel.to_string(), fs::read(crate::paths::p(rel)).ok()));
            }
            Some(s)
        } else {
            None
        };
        for &rel in &RESOLV_PATHS {
            atomic_write_tmpfs(Path::new(&crate::paths::p(rel)), body.as_bytes(), 0o644)?;
        }
        Ok(snap)
    })
    .await
    .map_err(|e| format!("apply_native_dns task panicked: {e}"))??;
    if let Some(snap) = snap_out {
        *saved_resolv = Some(snap);
    }
    reload_dnsmasq_if_present().await;
    Ok(true)
}

pub(crate) async fn restore_native_dns(
    saved_resolv: &mut Option<SavedResolvSnapshot>,
) -> Result<(), String> {
    let Some(entries) = saved_resolv.take() else {
        return Ok(());
    };
    crate::paths::spawn_blocking(move || -> Result<(), String> {
        for (rel, orig) in entries {
            let real = crate::paths::p(&rel);
            match orig {
                Some(bytes) => atomic_write_tmpfs(Path::new(&real), &bytes, 0o644)?,
                None => {
                    let _ = fs::remove_file(&real);
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("restore_native_dns task panicked: {e}"))??;
    reload_dnsmasq_if_present().await;
    Ok(())
}

pub(crate) fn build_ippt_dnsmasq_conf(
    mac: &str,
    ip: Ipv4Addr,
    gw: Option<Ipv4Addr>,
) -> Result<String, String> {
    let norm_mac = validate_unicast_mac(mac)?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return Err(format!("invalid IPPT lease IPv4 address {ip}"));
    }
    let mut out = format!(
        "# Managed by cellcored native dataplane IPPT\n\
         dhcp-host={norm_mac},set:cellcore_ippt,{ip},120s\n"
    );
    if let Some(gw_ip) = gw
        && !gw_ip.is_unspecified()
        && !gw_ip.is_loopback()
        && !gw_ip.is_multicast()
        && gw_ip != ip
    {
        out.push_str(&format!(
            "dhcp-option=tag:cellcore_ippt,option:router,{gw_ip}\n"
        ));
    }
    Ok(out)
}

pub(crate) async fn write_ippt_dnsmasq_conf(
    mac: &str,
    ip: Ipv4Addr,
    gw: Option<Ipv4Addr>,
) -> Result<(), String> {
    let body = build_ippt_dnsmasq_conf(mac, ip, gw)?;
    crate::paths::spawn_blocking(move || {
        atomic_write_tmpfs(Path::new(&crate::paths::p(IPPT_DNSMASQ_CONF_PATH)), body.as_bytes(), 0o644)
    })
    .await
    .map_err(|e| format!("write_ippt_dnsmasq_conf task panicked: {e}"))??;
    reload_dnsmasq_if_present().await;
    Ok(())
}

pub(crate) async fn remove_ippt_dnsmasq_conf() -> Result<bool, String> {
    let real = crate::paths::p(IPPT_DNSMASQ_CONF_PATH);
    if !Path::new(&real).exists() {
        return Ok(false);
    }
    fs::remove_file(&real).map_err(|e| format!("remove {IPPT_DNSMASQ_CONF_PATH}: {e}"))?;
    reload_dnsmasq_if_present().await;
    Ok(true)
}

async fn run_ipa_cli(args: &[String]) -> Result<bool, String> {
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
fn read_trimmed(rel: &str) -> Option<String> {
    let path = crate::paths::p(rel);
    let raw = match crate::parsers::read_sysfs_scalar(Path::new(&path)) {
        Some(s) if s.len() < crate::parsers::SYSFS_SCALAR_MAX => s,
        Some(_) => fs::read_to_string(&path).ok()?,
        None => return None,
    };
    let t = raw.trim();
    (!t.is_empty()).then(|| t.to_string())
}

fn read_u64_sys(rel: &str) -> Option<u64> {
    read_trimmed(rel).and_then(|s| s.parse::<u64>().ok())
}

fn comm_matches(comm: &str, target: &str) -> bool {
    let c = comm.trim();
    c == target || (target.len() > 15 && c == &target[..15])
}

fn read_comm(pid: u32) -> Option<String> {
    // `comm` is at most 16 bytes: one read.
    crate::parsers::read_sysfs_scalar(std::path::Path::new(&crate::paths::p(&format!("/proc/{pid}/comm"))))
}

/// How often the vendor daemons are looked for with a walk of all of `/proc`.
const COMM_FULL_RESCAN: Duration = Duration::from_secs(300);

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

static VENDOR_COMM_SCAN: Mutex<CommScan> = Mutex::new(CommScan::new());

/// Whether a process with each of these names is running.
fn proc_comms_present(targets: &[&str]) -> Vec<bool> {
    VENDOR_COMM_SCAN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .present(targets, Instant::now())
}

const HIGH_THROUGHPUT_SYSCTLS: &[(&str, &str)] = &[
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

const OPTIONAL_IPA_SYSCTLS: &[(&str, &str)] = &[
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

fn total_ram_mib() -> Option<u64> {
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

fn irq_affinity_file_for(irq: &str) -> Option<(String, bool)> {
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

fn tune_nic_offloads_and_irqs(active_iface: Option<&str>) {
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
            && let Ok(stdout) = crate::uci::run_cmd_blocking_timeout(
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
        let _ = crate::uci::run_cmd_blocking_timeout(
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

fn restore_nic_offloads_and_irqs(warnings: &mut Vec<String>) {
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
            let _ = crate::uci::run_cmd_blocking_timeout(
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

fn collect_ipa_offload_telemetry() -> IpaOffloadTelemetry {
    let eth_offload_driver = fs::read_to_string(crate::paths::p("/sys/kernel/debug/ipa/eth/status"))
        .ok()
        .and_then(|s| parse_ipa_eth_driver(&s));
    let (eth_hwp_rx_packets, eth_exp_rx_packets, eth_hwp_tx_packets, eth_exp_tx_packets) =
        fs::read_to_string(crate::paths::p("/sys/kernel/debug/ioss/devices/eth0/statistics"))
            .ok()
            .map(|s| parse_ioss_statistics(&s))
            .unwrap_or((None, None, None, None));
    let eth_hardware_offload_pct = match (eth_hwp_rx_packets, eth_exp_rx_packets) {
        (Some(hwp), Some(exp)) if hwp > 0 => {
            Some(((u128::from(hwp.saturating_sub(exp)) * 100) / u128::from(hwp)).min(100) as u8)
        }
        (Some(hwp), None) if hwp > 0 => Some(100),
        _ => None,
    };
    IpaOffloadTelemetry {
        hw_type: read_trimmed("/sys/kernel/debug/ipa/hw_type"),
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

fn collect_kernel_telemetry_with_procs(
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
        ipa_offload: collect_ipa_offload_telemetry(),
        active_tuning: profile,
        tuning_warnings: warnings,
    }
}

pub(crate) fn parse_link_addr_route_filter(
    links: Vec<NetlinkLink>,
    addrs: Vec<NetlinkAddr>,
    routes: Vec<NetlinkRoute>,
    managed_iface: &str,
) -> (Vec<NetlinkLink>, Vec<NetlinkAddr>, Vec<NetlinkRoute>) {
    let links: Vec<NetlinkLink> = links
        .into_iter()
        .filter(|l| {
            l.name.starts_with("rmnet")
                || l.name == "eth0"
                || l.name == "br-lan"
                || l.name == managed_iface
        })
        .collect();
    let keep_idx: Vec<i32> = links.iter().map(|l| l.ifindex).collect();
    let addrs = addrs
        .into_iter()
        .filter(|a| keep_idx.contains(&a.ifindex))
        .collect();
    let routes = routes
        .into_iter()
        .filter(|r| r.dst == "0.0.0.0/0" || r.dst == "::/0" || r.oif.is_some_and(|i| keep_idx.contains(&i)))
        .collect();
    (links, addrs, routes)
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
        supervisor_loop(st, h).await;
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppliedCfgSig {
    iface: String,
    mux_id: u8,
    ep_type: u32,
    ep_iface_id: u32,
    profile_index: u8,
    ip_family: IpFamily,
    route_table: u32,
    ippt: bool,
    ippt_mac: Option<String>,
    ippt_dev_type: String,
    ippt_skip_nat: bool,
    ippt_vlan: u16,
    manage_dns: bool,
    ipv6_prefix_sharing: bool,
    flow_offload: bool,
    preserve_ipa_offload: bool,
}

impl From<&DataplaneConfig> for AppliedCfgSig {
    fn from(c: &DataplaneConfig) -> Self {
        Self {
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
            manage_dns: c.manage_dns,
            ipv6_prefix_sharing: c.ipv6_prefix_sharing,
            flow_offload: c.flow_offload,
            // Only part of the signature while flow offload is requested (it gates it).
            preserve_ipa_offload: c.flow_offload && c.preserve_ipa_offload,
        }
    }
}

/// True when a config change requires tearing down and restarting the active QMI WDS
/// bearer session(s) (APN profile index, IP family, interface, mux ID, or endpoint changed).
pub(crate) fn bearer_restart_needed(prev: Option<&AppliedCfgSig>, cur: &AppliedCfgSig) -> bool {
    let Some(p) = prev else {
        return false;
    };
    p.profile_index != cur.profile_index
        || p.ip_family != cur.ip_family
        || p.iface != cur.iface
        || p.mux_id != cur.mux_id
        || p.ep_type != cur.ep_type
        || p.ep_iface_id != cur.ep_iface_id
}

fn persist_native_handoff_state(nh: &NativeHandles, cfg: &DataplaneConfig, active: bool) {
    let _state_guard = NATIVE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut st = load_persisted_native_state_locked().unwrap_or_default();
    st.native_active = active;
    st.vendor_daemons_stopped = nh.vendor_daemons_stopped;
    st.mwan3_stopped = nh.mwan3_stopped;
    st.iface = nh.last_resolved_iface.clone().or_else(|| Some(cfg.iface.clone()));
    st.route_table = Some(
        nh.last_applied_sig
            .as_ref()
            .map(|s| s.route_table)
            .unwrap_or(cfg.route_table),
    );
    st.created_rmnet_iface = nh.created_rmnet_iface.clone();
    st.saved_resolv = nh.saved_resolv.clone();
    st.ippt_dnsmasq_active = nh.ippt_dnsmasq_active;
    st.ipa_ippt_active = nh.ipa_ippt_active;
    st.ipa_ippt_dev_type = Some(cfg.ippt_dev_type.clone());
    st.ipa_ippt_vlan = cfg.ippt_vlan;
    st.ipa_v6_sharing_active = nh.ipa_v6_sharing_prefix.is_some();
    if !st.native_active
        && !st.vendor_daemons_stopped
        && !st.mwan3_stopped
        && st.baseline_sysctls.is_empty()
        && st.baseline_irq_affinities.is_empty()
        && st.baseline_ethtool_features.is_empty()
    {
        clear_persisted_native_state_locked();
    } else {
        let _ = save_persisted_native_state_locked(&st);
    }
}

#[derive(Debug, Clone, Default)]
struct NativeNatState {
    iface: String,
    link_mtu: u32,
    nft_table: bool,
    /// The native table carries the software flowtable.
    flow_offload: bool,
    fw4_forward: bool,
    ipt_nat: bool,
    ipt_forward: bool,
    ip6t_forward: bool,
    ipt_mss_out_arg: Option<String>,
    ipt_mss_in_arg: Option<String>,
    ip6t_mss_out_arg: Option<String>,
    ip6t_mss_in_arg: Option<String>,
}

struct NativeHandles {
    v4_client: Option<Arc<QrtrServiceClient>>,
    v6_client: Option<Arc<QrtrServiceClient>>,
    v4_handle: Option<u32>,
    v6_handle: Option<u32>,
    last_v4_ip: Option<String>,
    last_v6_ip: Option<String>,
    last_v6_key: Option<(String, u8)>,
    /// Preserved across disconnect, reconnect, and SSR so stale WAN conntrack
    /// entries and odhcpd prefixes are always evicted when the bearer returns.
    last_applied_v4_ip: Option<String>,
    last_applied_v6_ip: Option<String>,
    last_applied_v6_key: Option<(String, u8)>,
    prev_v6_prefix: Option<Ipv6Addr>,
    v4_usable: Option<bool>,
    v6_usable: Option<bool>,
    v4_probe_failures: u8,
    v6_probe_failures: u8,
    /// When the current failure streak of a family began (valid while its failure count is non-zero).
    v4_first_failure_ms: u64,
    v6_first_failure_ms: u64,
    last_liveness_probe_ms: u64,
    last_wds_stats_ms: u64,
    wds_tx_drops: Option<u32>,
    wds_rx_drops: Option<u32>,
    wds_tx_overflows: Option<u32>,
    wds_rx_overflows: Option<u32>,
    last_link_mtu: u32,
    last_applied_sig: Option<AppliedCfgSig>,
    last_resolved_iface: Option<String>,
    applied_dns: Vec<String>,
    saved_resolv: Option<SavedResolvSnapshot>,
    v6_dns_routes: Vec<Ipv6Addr>,
    ippt_host_ip: Option<Ipv4Addr>,
    ippt_dnsmasq_active: bool,
    ipa_ippt_active: bool,
    ipa_ippt_mac: Option<String>,
    ipa_v6_sharing_prefix: Option<String>,
    created_rmnet_iface: Option<String>,
    mwan3_stopped: bool,
    native_nat: Option<NativeNatState>,
    v4_backoff: ReconnectBackoff,
    v6_backoff: ReconnectBackoff,
    v4_next_retry_ms: u64,
    v6_next_retry_ms: u64,
    v4_last_error: Option<String>,
    v6_last_error: Option<String>,
    netlink_backoff: ReconnectBackoff,
    vendor_daemons_stopped: bool,
    /// Bumped whenever a family gets a new WDS session; liveness verdicts carry the
    /// value they were measured against so a stale verdict never hits a new bearer.
    v4_session: u64,
    v6_session: u64,
    v4_zombie_pending: bool,
    v6_zombie_pending: bool,
    /// Interface for which fw4 rejected the persistent include (not retried until it changes).
    fw4_include_refused_for: Option<String>,
    /// Kernel tuning was last applied for this interface (skip re-running it on reconnects).
    last_tuned_iface: Option<String>,
    /// Families whose address/route an external actor removed; re-applied on the next pass.
    force_reapply_v4: bool,
    force_reapply_v6: bool,
    last_drift_reapply_ms: u64,
    /// Monotonic deadline at which a rate-limited drift must be looked at again (0 = none).
    drift_recheck_at_ms: u64,
    netlink_drift_reapplies: u64,
}

impl NativeHandles {
    fn new() -> Self {
        Self {
            v4_client: None,
            v6_client: None,
            v4_handle: None,
            v6_handle: None,
            last_v4_ip: None,
            last_v6_ip: None,
            last_v6_key: None,
            last_applied_v4_ip: None,
            last_applied_v6_ip: None,
            last_applied_v6_key: None,
            prev_v6_prefix: None,
            v4_usable: None,
            v6_usable: None,
            v4_probe_failures: 0,
            v6_probe_failures: 0,
            v4_first_failure_ms: 0,
            v6_first_failure_ms: 0,
            last_liveness_probe_ms: 0,
            last_wds_stats_ms: 0,
            wds_tx_drops: None,
            wds_rx_drops: None,
            wds_tx_overflows: None,
            wds_rx_overflows: None,
            last_link_mtu: 1500,
            last_applied_sig: None,
            last_resolved_iface: None,
            applied_dns: Vec::new(),
            saved_resolv: None,
            v6_dns_routes: Vec::new(),
            ippt_host_ip: None,
            ippt_dnsmasq_active: false,
            ipa_ippt_active: false,
            ipa_ippt_mac: None,
            ipa_v6_sharing_prefix: None,
            created_rmnet_iface: None,
            mwan3_stopped: false,
            native_nat: None,
            v4_backoff: ReconnectBackoff::new(),
            v6_backoff: ReconnectBackoff::new(),
            v4_next_retry_ms: 0,
            v6_next_retry_ms: 0,
            v4_last_error: None,
            v6_last_error: None,
            netlink_backoff: ReconnectBackoff::new(),
            vendor_daemons_stopped: false,
            v4_session: 0,
            v6_session: 0,
            v4_zombie_pending: false,
            v6_zombie_pending: false,
            fw4_include_refused_for: None,
            last_tuned_iface: None,
            force_reapply_v4: false,
            force_reapply_v6: false,
            last_drift_reapply_ms: 0,
            drift_recheck_at_ms: 0,
            netlink_drift_reapplies: 0,
        }
    }

    fn has_native_state(&self) -> bool {
        self.v4_client.is_some()
            || self.v6_client.is_some()
            || self.last_applied_sig.is_some()
            || self.created_rmnet_iface.is_some()
            || self.native_nat.is_some()
            || self.ippt_dnsmasq_active
    }
}

fn mwan3_is_active() -> bool {
    Path::new(&crate::paths::p("/etc/init.d/mwan3")).exists()
        && (Path::new(&crate::paths::p("/var/run/mwan3")).is_dir()
            || Path::new(&crate::paths::p("/tmp/run/mwan3")).is_dir())
}

pub(crate) fn should_re_stop_vendor_cm(
    already_stopped: bool,
    qcmap_running: bool,
    netmgrd_running: bool,
) -> (bool, bool) {
    let late = already_stopped && (qcmap_running || netmgrd_running);
    (!already_stopped || late, late)
}

async fn stop_mwan3_if_active() -> bool {
    if !mwan3_is_active() {
        return false;
    }
    let _ = run("/etc/init.d/mwan3", &["stop"], ExecOpts::new(25, 16 * KIB)).await;
    true
}

async fn start_mwan3() {
    let init = "/etc/init.d/mwan3";
    if Path::new(&crate::paths::p(init)).exists() {
        let _ = run(init, &["start"], ExecOpts::new(25, 16 * KIB)).await;
    }
}

/// True when an nft interface pattern (`"rmnet_data1"`, `"rmnet_data*"`, `"rmnet*"`) matches `iface`.
pub(crate) fn nft_ifname_pattern_matches(pattern: &str, iface: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => !prefix.is_empty() && iface.starts_with(prefix),
        None => pattern == iface,
    }
}

/// Interface patterns a rule matches positively with `keyword` (`oifname` / `iifname`):
/// a single quoted name, a wildcard, or an anonymous set (possibly wrapped over several
/// lines). Negated matches (`oifname != ...`) are not coverage and yield nothing.
pub(crate) fn nft_rule_ifname_patterns(rule_text: &str, keyword: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = rule_text;
    while let Some(pos) = rest.find(keyword) {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        let after = &rest[pos + keyword.len()..];
        rest = after;
        if !before_ok || !after.starts_with(char::is_whitespace) {
            continue;
        }
        let body = after.trim_start();
        if body.starts_with("!=") {
            continue;
        }
        let scope = if let Some(set) = body.strip_prefix('{') {
            match set.find('}') {
                Some(end) => &set[..end],
                None => set,
            }
        } else if let Some(quoted) = body.strip_prefix('"') {
            match quoted.find('"') {
                Some(end) => &body[..end + 2],
                None => continue,
            }
        } else {
            continue;
        };
        let mut parts = scope.split('"');
        // Odd-indexed pieces of a split on `"` are the quoted strings.
        parts.next();
        while let Some(name) = parts.next() {
            if !name.is_empty() {
                out.push(name.to_string());
            }
            parts.next();
        }
    }
    out
}

/// Whether any rule in `chain_text` (as printed by `nft list chain`) matches traffic
/// leaving through `iface`, including wildcard and set matches.
pub(crate) fn fw4_chain_covers_iface(chain_text: &str, iface: &str) -> bool {
    nft_rule_ifname_patterns(chain_text, "oifname")
        .iter()
        .any(|p| nft_ifname_pattern_matches(p, iface))
}

/// What has to change in fw4's `accept_to_wan` chain for LAN -> `iface` forwarding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Fw4ForwardPlan {
    /// fw4's own rules already accept forwarding to `iface`; ours is not needed.
    pub covered_by_fw4: bool,
    /// Our `qm_native` rule for `iface` is already in the chain.
    pub native_present: bool,
    /// `qm_native` rules to delete: other interface, duplicate, or redundant.
    pub stale_handles: Vec<u64>,
}

impl Fw4ForwardPlan {
    pub(crate) fn needs_add(&self) -> bool {
        !self.covered_by_fw4 && !self.native_present
    }

    /// Whether the daemon is the one providing the accept rule (so it must persist it).
    pub(crate) fn native_owned(&self) -> bool {
        !self.covered_by_fw4
    }
}

/// Decide, from `nft -a list chain inet fw4 accept_to_wan`, what is missing or stale.
/// Adds nothing when the rule is already there, so repeated heals never stack duplicates.
pub(crate) fn plan_native_fw4_forward(chain_text: &str, iface: &str) -> Fw4ForwardPlan {
    let mut plan = Fw4ForwardPlan::default();
    let mut native: Vec<(u64, bool)> = Vec::new();
    for line in chain_text.lines() {
        // Only a rule that accepts counts (fw4's "ct state invalid ... drop" guard does not).
        let covers = fw4_chain_covers_iface(line, iface)
            && line.split_whitespace().any(|t| t == "accept");
        if line.contains("comment \"qm_native\"") {
            if let Some(h) = extract_qm_native_nft_handles(line).first() {
                native.push((*h, covers));
            } else if covers {
                // Listed without handles: present, but nothing we can delete by handle.
                plan.native_present = true;
            }
        } else if covers {
            plan.covered_by_fw4 = true;
        }
    }
    for (handle, covers) in native {
        if covers && !plan.covered_by_fw4 && !plan.native_present {
            plan.native_present = true;
        } else {
            plan.stale_handles.push(handle);
        }
    }
    plan
}

/// nft commands (one per line) that bring `accept_to_wan` in line with `plan`.
pub(crate) fn build_native_fw4_forward_ops(plan: &Fw4ForwardPlan, iface: &str) -> Result<String, String> {
    netlink::validate_managed_iface(iface)?;
    let mut s = String::new();
    for h in &plan.stale_handles {
        s.push_str(&format!("delete rule inet fw4 accept_to_wan handle {h}\n"));
    }
    if plan.needs_add() {
        s.push_str(&format!(
            "add rule inet fw4 accept_to_wan oifname \"{iface}\" counter accept comment \"qm_native\"\n"
        ));
    }
    Ok(s)
}

/// fw4 include (`/etc/nftables.d`, loaded inside `table inet fw4`) that re-creates the
/// native forward-accept rule on every `fw4 reload`/restart, whoever triggers it.
pub(crate) fn build_native_fw4_include(iface: &str) -> Result<String, String> {
    netlink::validate_managed_iface(iface)?;
    Ok(format!(
        "# Managed by cellcored (native dataplane). Keeps LAN -> {iface} forwarding across fw4 reloads.\n\
         chain accept_to_wan {{\n\
         \toifname \"{iface}\" counter accept comment \"qm_native\"\n\
         }}\n"
    ))
}

/// How the native table is (re)built inside the single nft transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NatTableMode {
    /// `add table` + `flush table`: rules are replaced, chains are kept.
    Flush,
    /// `add table` + `delete table` + `add table`: also drops objects such as a flowtable.
    Recreate,
}

/// One atomic nft script for the native table: MSS clamp, optional masquerade and,
/// when `flow_offload` is set, a software flowtable between `br-lan` and `iface`.
/// Loading it replaces the previous rules in the same transaction, so there is no
/// moment at which forwarding runs without NAT or the clamp.
pub(crate) fn build_native_nat_nft_script_ext(
    iface: &str,
    include_masq: bool,
    link_mtu: u32,
    flow_offload: bool,
    mode: NatTableMode,
) -> Result<String, String> {
    netlink::validate_managed_iface(iface)?;
    let mtu = link_mtu.clamp(1280, 1500);
    let mut s = match mode {
        NatTableMode::Flush => "add table inet qm_native_nat\n\
             flush table inet qm_native_nat\n"
            .to_string(),
        NatTableMode::Recreate => "add table inet qm_native_nat\n\
             delete table inet qm_native_nat\n\
             add table inet qm_native_nat\n"
            .to_string(),
    };
    if flow_offload {
        s.push_str(&format!(
            "add flowtable inet qm_native_nat qm_ft {{ hook ingress priority filter; devices = {{ \"br-lan\", \"{iface}\" }}; }}\n"
        ));
    }
    s.push_str(
        "add chain inet qm_native_nat forward { type filter hook forward priority mangle; policy accept; }\n",
    );
    if mtu < 1500 {
        let mss4 = mtu - 40;
        let mss6 = mtu - 60;
        s.push_str(&format!(
            "add rule inet qm_native_nat forward oifname \"{iface}\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > {mss4} tcp option maxseg size set {mss4}\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > {mss4} tcp option maxseg size set {mss4}\n\
             add rule inet qm_native_nat forward oifname \"{iface}\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > {mss6} tcp option maxseg size set {mss6}\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > {mss6} tcp option maxseg size set {mss6}\n"
        ));
    } else {
        s.push_str(&format!(
            "add rule inet qm_native_nat forward oifname \"{iface}\" tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1460 tcp option maxseg size set 1460\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1440 tcp option maxseg size set 1440\n"
        ));
    }
    if flow_offload {
        // After the clamp rules: SYNs are clamped first, only established flows are offloaded.
        s.push_str(&format!(
            "add rule inet qm_native_nat forward iifname \"br-lan\" oifname \"{iface}\" meta l4proto {{ tcp, udp }} ct state established flow add @qm_ft\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" oifname \"br-lan\" meta l4proto {{ tcp, udp }} ct state established flow add @qm_ft\n"
        ));
    }
    if include_masq {
        s.push_str(&format!(
            "add chain inet qm_native_nat postrouting {{ type nat hook postrouting priority srcnat + 10; policy accept; }}\n\
             add rule inet qm_native_nat postrouting oifname \"{iface}\" meta nfproto ipv4 masquerade\n"
        ));
    }
    Ok(s)
}

/// Why software flow offload is refused for this configuration, if it is.
pub(crate) fn flow_offload_refusal(preserve_ipa_offload: bool, ippt: bool, sfe_loaded: bool) -> Option<&'static str> {
    if preserve_ipa_offload {
        Some("flow offload not applied: IPA hardware offload (preserveIpaOffload) already carries forwarded flows")
    } else if ippt {
        Some("flow offload not applied: not supported together with IP Passthrough (ippt)")
    } else if sfe_loaded {
        Some("flow offload not applied: Qualcomm SFE fastpath is loaded")
    } else {
        None
    }
}

pub(crate) fn extract_qm_native_nft_handles(chain_text: &str) -> Vec<u64> {
    chain_text
        .lines()
        .filter(|line| line.contains("comment \"qm_native\""))
        .filter_map(|line| {
            line.split("# handle ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|n| n.parse::<u64>().ok())
        })
        .collect()
}

pub(crate) fn ipt_oif_covers_iface(rules_text: &str, iface: &str) -> bool {
    rules_text.lines().any(|line| {
        let toks: Vec<&str> = line.split_whitespace().collect();
        toks.windows(2).any(|w| w[0] == "-o" && w[1] == iface)
    })
}

pub(crate) fn ipt_tcpmss_covers_dir(rules_text: &str, dir_flag: &str, iface: &str) -> bool {
    rules_text.lines().any(|line| {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let has_dir = toks.windows(2).any(|w| w[0] == dir_flag && w[1] == iface);
        let has_tcpmss = toks.windows(2).any(|w| w[0] == "-j" && w[1] == "TCPMSS");
        has_dir && has_tcpmss
    })
}

/// Checks whether iptables/ip6tables `mangle FORWARD` rules cover TCPMSS clamping for `iface`
/// on both outbound (`-o`) and inbound (`-i`) paths (ignoring non-TCPMSS rules such as TTL/HL).
pub(crate) fn ipt_rules_cover_iface(rules_text: &str, iface: &str) -> bool {
    ipt_tcpmss_covers_dir(rules_text, "-o", iface)
        && ipt_tcpmss_covers_dir(rules_text, "-i", iface)
}

const NFT_BIN: &str = "/usr/sbin/nft";
const NATIVE_FW4_INCLUDE_PATH: &str = "/etc/nftables.d/30-cellcore-native-forward.nft";

fn native_nat_state_is_empty(st: &NativeNatState) -> bool {
    !(st.nft_table
        || st.fw4_forward
        || st.ipt_nat
        || st.ipt_forward
        || st.ip6t_forward
        || st.ipt_mss_out_arg.is_some()
        || st.ipt_mss_in_arg.is_some()
        || st.ip6t_mss_out_arg.is_some()
        || st.ip6t_mss_in_arg.is_some())
}

async fn nft_load(script: String) -> Result<(), String> {
    match run(NFT_BIN, &["-f", "-"], ExecOpts::new(5, 16 * KIB).stdin(script.into_bytes())).await {
        Ok(out) if out.ok() => Ok(()),
        Ok(out) => Err(out.err_summary("nft")),
        Err(e) => Err(format!("exec: {e}")),
    }
}

/// `None` when fw4's `accept_to_wan` chain cannot be read (fw4 not loaded): nothing to plan against.
async fn read_native_fw4_forward_plan(iface: &str) -> Option<Fw4ForwardPlan> {
    match run(NFT_BIN, &["-a", "list", "chain", "inet", "fw4", "accept_to_wan"], ExecOpts::new(5, 32 * KIB)).await {
        Ok(out) if out.ok() => Some(plan_native_fw4_forward(&out.stdout_str(), iface)),
        _ => None,
    }
}

fn remove_native_fw4_include() -> bool {
    fs::remove_file(crate::paths::p(NATIVE_FW4_INCLUDE_PATH)).is_ok()
}

/// Keep the fw4 include that re-creates the native forward-accept rule on every fw4
/// reload. Written only when its content changes, and only kept if `fw4 check` accepts
/// the resulting ruleset: a refused include is removed again, and the periodic heal
/// remains the (slower) way the rule comes back after a reload.
async fn ensure_native_fw4_include(nh: &mut NativeHandles, iface: &str, warnings: &mut Vec<String>) -> bool {
    let path = crate::paths::p(NATIVE_FW4_INCLUDE_PATH);
    let Some(dir) = Path::new(&path).parent().map(Path::to_path_buf) else {
        return false;
    };
    if !dir.is_dir() {
        return false;
    }
    let Ok(body) = build_native_fw4_include(iface) else {
        return false;
    };
    if fs::read_to_string(&path).is_ok_and(|cur| cur == body) {
        return true;
    }
    if nh.fw4_include_refused_for.as_deref() == Some(iface) {
        return false;
    }
    if let Err(e) = crate::state::atomic_write(Path::new(&path), body.as_bytes(), 0o644) {
        warnings.push(format!("native fw4 include: {e}"));
        return false;
    }
    let checked = match run("fw4", &["check"], ExecOpts::new(30, 64 * KIB)).await {
        Ok(out) if out.ok() => Ok(()),
        Ok(out) => Err(out.err_summary("fw4 check")),
        Err(e) => Err(format!("fw4 check: {e}")),
    };
    match checked {
        Ok(()) => {
            nh.fw4_include_refused_for = None;
            true
        }
        Err(e) => {
            let _ = fs::remove_file(&path);
            nh.fw4_include_refused_for = Some(iface.to_string());
            warnings.push(format!(
                "native fw4 include not installed ({e}); the forward rule is re-added by the periodic heal after a firewall reload"
            ));
            false
        }
    }
}

/// Install (or refresh) NAT, the MSS clamp and LAN -> WAN forward acceptance for `iface`.
///
/// On nftables everything goes in as ONE transaction: the native table is replaced, stale
/// `qm_native` accept rules are deleted and the current one is added, all or nothing.
/// Nothing is torn down first, so a refresh never opens a window in which forwarding
/// runs without masquerade or the clamp. A transaction rejected because fw4 reloaded
/// under it is retried once against the fresh chain; after that the table and the
/// forward rule are loaded as two transactions (still without deleting the table first).
/// The persistent fw4 include is handled separately by `sync_native_fw4_include`.
async fn apply_native_nat(
    nh: &mut NativeHandles,
    iface: &str,
    want_masq: bool,
    link_mtu: u32,
    want_flow_offload: bool,
    warnings: &mut Vec<String>,
) {
    if let Err(e) = netlink::validate_managed_iface(iface) {
        warnings.push(format!("native NAT skipped: {e}"));
        return;
    }
    let mtu = link_mtu.clamp(1280, 1500);
    if Path::new(&crate::paths::p(NFT_BIN)).exists() {
        apply_native_nat_nft(nh, iface, want_masq, mtu, want_flow_offload, warnings).await;
    } else if Path::new(&crate::paths::p("/usr/sbin/iptables")).exists() {
        apply_native_nat_iptables(nh, iface, want_masq, mtu, warnings).await;
    }
}

async fn apply_native_nat_nft(
    nh: &mut NativeHandles,
    iface: &str,
    want_masq: bool,
    mtu: u32,
    want_flow_offload: bool,
    warnings: &mut Vec<String>,
) {
    let prev = nh.native_nat.take();
    let mut st = NativeNatState {
        iface: iface.to_string(),
        link_mtu: mtu,
        ..Default::default()
    };
    let include_masq = if want_masq {
        let covered = match run(NFT_BIN, &["list", "chain", "inet", "fw4", "srcnat"], ExecOpts::new(5, 32 * KIB)).await {
            Ok(out) if out.ok() => fw4_chain_covers_iface(&out.stdout_str(), iface),
            _ => false,
        };
        !covered
    } else {
        false
    };
    let mut plan = read_native_fw4_forward_plan(iface).await;
    let ops_for = |plan: &Option<Fw4ForwardPlan>| {
        plan.as_ref()
            .and_then(|p| build_native_fw4_forward_ops(p, iface).ok())
            .unwrap_or_default()
    };
    let mut fwd_ops = ops_for(&plan);
    // A flowtable that stays as it is can be kept across a rule refresh; anything else
    // (first load, interface change, flowtable going away) rebuilds the table in place.
    let keep_flowtable = want_flow_offload
        && prev.as_ref().is_some_and(|p| p.flow_offload && p.iface == iface);
    let mode = if keep_flowtable { NatTableMode::Flush } else { NatTableMode::Recreate };

    let mut fwd_done = false;
    let mut first_err = None;
    match build_native_nat_nft_script_ext(iface, include_masq, mtu, want_flow_offload, mode) {
        Ok(script) => match nft_load(format!("{script}{fwd_ops}")).await {
            Ok(()) => {
                st.nft_table = true;
                st.flow_offload = want_flow_offload;
                fwd_done = true;
            }
            Err(e) => {
                // The rule handles come from a listing read before the load. If fw4 reloaded
                // in between they are gone and the kernel rejects the whole transaction:
                // read the chain again and, if it changed, send the same transaction once more.
                let fresh = read_native_fw4_forward_plan(iface).await;
                let fresh_ops = ops_for(&fresh);
                if fresh_ops != fwd_ops {
                    plan = fresh;
                    fwd_ops = fresh_ops;
                    match nft_load(format!("{script}{fwd_ops}")).await {
                        Ok(()) => {
                            st.nft_table = true;
                            st.flow_offload = want_flow_offload;
                            fwd_done = true;
                        }
                        Err(e2) => first_err = Some(e2),
                    }
                } else {
                    first_err = Some(e);
                }
            }
        },
        Err(e) => warnings.push(format!("native NAT/MSS script: {e}")),
    }
    if let Some(err) = first_err {
        if want_flow_offload {
            warnings.push(format!(
                "flow offload not applied (flowtable refused: {err}); forwarding uses the standard path"
            ));
            if let Ok(script) =
                build_native_nat_nft_script_ext(iface, include_masq, mtu, false, NatTableMode::Recreate)
                && nft_load(format!("{script}{fwd_ops}")).await.is_ok()
            {
                st.nft_table = true;
                fwd_done = true;
            }
        }
        if !st.nft_table {
            // Step-by-step fallback: the table by itself, then the forward rule by itself.
            // The table script replaces the old table inside its own transaction, so an
            // existing masquerade/clamp stays in force until the new one is loaded.
            match build_native_nat_nft_script_ext(iface, include_masq, mtu, false, NatTableMode::Recreate) {
                Ok(script) => match nft_load(script).await {
                    Ok(()) => st.nft_table = true,
                    Err(e) => warnings.push(format!("native NAT/MSS nft: {e} (transaction: {err})")),
                },
                Err(e) => warnings.push(format!("native NAT/MSS script: {e}")),
            }
            plan = read_native_fw4_forward_plan(iface).await;
            if let Some(p) = plan.as_ref() {
                match build_native_fw4_forward_ops(p, iface) {
                    Ok(ops) if ops.is_empty() => fwd_done = true,
                    Ok(ops) => match nft_load(ops).await {
                        Ok(()) => fwd_done = true,
                        Err(e) => warnings.push(format!("native fw4 forward: {e}")),
                    },
                    Err(e) => warnings.push(format!("native fw4 forward: {e}")),
                }
            }
        }
    }

    match plan.as_ref() {
        Some(p) => {
            st.fw4_forward = p.native_owned() && (fwd_done || p.native_present);
            // Writing the include is left to `sync_native_fw4_include`, after the route.
            if !st.fw4_forward && p.covered_by_fw4 {
                remove_native_fw4_include();
            }
        }
        // fw4 is not loaded right now: leave the include alone, the heal re-evaluates.
        None => st.fw4_forward = prev.as_ref().is_some_and(|p| p.fw4_forward && p.iface == iface),
    }

    nh.native_nat = if native_nat_state_is_empty(&st) { prev } else { Some(st) };
}

/// Bring the persistent fw4 include in line with the applied forward rule. Kept out of
/// `apply_native_nat` because that runs before the default route is installed and
/// `fw4 check` renders and validates the whole ruleset (seconds, 30 s if fw4 hangs):
/// callers run this once the bearer is already forwarding.
async fn sync_native_fw4_include(nh: &mut NativeHandles, warnings: &mut Vec<String>) {
    let Some(iface) = nh
        .native_nat
        .as_ref()
        .filter(|st| st.fw4_forward)
        .map(|st| st.iface.clone())
    else {
        return;
    };
    ensure_native_fw4_include(nh, &iface, warnings).await;
}

async fn apply_native_nat_iptables(
    nh: &mut NativeHandles,
    iface: &str,
    want_masq: bool,
    mtu: u32,
    warnings: &mut Vec<String>,
) {
    let ipt_bin = "/usr/sbin/iptables";
    let ip6t_bin = "/usr/sbin/ip6tables";
    // Rules are only removed when they would be wrong (other interface or MTU). Otherwise
    // what is already installed stays in place and only missing rules are appended.
    let reusable = nh
        .native_nat
        .as_ref()
        .is_some_and(|p| p.iface == iface && p.link_mtu == mtu && !p.nft_table);
    if !reusable {
        teardown_native_nat(nh, warnings).await;
    }
    let mut st = nh.native_nat.take().unwrap_or_else(|| NativeNatState {
        iface: iface.to_string(),
        link_mtu: mtu,
        ..Default::default()
    });
    if !want_masq && st.ipt_nat {
        let _ = run(
            ipt_bin,
            &["-t", "nat", "-D", "POSTROUTING", "-o", iface, "-m", "comment", "--comment", "qm_native", "-j", "MASQUERADE"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
        st.ipt_nat = false;
    }

    {
        if want_masq
            && let Ok(out) = run(ipt_bin, &["-t", "nat", "-S", "POSTROUTING"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
            && !ipt_oif_covers_iface(&out.stdout_str(), iface)
        {
            match run(
                ipt_bin,
                &["-t", "nat", "-A", "POSTROUTING", "-o", iface, "-m", "comment", "--comment", "qm_native", "-j", "MASQUERADE"],
                ExecOpts::new(5, 16 * KIB),
            )
            .await
            {
                Ok(r) if r.ok() => st.ipt_nat = true,
                Ok(r) => warnings.push(format!("native NAT iptables: {}", r.err_summary("iptables"))),
                Err(e) => warnings.push(format!("native NAT iptables exec: {e}")),
            }
        }
        if let Ok(out) = run(ipt_bin, &["-t", "filter", "-S", "zone_wan_dest_accept"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
            && !ipt_oif_covers_iface(&out.stdout_str(), iface)
        {
            match run(
                ipt_bin,
                &["-t", "filter", "-A", "zone_wan_dest_accept", "-o", iface, "-m", "comment", "--comment", "qm_native", "-j", "ACCEPT"],
                ExecOpts::new(5, 16 * KIB),
            )
            .await
            {
                Ok(r) if r.ok() => st.ipt_forward = true,
                Ok(r) => warnings.push(format!("native forward iptables: {}", r.err_summary("iptables"))),
                Err(e) => warnings.push(format!("native forward iptables exec: {e}")),
            }
        }
        if Path::new(&crate::paths::p(ip6t_bin)).exists()
            && let Ok(out) = run(ip6t_bin, &["-t", "filter", "-S", "zone_wan_dest_accept"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
            && !ipt_oif_covers_iface(&out.stdout_str(), iface)
        {
            match run(
                ip6t_bin,
                &["-t", "filter", "-A", "zone_wan_dest_accept", "-o", iface, "-m", "comment", "--comment", "qm_native", "-j", "ACCEPT"],
                ExecOpts::new(5, 16 * KIB),
            )
            .await
            {
                Ok(r) if r.ok() => st.ip6t_forward = true,
                Ok(r) => warnings.push(format!("native forward ip6tables: {}", r.err_summary("ip6tables"))),
                Err(e) => warnings.push(format!("native forward ip6tables exec: {e}")),
            }
        }
        if let Ok(out) = run(ipt_bin, &["-t", "mangle", "-S", "FORWARD"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
        {
            let rules = out.stdout_str();
            let need_out = !ipt_tcpmss_covers_dir(&rules, "-o", iface);
            let need_in = !ipt_tcpmss_covers_dir(&rules, "-i", iface);
            if mtu < 1500 {
                let mss4 = (mtu - 40).to_string();
                if need_out {
                    let r_out = run(
                        ipt_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", &mss4],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_out.is_ok_and(|r| r.ok()) {
                        st.ipt_mss_out_arg = Some(mss4.clone());
                    }
                }
                if need_in {
                    let r_in = run(
                        ipt_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-i", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", &mss4],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_in.is_ok_and(|r| r.ok()) {
                        st.ipt_mss_in_arg = Some(mss4);
                    }
                }
            } else {
                if need_out {
                    let r_out = run(
                        ipt_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_out.is_ok_and(|r| r.ok()) {
                        st.ipt_mss_out_arg = Some("pmtu".into());
                    }
                }
                if need_in {
                    let r_in = run(
                        ipt_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-i", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_in.is_ok_and(|r| r.ok()) {
                        st.ipt_mss_in_arg = Some("pmtu".into());
                    }
                }
            }
        }
        if Path::new(&crate::paths::p(ip6t_bin)).exists()
            && let Ok(out) = run(ip6t_bin, &["-t", "mangle", "-S", "FORWARD"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
        {
            let rules = out.stdout_str();
            let need_out = !ipt_tcpmss_covers_dir(&rules, "-o", iface);
            let need_in = !ipt_tcpmss_covers_dir(&rules, "-i", iface);
            if mtu < 1500 {
                let mss6 = (mtu - 60).to_string();
                if need_out {
                    let r_out = run(
                        ip6t_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", &mss6],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_out.is_ok_and(|r| r.ok()) {
                        st.ip6t_mss_out_arg = Some(mss6.clone());
                    }
                }
                if need_in {
                    let r_in = run(
                        ip6t_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-i", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", &mss6],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_in.is_ok_and(|r| r.ok()) {
                        st.ip6t_mss_in_arg = Some(mss6);
                    }
                }
            } else {
                if need_out {
                    let r_out = run(
                        ip6t_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_out.is_ok_and(|r| r.ok()) {
                        st.ip6t_mss_out_arg = Some("pmtu".into());
                    }
                }
                if need_in {
                    let r_in = run(
                        ip6t_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-i", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_in.is_ok_and(|r| r.ok()) {
                        st.ip6t_mss_in_arg = Some("pmtu".into());
                    }
                }
            }
        }
    }

    if !native_nat_state_is_empty(&st) {
        nh.native_nat = Some(st);
    }
}

async fn delete_ipt_mss_rule(bin: &str, dir_flag: &str, iface: &str, mss_arg: &str) {
    if mss_arg == "pmtu" {
        let _ = run(
            bin,
            &["-t", "mangle", "-D", "FORWARD", dir_flag, iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    } else {
        let _ = run(
            bin,
            &["-t", "mangle", "-D", "FORWARD", dir_flag, iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", mss_arg],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    }
}

async fn teardown_native_nat(nh: &mut NativeHandles, warnings: &mut Vec<String>) {
    let Some(st) = nh.native_nat.take() else {
        return;
    };
    let nft_bin = "/usr/sbin/nft";
    let ipt_bin = "/usr/sbin/iptables";
    let ip6t_bin = "/usr/sbin/ip6tables";
    if st.nft_table || st.flow_offload {
        let _ = run(nft_bin, &["delete", "table", "inet", "qm_native_nat"], ExecOpts::new(5, 16 * KIB)).await;
    }
    if st.fw4_forward {
        match run(nft_bin, &["-a", "list", "chain", "inet", "fw4", "accept_to_wan"], ExecOpts::new(5, 32 * KIB)).await {
            Ok(out) if out.ok() => {
                for h in extract_qm_native_nft_handles(&out.stdout_str()) {
                    let hs = h.to_string();
                    match run(
                        nft_bin,
                        &["delete", "rule", "inet", "fw4", "accept_to_wan", "handle", &hs],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await
                    {
                        Ok(r) if !r.ok() => warnings.push(format!("delete fw4 rule {hs}: {}", r.err_summary("nft"))),
                        Err(e) => warnings.push(format!("delete fw4 rule {hs}: {e}")),
                        _ => {}
                    }
                }
            }
            Ok(out) => warnings.push(format!("list fw4 accept_to_wan: {}", out.err_summary("nft"))),
            Err(e) => warnings.push(format!("list fw4 accept_to_wan exec: {e}")),
        }
    }
    if st.ipt_nat {
        let _ = run(
            ipt_bin,
            &["-t", "nat", "-D", "POSTROUTING", "-o", &st.iface, "-m", "comment", "--comment", "qm_native", "-j", "MASQUERADE"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    }
    if st.ipt_forward {
        let _ = run(
            ipt_bin,
            &["-t", "filter", "-D", "zone_wan_dest_accept", "-o", &st.iface, "-m", "comment", "--comment", "qm_native", "-j", "ACCEPT"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    }
    if st.ip6t_forward {
        let _ = run(
            ip6t_bin,
            &["-t", "filter", "-D", "zone_wan_dest_accept", "-o", &st.iface, "-m", "comment", "--comment", "qm_native", "-j", "ACCEPT"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    }
    if let Some(ref mss_arg) = st.ipt_mss_out_arg {
        delete_ipt_mss_rule(ipt_bin, "-o", &st.iface, mss_arg).await;
    }
    if let Some(ref mss_arg) = st.ipt_mss_in_arg {
        delete_ipt_mss_rule(ipt_bin, "-i", &st.iface, mss_arg).await;
    }
    if let Some(ref mss_arg) = st.ip6t_mss_out_arg {
        delete_ipt_mss_rule(ip6t_bin, "-o", &st.iface, mss_arg).await;
    }
    if let Some(ref mss_arg) = st.ip6t_mss_in_arg {
        delete_ipt_mss_rule(ip6t_bin, "-i", &st.iface, mss_arg).await;
    }
}

/// Parse `iptables -S <chain>` output and build `-D ...` delete argv lists for any
/// orphaned rules carrying `--comment qm_native` (or `--comment "qm_native"`).
pub(crate) fn extract_qm_native_ipt_delete_args(rules_text: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for line in rules_text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("-A ") {
            continue;
        }
        if !trimmed.contains("--comment qm_native") && !trimmed.contains("--comment \"qm_native\"") {
            continue;
        }
        let mut args = Vec::new();
        for tok in trimmed.split_whitespace() {
            let clean = tok.trim_matches('"');
            if args.is_empty() && clean == "-A" {
                args.push("-D".to_string());
            } else {
                args.push(clean.to_string());
            }
        }
        if args.len() >= 2 {
            out.push(args);
        }
    }
    out
}

/// Remove any orphaned `qm_native` nftables / iptables / ip6tables rules left behind
/// by a previous crash before re-applying or restoring vendor mode (all non-blocking).
pub(crate) async fn cleanup_orphaned_native_firewall_rules(warnings: &mut Vec<String>, leaving_native: bool) {
    let nft_bin = "/usr/sbin/nft";
    if leaving_native {
        // Native mode is being left: fw4 must stop re-creating the forward rule on reload.
        remove_native_fw4_include();
    }
    let ipt_bin = "/usr/sbin/iptables";
    let ip6t_bin = "/usr/sbin/ip6tables";

    if Path::new(&crate::paths::p(nft_bin)).exists() {
        let _ = run(nft_bin, &["delete", "table", "inet", "qm_native_nat"], ExecOpts::new(5, 16 * KIB)).await;
        if let Ok(out) = run(nft_bin, &["-a", "list", "chain", "inet", "fw4", "accept_to_wan"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
        {
            for h in extract_qm_native_nft_handles(&out.stdout_str()) {
                let hs = h.to_string();
                if let Ok(r) = run(
                    nft_bin,
                    &["delete", "rule", "inet", "fw4", "accept_to_wan", "handle", &hs],
                    ExecOpts::new(5, 16 * KIB),
                )
                .await
                    && !r.ok()
                {
                    warnings.push(format!("orphan fw4 handle {hs}: {}", r.err_summary("nft")));
                }
            }
        }
    }

    for (bin, table, chain) in [
        (ipt_bin, "nat", "POSTROUTING"),
        (ipt_bin, "filter", "zone_wan_dest_accept"),
        (ipt_bin, "mangle", "FORWARD"),
        (ip6t_bin, "filter", "zone_wan_dest_accept"),
        (ip6t_bin, "mangle", "FORWARD"),
    ] {
        if !Path::new(&crate::paths::p(bin)).exists() {
            continue;
        }
        if let Ok(out) = run(bin, &["-t", table, "-S", chain], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
        {
            for del_tail in extract_qm_native_ipt_delete_args(&out.stdout_str()) {
                let mut argv: Vec<&str> = vec!["-t", table];
                argv.extend(del_tail.iter().map(String::as_str));
                let _ = run(bin, &argv, ExecOpts::new(5, 16 * KIB)).await;
            }
        }
    }
}

/// Put back whatever part of the native firewall state is missing, and nothing else:
/// a lost forward-accept rule (fw4 reload) is re-added by itself, without touching the
/// NAT/MSS table; the table is only reloaded when it is gone or the MTU changed.
async fn heal_native_firewall_if_needed(
    nh: &mut NativeHandles,
    iface: &str,
    want_masq: bool,
    link_mtu: u32,
    want_flow_offload: bool,
    warnings: &mut Vec<String>,
) -> bool {
    let ipt_bin = "/usr/sbin/iptables";
    let ip6t_bin = "/usr/sbin/ip6tables";
    let mtu_changed = nh
        .native_nat
        .as_ref()
        .is_some_and(|st| st.link_mtu != link_mtu.clamp(1280, 1500));
    if Path::new(&crate::paths::p(NFT_BIN)).exists() {
        let table_missing = run(NFT_BIN, &["list", "table", "inet", "qm_native_nat"], ExecOpts::new(5, 16 * KIB))
            .await
            .is_ok_and(|o| !o.ok());
        if table_missing || mtu_changed {
            apply_native_nat(nh, iface, want_masq, link_mtu, want_flow_offload, warnings).await;
            sync_native_fw4_include(nh, warnings).await;
            return true;
        }
        let Some(plan) = read_native_fw4_forward_plan(iface).await else {
            return false;
        };
        let ops = match build_native_fw4_forward_ops(&plan, iface) {
            Ok(ops) => ops,
            Err(e) => {
                warnings.push(format!("native fw4 forward: {e}"));
                return false;
            }
        };
        let mut healed = false;
        let mut owned = plan.native_owned() && plan.native_present;
        if !ops.is_empty() {
            match nft_load(ops).await {
                Ok(()) => {
                    healed = true;
                    owned = plan.native_owned();
                }
                Err(e) => warnings.push(format!("native fw4 forward: {e}")),
            }
        }
        if owned {
            ensure_native_fw4_include(nh, iface, warnings).await;
        } else if plan.covered_by_fw4 {
            remove_native_fw4_include();
        }
        if let Some(st) = nh.native_nat.as_mut() {
            st.fw4_forward = owned;
        }
        return healed;
    }
    let missing = if Path::new(&crate::paths::p(ipt_bin)).exists() {
        let fwd_missing = match run(ipt_bin, &["-t", "filter", "-S", "zone_wan_dest_accept"], ExecOpts::new(5, 32 * KIB)).await {
            Ok(o) if o.ok() => !ipt_oif_covers_iface(&o.stdout_str(), iface),
            _ => false,
        };
        let fwd6_missing = if Path::new(&crate::paths::p(ip6t_bin)).exists() {
            match run(ip6t_bin, &["-t", "filter", "-S", "zone_wan_dest_accept"], ExecOpts::new(5, 32 * KIB)).await {
                Ok(o) if o.ok() => !ipt_oif_covers_iface(&o.stdout_str(), iface),
                _ => false,
            }
        } else {
            false
        };
        let mss_missing = match run(ipt_bin, &["-t", "mangle", "-S", "FORWARD"], ExecOpts::new(5, 32 * KIB)).await {
            Ok(o) if o.ok() => !ipt_rules_cover_iface(&o.stdout_str(), iface),
            _ => false,
        };
        let mss6_missing = if Path::new(&crate::paths::p(ip6t_bin)).exists() {
            match run(ip6t_bin, &["-t", "mangle", "-S", "FORWARD"], ExecOpts::new(5, 32 * KIB)).await {
                Ok(o) if o.ok() => !ipt_rules_cover_iface(&o.stdout_str(), iface),
                _ => false,
            }
        } else {
            false
        };
        fwd_missing || fwd6_missing || mss_missing || mss6_missing
    } else {
        false
    };
    if missing || mtu_changed {
        // The iptables path appends only the rules that are absent.
        apply_native_nat(nh, iface, want_masq, link_mtu, want_flow_offload, warnings).await;
    }
    missing || mtu_changed
}

fn apply_iface_rps_high_throughput(iface: &str) {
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

async fn ensure_native_rmnet_link(
    state: &AppState,
    cfg: &DataplaneConfig,
    nh: &mut NativeHandles,
    warnings: &mut Vec<String>,
) {
    if let Some(prev_iface) = nh.created_rmnet_iface.clone()
        && prev_iface != cfg.iface
        && nh.last_resolved_iface.as_deref() != Some(prev_iface.as_str())
    {
        let del_iface = prev_iface.clone();
        if let Ok(Ok(())) =
            tokio::task::spawn_blocking(move || netlink::delete_rmnet_link(&del_iface)).await
        {
            state.push_daemon_log(format!(
                "dataplane: deleted previously created rmnet link {prev_iface}"
            ));
        }
        nh.created_rmnet_iface = None;
    }

    let iface = cfg.iface.clone();
    let mux_id = cfg.mux_id;
    let high_tput = cfg.kernel_tuning == KernelTuningProfile::HighThroughput;
    let res = tokio::task::spawn_blocking(move || {
        let links = netlink::list_links()?;
        if netlink::resolve_rmnet_link(&links, &iface, mux_id).is_some() {
            return Ok::<_, String>(None);
        }
        let (link, created) = netlink::create_rmnet_link("rmnet_ipa0", &iface, u16::from(mux_id))?;
        if created && high_tput {
            apply_iface_rps_high_throughput(&link.name);
        }
        Ok(Some((link, created)))
    })
    .await;

    match res {
        Ok(Ok(Some((link, created)))) => {
            if created {
                nh.created_rmnet_iface = Some(link.name.clone());
                state.push_daemon_log(format!(
                    "dataplane: created rmnet link {} (mux_id={}, ifindex={}) on rmnet_ipa0",
                    link.name, cfg.mux_id, link.ifindex
                ));
            }
        }
        Ok(Ok(None)) => {}
        Ok(Err(e)) => warnings.push(format!("create rmnet link {}: {e}", cfg.iface)),
        Err(e) => warnings.push(format!("create rmnet link {} task panicked: {e}", cfg.iface)),
    }
}

async fn stop_vendor_cm_daemons() {
    for init in [
        "/etc/init.d/QCMAP_ConnectionManagerd.init",
        "/etc/init.d/netmgrd",
        "/etc/init.d/QCMAP_ConnectionManager",
    ] {
        let p = crate::paths::p(init);
        if Path::new(&p).exists() {
            let _ = run(init, &["stop"], ExecOpts::new(15, 16 * KIB)).await;
        }
    }
}

async fn start_vendor_cm_daemons() {
    for init in [
        "/etc/init.d/netmgrd",
        "/etc/init.d/QCMAP_ConnectionManagerd.init",
        "/etc/init.d/QCMAP_ConnectionManager",
    ] {
        let p = crate::paths::p(init);
        if Path::new(&p).exists() {
            let _ = run(init, &["start"], ExecOpts::new(15, 16 * KIB)).await;
        }
    }
}

async fn teardown_ipa_and_routes(
    nh: &mut NativeHandles,
    iface: &str,
    prev: &AppliedCfgSig,
    tear_v4: bool,
    tear_v6: bool,
    warnings: &mut Vec<String>,
) {
    let table = prev.route_table;
    if tear_v4 && nh.ipa_ippt_active {
        let args = build_ipa_ippass_disable_args(&prev.ippt_dev_type, prev.ippt_vlan, iface);
        if let Err(e) = run_ipa_cli(&args).await {
            warnings.push(e);
        }
        nh.ipa_ippt_active = false;
        nh.ipa_ippt_mac = None;
    }
    if tear_v4
        && (nh.ippt_dnsmasq_active || Path::new(&crate::paths::p(IPPT_DNSMASQ_CONF_PATH)).exists())
    {
        if let Err(e) = remove_ippt_dnsmasq_conf().await {
            warnings.push(e);
        }
        nh.ippt_dnsmasq_active = false;
    }
    if tear_v6 && nh.ipa_v6_sharing_prefix.take().is_some() {
        let args = build_ipa_v6_sharing_disable_args(iface);
        if let Err(e) = run_ipa_cli(&args).await {
            warnings.push(e);
        }
    }

    let dns_v6 = if tear_v6 {
        std::mem::take(&mut nh.v6_dns_routes)
    } else {
        Vec::new()
    };
    let ippt_v4 = if tear_v4 { nh.ippt_host_ip.take() } else { None };
    if !dns_v6.is_empty() || ippt_v4.is_some() {
        let tear_iface = iface.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(links) = netlink::list_links() {
                if !dns_v6.is_empty()
                    && let Some(link) = links.iter().find(|l| l.name == tear_iface)
                {
                    for dst in dns_v6 {
                        let _ = netlink::del_host_route_v6(&tear_iface, link.ifindex, dst, table);
                    }
                }
                if let Some(ip) = ippt_v4
                    && let Some(br) = links.iter().find(|l| l.name == "br-lan")
                {
                    let _ = netlink::del_passthrough_host_route_v4("br-lan", br.ifindex, ip, table);
                }
            }
        })
        .await;
    }
}

/// Whether a refresh of the native firewall state replaces it in place (one nft
/// transaction) so that it must not be torn down first. Only the nftables path does;
/// the iptables rules are added one by one and are removed before a re-apply.
fn native_nat_refresh_is_atomic() -> bool {
    Path::new(&crate::paths::p(NFT_BIN)).exists()
}

/// Undo IPA, host-route and (optionally) DNS state of the last apply. `keep_nat` leaves
/// NAT, MSS clamp and the forward-accept rule in place: used when the bearer stays up
/// and the same pass re-applies them, so LAN traffic never sees a window without them.
async fn teardown_ipa_and_dns(
    nh: &mut NativeHandles,
    cfg: &DataplaneConfig,
    restore_dns: bool,
    keep_nat: bool,
    warnings: &mut Vec<String>,
) {
    if !keep_nat {
        teardown_native_nat(nh, warnings).await;
    }

    let prev = nh
        .last_applied_sig
        .take()
        .unwrap_or_else(|| AppliedCfgSig::from(cfg));
    let iface = nh.last_resolved_iface.take().unwrap_or_else(|| prev.iface.clone());

    teardown_ipa_and_routes(nh, &iface, &prev, true, true, warnings).await;

    if restore_dns {
        nh.applied_dns.clear();
        if let Err(e) = restore_native_dns(&mut nh.saved_resolv).await {
            warnings.push(format!("restore native DNS: {e}"));
        }
    }
}

/// `remove_fw4_include`: false only when native mode restarts the bearer on the same
/// interface, where the validated include is still correct and is kept.
async fn teardown_native_handles(
    state: &AppState,
    nh: &mut NativeHandles,
    cfg: &DataplaneConfig,
    remove_fw4_include: bool,
) {
    NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
    set_wds_family_usable(false, None);
    set_wds_family_usable(true, None);
    nh.v4_usable = None;
    nh.v6_usable = None;
    nh.v4_probe_failures = 0;
    nh.v6_probe_failures = 0;
    nh.last_liveness_probe_ms = 0;
    nh.last_wds_stats_ms = 0;
    nh.wds_tx_drops = None;
    nh.wds_rx_drops = None;
    nh.wds_tx_overflows = None;
    nh.wds_rx_overflows = None;
    nh.prev_v6_prefix = None;
    let iface = nh
        .last_resolved_iface
        .clone()
        .or_else(|| nh.last_applied_sig.as_ref().map(|s| s.iface.clone()))
        .unwrap_or_else(|| cfg.iface.clone());
    let table = nh
        .last_applied_sig
        .as_ref()
        .map(|s| s.route_table)
        .unwrap_or(cfg.route_table);

    let mut warnings = Vec::new();
    teardown_ipa_and_dns(nh, cfg, true, false, &mut warnings).await;
    cleanup_orphaned_native_firewall_rules(&mut warnings, remove_fw4_include).await;
    if remove_fw4_include {
        nh.fw4_include_refused_for = None;
    }
    nh.last_tuned_iface = None;
    nh.v4_zombie_pending = false;
    nh.v6_zombie_pending = false;
    nh.force_reapply_v4 = false;
    nh.force_reapply_v6 = false;
    nh.drift_recheck_at_ms = 0;

    if let (Some(cli), Some(hdl)) = (&nh.v4_client, nh.v4_handle.take()) {
        let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
    }
    if let (Some(cli), Some(hdl)) = (&nh.v6_client, nh.v6_handle.take()) {
        let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
    }
    nh.v4_client = None;
    nh.v6_client = None;
    nh.last_v4_ip = None;
    nh.last_v6_ip = None;
    nh.last_v6_key = None;
    nh.last_applied_v4_ip = None;
    nh.last_applied_v6_ip = None;
    nh.last_applied_v6_key = None;
    nh.last_link_mtu = 1500;
    nh.last_applied_sig = None;
    nh.last_resolved_iface = None;
    nh.v4_backoff.reset();
    nh.v6_backoff.reset();
    nh.v4_next_retry_ms = 0;
    nh.v6_next_retry_ms = 0;
    nh.v4_last_error = None;
    nh.v6_last_error = None;
    nh.netlink_backoff.reset();

    flush_rmnet_stale_state(iface, table).await;

    if let Some(created_iface) = nh.created_rmnet_iface.take() {
        let del = created_iface.clone();
        match tokio::task::spawn_blocking(move || netlink::delete_rmnet_link(&del)).await {
            Ok(Ok(())) => {
                state.push_daemon_log(format!(
                    "dataplane: deleted daemon-created rmnet link {created_iface}"
                ));
            }
            Ok(Err(e)) => {
                state.push_daemon_log(format!(
                    "dataplane: delete rmnet link {created_iface}: {e}"
                ));
            }
            Err(e) => {
                state.push_daemon_log(format!(
                    "dataplane: delete rmnet link {created_iface} panicked: {e}"
                ));
            }
        }
    }
}

async fn refresh_netlink_into(snap: &mut DataplaneSnapshot, managed_iface: &str) {
    match dump_netlink_filtered(managed_iface).await {
        Ok((links, addrs, routes)) => {
            snap.links = links;
            snap.addrs = addrs;
            snap.routes = routes;
        }
        Err(e) => snap.warnings.push(format!("netlink probe: {e}")),
    }
}

#[derive(Default)]
struct ProbeHandles {
    dms: Option<Arc<QrtrServiceClient>>,
    uim: Option<Arc<QrtrServiceClient>>,
    nas: Option<Arc<QrtrServiceClient>>,
    wda: Option<Arc<QrtrServiceClient>>,
    wds_probe: Option<Arc<QrtrServiceClient>>,
    nas_ind_registered: bool,
    device_rev: Option<String>,
    wda_format: Option<WdaDataFormat>,
    wda_ep: Option<(u32, u32)>,
    profiles: Vec<WdsProfileSummary>,
    profiles_source: Option<String>,
    profiles_fetched_at: u64,
}

impl ProbeHandles {
    fn clear_on_ssr(&mut self) {
        self.dms = None;
        self.uim = None;
        self.nas = None;
        self.wda = None;
        self.wds_probe = None;
        self.nas_ind_registered = false;
        self.device_rev = None;
        self.wda_format = None;
        self.wda_ep = None;
        self.profiles_fetched_at = 0;
    }
}

fn is_transport_err(e: &QmiError) -> bool {
    matches!(e, QmiError::Io(_) | QmiError::Timeout | QmiError::Ssr)
}

async fn ensure_probe_client(
    slot: &mut Option<Arc<QrtrServiceClient>>,
    bus: &Arc<QrtrBus>,
    service: u32,
    tag: &'static str,
    ind_tx: &mpsc::Sender<QmiIndication>,
    wait: Duration,
) -> Option<Arc<QrtrServiceClient>> {
    if let Some(c) = slot.as_ref().filter(|c| c.is_alive()) {
        return Some(Arc::clone(c));
    }
    *slot = None;
    if let Ok(c) = bus.open_service(service, tag, ind_tx.clone(), wait).await {
        *slot = Some(Arc::clone(&c));
        return Some(c);
    }
    None
}

/// Read-only QMI telemetry for the snapshot. Each service has its own client socket,
/// so the five groups run concurrently: a pass costs the slowest group, not their sum.
async fn probe_readonly_qmi(
    bus: &Arc<QrtrBus>,
    ind_tx: &mpsc::Sender<QmiIndication>,
    ph: &mut ProbeHandles,
    snap: &mut DataplaneSnapshot,
    cfg: &DataplaneConfig,
) {
    let wait = Duration::from_secs(2);
    let ProbeHandles {
        dms: ph_dms,
        uim: ph_uim,
        nas: ph_nas,
        wda: ph_wda,
        wds_probe: ph_wds,
        nas_ind_registered,
        device_rev,
        wda_format,
        wda_ep,
        profiles,
        profiles_source,
        profiles_fetched_at,
    } = ph;
    let want_ep = (cfg.ep_type, cfg.ep_iface_id);
    let need_profiles = *profiles_fetched_at == 0 || now_secs().saturating_sub(*profiles_fetched_at) >= 600;
    let need_coexist_wds = cfg.mode == DataplaneMode::Coexist;

    let dms_fut = async {
        let mut have_client = false;
        let mut operating_mode = None;
        if let Some(dms_c) = ensure_probe_client(ph_dms, bus, SVC_DMS, "DMS", ind_tx, wait).await {
            have_client = true;
            if device_rev.is_none() {
                match dms::get_device_rev_id(dms_c.as_ref()).await {
                    Ok(rev) => *device_rev = Some(rev),
                    Err(ref e) if is_transport_err(e) => *ph_dms = None,
                    Err(_) => {}
                }
            }
            if ph_dms.is_some() {
                match dms::get_operating_mode(dms_c.as_ref()).await {
                    Ok(om) => operating_mode = Some(om.as_str().to_string()),
                    Err(ref e) if is_transport_err(e) => *ph_dms = None,
                    Err(_) => {}
                }
            }
        }
        (have_client, operating_mode)
    };
    let uim_fut = async {
        let mut card = None;
        if let Some(uim_c) = ensure_probe_client(ph_uim, bus, SVC_UIM, "UIM", ind_tx, wait).await {
            match uim::get_card_status(uim_c.as_ref()).await {
                Ok(cs) => card = Some(cs),
                Err(ref e) if is_transport_err(e) => *ph_uim = None,
                Err(_) => {}
            }
        }
        card
    };
    let nas_fut = async {
        let mut sys_info = None;
        let mut signal = None;
        let mut bands = None;
        let nas_was_none = ph_nas.as_ref().filter(|c| c.is_alive()).is_none();
        if let Some(nas_c) = ensure_probe_client(ph_nas, bus, SVC_NAS, "NAS", ind_tx, wait).await {
            if nas_was_none || !*nas_ind_registered {
                let _ = nas::register_sys_info_ind(nas_c.as_ref()).await;
                *nas_ind_registered = true;
            }
            match nas::get_sys_info(nas_c.as_ref()).await {
                Ok(sys) => sys_info = Some(sys),
                Err(ref e) if is_transport_err(e) => {
                    *ph_nas = None;
                    *nas_ind_registered = false;
                }
                Err(_) => {}
            }
            if ph_nas.is_some() {
                signal = nas::get_signal_info(nas_c.as_ref()).await.ok();
                bands = nas::get_rf_band_info(nas_c.as_ref()).await.ok();
            }
        }
        (sys_info, signal, bands)
    };
    let wda_fut = async {
        if (wda_format.is_none() || *wda_ep != Some(want_ep))
            && let Some(wda_c) = ensure_probe_client(ph_wda, bus, SVC_WDA, "WDA", ind_tx, wait).await
        {
            match wda::get_data_format(wda_c.as_ref(), Some(want_ep)).await {
                Ok(fmt) => {
                    *wda_format = Some(fmt);
                    *wda_ep = Some(want_ep);
                }
                Err(ref e) if is_transport_err(e) => *ph_wda = None,
                Err(_) => {}
            }
        }
    };
    let wds_fut = async {
        let mut pkt_status = None;
        let mut runtime = None;
        if (need_profiles || need_coexist_wds)
            && let Some(wds_c) = ensure_probe_client(ph_wds, bus, SVC_WDS, "WDS_PROBE", ind_tx, wait).await
        {
            if need_coexist_wds {
                match wds::get_pkt_srvc_status(wds_c.as_ref()).await {
                    Ok(st) => pkt_status = Some(st),
                    Err(ref e) if is_transport_err(e) => *ph_wds = None,
                    Err(_) => {}
                }
                if ph_wds.is_some() {
                    runtime = wds::get_runtime_settings(wds_c.as_ref()).await.ok();
                }
            }
            if need_profiles && ph_wds.is_some() {
                match wds::list_profiles(wds_c.as_ref()).await {
                    Ok(p) => {
                        *profiles = p;
                        *profiles_source = Some("qmi-wds".into());
                        *profiles_fetched_at = now_secs();
                    }
                    Err(ref e) if is_transport_err(e) => {
                        *ph_wds = None;
                        *profiles_source = Some(format!("unavailable: {e}"));
                    }
                    Err(e) => {
                        *profiles_source = Some(format!("unavailable: {e}"));
                        *profiles_fetched_at = now_secs();
                    }
                }
            }
        }
        (pkt_status, runtime)
    };

    let ((dms_client, operating_mode), card, (sys_info, signal, bands), (), (pkt_status, runtime)) =
        tokio::join!(dms_fut, uim_fut, nas_fut, wda_fut, wds_fut);

    if dms_client {
        snap.device_rev = ph.device_rev.clone();
    }
    if operating_mode.is_some() {
        snap.operating_mode = operating_mode;
    }
    if card.is_some() {
        snap.uim = card;
    }
    if sys_info.is_some() {
        snap.nas_sys = sys_info;
    }
    if signal.is_some() {
        snap.nas_signal = signal;
    }
    if let Some(bands) = bands {
        snap.nas_bands = bands;
    }
    snap.wda_format = ph.wda_format.clone();
    if let Some(st) = pkt_status {
        snap.wds_v4.state = if st.status == PktConnStatus::Connected {
            "connected"
        } else {
            "observed"
        };
        snap.wds_v4.pkt_status = Some(st);
    }
    if let Some(rt) = runtime {
        if rt.ipv4_addr.is_some() {
            snap.wds_v4.runtime = Some(rt.clone());
        }
        if rt.ipv6_addr.is_some() {
            snap.wds_v6.runtime = Some(rt);
            snap.wds_v6.state = "observed";
        }
    }
    snap.profiles = ph.profiles.clone();
    snap.profiles_source = ph.profiles_source.clone();
}

async fn resolve_effective_mux_id(cfg: &DataplaneConfig) -> u8 {
    let iface = cfg.iface.clone();
    let fallback = cfg.mux_id;
    tokio::task::spawn_blocking(move || {
        netlink::list_links()
            .ok()
            .and_then(|links| {
                netlink::resolve_rmnet_link(&links, &iface, fallback)
                    .and_then(|l| l.rmnet_mux_id)
                    .and_then(|m| u8::try_from(m).ok())
                    .filter(|&m| m > 0)
            })
            .unwrap_or(fallback)
    })
    .await
    .unwrap_or(fallback)
}

async fn bring_up_native_family(
    bus: &Arc<QrtrBus>,
    ind_tx: &mpsc::Sender<QmiIndication>,
    cfg: &DataplaneConfig,
    ip_family: u8,
    tag: &'static str,
    fam_snap: &mut WdsFamilySnapshot,
    warnings: &mut Vec<String>,
) -> Result<(Arc<QrtrServiceClient>, u32, WdsRuntimeSettings), QmiError> {
    let cli = bus
        .open_service(SVC_WDS, tag, ind_tx.clone(), Duration::from_secs(3))
        .await?;
    let mux_id = resolve_effective_mux_id(cfg).await;
    match wds::bind_mux_data_port(cli.as_ref(), cfg.ep_type, cfg.ep_iface_id, mux_id).await {
        Ok(()) => {}
        Err(e) if is_transport_err(&e) => return Err(e),
        Err(e) => warnings.push(format!("WDS bind_mux_data_port({tag}, mux={mux_id}): {e}")),
    }
    wds::set_client_ip_family_pref(cli.as_ref(), ip_family).await?;
    let params = StartParams {
        profile_index: cfg.profile_index,
        ip_family,
        ..Default::default()
    };
    let hdl = tokio::time::timeout(
        NATIVE_WDS_START_TIMEOUT,
        wds::start_network_interface(cli.as_ref(), &params),
    )
    .await
    .map_err(|_| QmiError::Timeout)??;
    let pkt = wds::get_pkt_srvc_status(cli.as_ref()).await.ok();
    let rt = wds::get_runtime_settings(cli.as_ref()).await?;
    fam_snap.handle = Some(hdl);
    fam_snap.pkt_status = pkt;
    fam_snap.runtime = Some(rt.clone());
    fam_snap.state = "connected";
    fam_snap.last_error = None;
    Ok((cli, hdl, rt))
}

/// Resolve dual-stack cellular link MTU using `.min()` across valid reported `mtu4` / `mtu6`
/// (`1280..=1500`), defaulting to `1500` only when neither family reports a valid MTU.
pub(crate) fn resolve_dual_stack_link_mtu(mtu4: Option<u32>, mtu6: Option<u32>) -> u32 {
    [mtu4, mtu6]
        .into_iter()
        .flatten()
        .filter(|m| (1280..=1500).contains(m))
        .min()
        .unwrap_or(1500)
}

struct AppliedNetlinkState {
    resolved_iface: String,
    link_mtu: u32,
    v4_ip: Option<Ipv4Addr>,
    v6_addr_str: Option<String>,
    v6_dns: Vec<Ipv6Addr>,
    ippt_host_ip: Option<Ipv4Addr>,
}

async fn apply_native_netlink(
    cfg: &DataplaneConfig,
    v4: Option<&WdsRuntimeSettings>,
    v6: Option<&WdsRuntimeSettings>,
    apply_v4: bool,
    apply_v6: bool,
    mtu_changed: bool,
) -> Result<AppliedNetlinkState, String> {
    let iface = cfg.iface.clone();
    let mux_id = cfg.mux_id;
    let table = cfg.route_table;
    let do_ippt_route = cfg.ippt && cfg.ippt_mac.is_some();
    let v4 = v4.cloned();
    let v6 = v6.cloned();
    tokio::task::spawn_blocking(move || {
        netlink::validate_managed_iface(&iface)?;
        netlink::validate_managed_table(table)?;
        let links = netlink::list_links()?;
        let link = netlink::resolve_rmnet_link(&links, &iface, mux_id)
            .ok_or_else(|| format!("interface {iface} not present in kernel netlink"))?;
        netlink::validate_managed_iface(&link.name)?;
        let resolved_iface = link.name.clone();
        let ifindex = link.ifindex;
        netlink::set_link_up(&resolved_iface, ifindex, true)?;

        let mtu4 = v4.as_ref().and_then(|r| r.mtu).filter(|m| (1280..=1500).contains(m));
        let mtu6 = v6.as_ref().and_then(|r| r.mtu).filter(|m| (1280..=1500).contains(m));
        let link_mtu = resolve_dual_stack_link_mtu(mtu4, mtu6);
        netlink::set_link_mtu(&resolved_iface, ifindex, link_mtu)?;

        let mut out_v4_ip = None;
        let mut out_ippt_host_ip = None;
        if apply_v4
            && let Some(rt4) = v4.as_ref()
            && let Some(ip_s) = rt4.ipv4_addr.as_deref()
            && let Ok(ip) = ip_s.parse::<Ipv4Addr>()
        {
            out_v4_ip = Some(ip);
            let plen = rt4.ipv4_prefix_len.unwrap_or(32);
            netlink::flush_iface_addrs(&resolved_iface, ifindex, Some(libc::AF_INET as u8))?;
            netlink::replace_addr(&resolved_iface, ifindex, IpAddr::V4(ip), plen)?;
            let gw = rt4
                .ipv4_gateway
                .as_deref()
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            netlink::replace_default_route_v4(&resolved_iface, ifindex, gw, table, None, mtu4)?;

            if do_ippt_route
                && let Some(br) = links.iter().find(|l| l.name == "br-lan")
            {
                netlink::replace_passthrough_host_route_v4("br-lan", br.ifindex, ip, table)?;
                out_ippt_host_ip = Some(ip);
            }
        } else if !apply_v4
            && mtu_changed
            && let Some(rt4) = v4.as_ref()
            && rt4.ipv4_addr.is_some()
        {
            // MTU changed on the sibling family: update v4 route MTU/metric in place
            // without flushing the healthy v4 address or tearing down IPPT.
            let gw = rt4
                .ipv4_gateway
                .as_deref()
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            netlink::replace_default_route_v4(&resolved_iface, ifindex, gw, table, None, mtu4)?;
        }

        let mut out_v6_addr_str = None;
        let mut out_v6_dns = Vec::new();
        if apply_v6
            && let Some(rt6) = v6.as_ref()
            && let Some(ip_s) = rt6.ipv6_addr.as_deref()
            && let Ok(ip) = ip_s.parse::<Ipv6Addr>()
        {
            out_v6_addr_str = Some(ip_s.to_string());
            let plen = rt6.ipv6_prefix_len.unwrap_or(64);
            netlink::flush_iface_addrs(&resolved_iface, ifindex, Some(libc::AF_INET6 as u8))?;
            netlink::replace_addr(&resolved_iface, ifindex, IpAddr::V6(ip), plen)?;
            netlink::replace_default_route_v6(&resolved_iface, ifindex, table, None, mtu6)?;

            for dns_raw in [rt6.ipv6_dns1.as_deref(), rt6.ipv6_dns2.as_deref()].into_iter().flatten() {
                if let Ok(dns_ip) = dns_raw.trim().parse::<Ipv6Addr>()
                    && !dns_ip.is_unspecified()
                    && !out_v6_dns.contains(&dns_ip)
                {
                    netlink::replace_host_route_v6(&resolved_iface, ifindex, dns_ip, table, Some(1024))?;
                    out_v6_dns.push(dns_ip);
                }
            }
        } else if !apply_v6
            && mtu_changed
            && let Some(rt6) = v6.as_ref()
            && rt6.ipv6_addr.is_some()
        {
            // MTU changed on the sibling family: update v6 route MTU/metric in place
            // without flushing the healthy v6 address or tearing down IPA v6 sharing.
            netlink::replace_default_route_v6(&resolved_iface, ifindex, table, None, mtu6)?;
        }
        Ok(AppliedNetlinkState {
            resolved_iface,
            link_mtu,
            v4_ip: out_v4_ip,
            v6_addr_str: out_v6_addr_str,
            v6_dns: out_v6_dns,
            ippt_host_ip: out_ippt_host_ip,
        })
    })
    .await
    .map_err(|e| format!("netlink task panicked: {e}"))?
}

pub(crate) fn bus_event_should_wake(ev: &QrtrBusEvent, need_services: bool) -> bool {
    match ev {
        QrtrBusEvent::Ssr { .. } => true,
        QrtrBusEvent::ServiceAdded(_) => need_services,
        // A core service going away (without a full SSR) invalidates its clients: re-poll now.
        QrtrBusEvent::ServiceRemoved { service, .. } => qmi::qrtr::is_core_modem_service(*service),
    }
}

fn qrtr_telemetry_from(bsnap: qmi::qrtr::BusSnapshot) -> QrtrTelemetry {
    QrtrTelemetry {
        available: bsnap.available,
        local_node: bsnap.local_node,
        modem_node: bsnap.modem_node,
        ssr_count: bsnap.ssr_count,
        last_ssr_epoch: bsnap.last_ssr_epoch,
        services: bsnap.services,
        error: bsnap.last_error,
    }
}

async fn recv_bus_wakeup(
    bus_rx: Option<&mut tokio::sync::broadcast::Receiver<QrtrBusEvent>>,
    bus: Option<&QrtrBus>,
    last_ssr_count: u64,
    need_services: bool,
) -> QrtrBusEvent {
    let Some(rx) = bus_rx else {
        return std::future::pending().await;
    };
    loop {
        match rx.recv().await {
            Ok(ev) if bus_event_should_wake(&ev, need_services) => return ev,
            Ok(_) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                if let Some(b) = bus {
                    let bsnap = b.snapshot();
                    if bsnap.ssr_count > last_ssr_count {
                        return QrtrBusEvent::Ssr {
                            node: bsnap.modem_node,
                            reason: format!("QRTR broadcast lagged ({skipped} events) across SSR"),
                        };
                    }
                }
                continue;
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                return std::future::pending().await;
            }
        }
    }
}

async fn collect_kernel_telemetry_async(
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

fn kernel_tuning_drifted(active_iface: &str) -> bool {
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

/// Lightweight read-only snapshot exported to `/api/v1/metrics` without
/// sending any QMI/AT commands or touching sysfs.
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
        ipa_hardware_offload_pct: snap.kernel.ipa_offload.eth_hardware_offload_pct,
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

async fn flush_rmnet_stale_state(iface: String, table: u32) {
    flush_rmnet_stale_family(iface, table, None).await;
}

/// Immediately strip stale IPv4 or IPv6 addresses and default route on `iface`
/// (or both families when `family` is `None`) via fork-free RTNETLINK.
async fn flush_rmnet_stale_family(iface: String, table: u32, family: Option<u8>) {
    let _ = tokio::task::spawn_blocking(move || {
        if netlink::validate_managed_iface(&iface).is_err()
            || netlink::validate_managed_table(table).is_err()
        {
            return;
        }
        if let Ok(links) = netlink::list_links()
            && let Some(link) = links.into_iter().find(|l| l.name == iface)
        {
            let _ = netlink::del_default_routes_family(&iface, link.ifindex, table, family);
            let _ = netlink::flush_iface_addrs(&iface, link.ifindex, family);
        }
    })
    .await;
}

/// Coalesce a burst of QMI indications arriving within `window` into a single batch,
/// waking early if `wake` fires (e.g. config change or clean shutdown).
pub(crate) async fn drain_coalesced_indications(
    rx: &mut mpsc::Receiver<QmiIndication>,
    wake: &Notify,
    window: Duration,
) -> Vec<QmiIndication> {
    let mut batch = Vec::new();
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::select! {
            _ = wake.notified() => break,
            res = tokio::time::timeout(remaining, rx.recv()) => {
                match res {
                    Ok(Some(ind)) => {
                        batch.push(ind);
                        if batch.len() >= 128 {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }
    batch
}

/// Restore vendor CM daemons (`netmgrd`/QCMAP), `mwan3`, DNS, firewall rules,
/// and original pre-tuning sysctls from `/var/run/cellcore-native-state.json`.
/// Safe to invoke on clean shutdown, crash recovery, or `opkg remove` (`postrm`).
pub async fn restore_from_persisted_state() -> Result<Vec<String>, String> {
    let Some(st) = load_persisted_native_state() else {
        return Ok(Vec::new());
    };
    let mut actions = Vec::new();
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

    if was_native && load_persisted_native_state().is_some_and(|s| s.native_active) {
        state.push_daemon_log("dataplane: restoring vendor QCMAP/netmgrd, mwan3, and sysctls on shutdown");
        let _ = restore_from_persisted_state().await;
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
        Ok(actions) => {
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

fn handle_modem_ssr(
    state: &AppState,
    ph: &mut ProbeHandles,
    nh: &mut NativeHandles,
    node: u32,
    ssr_count: u64,
    reason: &str,
) {
    NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
    set_wds_family_usable(false, None);
    set_wds_family_usable(true, None);
    nh.v4_usable = None;
    nh.v6_usable = None;
    nh.v4_probe_failures = 0;
    nh.v6_probe_failures = 0;
    nh.last_liveness_probe_ms = 0;
    nh.last_wds_stats_ms = 0;
    nh.wds_tx_drops = None;
    nh.wds_rx_drops = None;
    nh.wds_tx_overflows = None;
    nh.wds_rx_overflows = None;
    state.push_daemon_log(format!("dataplane: QRTR SSR #{ssr_count} detected on node {node}: {reason}"));
    crate::obs::emit(
        crate::obs::EventKind::ModemSsr,
        crate::obs::Severity::Critical,
        format!("Modem baseband SSR (#{ssr_count})"),
        serde_json::json!({
            "node": node,
            "ssrCount": ssr_count,
            "reason": reason,
        }),
    );
    ph.clear_on_ssr();
    nh.last_tuned_iface = None;
    nh.v4_zombie_pending = false;
    nh.v6_zombie_pending = false;
    nh.v4_client = None;
    nh.v6_client = None;
    nh.v4_handle = None;
    nh.v6_handle = None;
    nh.last_v4_ip = None;
    nh.last_v6_ip = None;
    nh.last_v6_key = None;
    // Intentionally preserve `last_applied_v4_ip`, `last_applied_v6_ip`, and
    // `last_applied_v6_key` so post-SSR reconnect flushes stale WAN conntrack
    // entries and reloads odhcpd!
    nh.v4_backoff.reset();
    nh.v6_backoff.reset();
    nh.v4_next_retry_ms = 0;
    nh.v6_next_retry_ms = 0;
    nh.v4_last_error = None;
    nh.v6_last_error = None;
    nh.netlink_backoff.reset();
}

pub(crate) fn build_conntrack_eviction_args(
    prev_v4: Option<&str>,
    v4_changed: bool,
    prev_v6_key: Option<&(String, u8)>,
    prev_v6_ip: Option<&str>,
    v6_changed: bool,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    // Only flush conntrack entries bound to a *previous* WAN address/prefix when the bearer re-IPs
    // or recovers from SSR; never run global `conntrack -F` (which drops LAN management SSH sessions!).
    if v4_changed
        && let Some(old_ip) = prev_v4
        && old_ip.parse::<Ipv4Addr>().is_ok()
    {
        cmds.push(vec!["-D".into(), "-q".into(), old_ip.into()]);
        cmds.push(vec!["-D".into(), "-s".into(), old_ip.into()]);
    }
    if v6_changed {
        let mut flushed_v6 = false;
        if let Some((prefix64, plen)) = prev_v6_key {
            let prefix_net = format!("{prefix64}::");
            if prefix_net.parse::<Ipv6Addr>().is_ok() && *plen <= 128 {
                let cidr = format!("{prefix_net}/{plen}");
                cmds.push(vec!["-D".into(), "-f".into(), "ipv6".into(), "-s".into(), cidr.clone()]);
                cmds.push(vec!["-D".into(), "-f".into(), "ipv6".into(), "-q".into(), cidr]);
                flushed_v6 = true;
            }
        }
        if !flushed_v6
            && let Some(old_v6) = prev_v6_ip
            && old_v6.parse::<Ipv6Addr>().is_ok()
        {
            cmds.push(vec!["-D".into(), "-f".into(), "ipv6".into(), "-s".into(), old_v6.into()]);
            cmds.push(vec!["-D".into(), "-f".into(), "ipv6".into(), "-q".into(), old_v6.into()]);
        }
    }
    cmds
}

async fn flush_stale_wan_conntrack_and_reload_odhcpd(
    prev_v4: Option<&str>,
    v4_changed: bool,
    prev_v6_key: Option<&(String, u8)>,
    prev_v6_ip: Option<&str>,
    v6_changed: bool,
) {
    let cmds = build_conntrack_eviction_args(prev_v4, v4_changed, prev_v6_key, prev_v6_ip, v6_changed);
    if !cmds.is_empty() {
        for bin in ["/usr/sbin/conntrack", "/sbin/conntrack"] {
            if Path::new(&crate::paths::p(bin)).exists() {
                for argv in &cmds {
                    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                    let _ = run(bin, &refs, ExecOpts::new(3, 16 * KIB)).await;
                }
                break;
            }
        }
    }
    if prev_v6_key.is_some() && v6_changed {
        let odhcpd = "/etc/init.d/odhcpd";
        if Path::new(&crate::paths::p(odhcpd)).exists() {
            let _ = run(odhcpd, &["reload"], ExecOpts::new(5, 16 * KIB)).await;
        }
    }
}

/// Evaluate overall native bearer health with independent per-family backoff.
/// On IPv6-only carriers in `Ipv4v6` mode, if either v4 or v6 is connected and netlink
/// succeeded, the bearer is considered healthy (`native-connected`, 15s poll) while the
/// unavailable family backs off independently.
pub(crate) fn evaluate_native_bearer_health(
    v4_up: bool,
    v6_up: bool,
    netlink_err: bool,
    v4_retry_delay: Option<Duration>,
    v6_retry_delay: Option<Duration>,
    netlink_delay: Option<Duration>,
) -> (bool, Duration, String) {
    let any_up = v4_up || v6_up;
    if netlink_err {
        let delay = netlink_delay.unwrap_or(Duration::from_secs(5));
        return (false, delay, format!("native-backoff-{}s", delay.as_secs()));
    }
    if any_up {
        return (true, Duration::from_secs(15), "native-connected".into());
    }
    let delay = [v4_retry_delay, v6_retry_delay]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(Duration::from_secs(5))
        .clamp(Duration::from_secs(1), Duration::from_secs(60));
    (false, delay, format!("native-backoff-{}s", delay.as_secs()))
}

struct SupervisorRunGuard(Arc<DataplaneHub>);

impl Drop for SupervisorRunGuard {
    fn drop(&mut self) {
        self.0.supervisor_running.store(false, Ordering::Release);
        self.0.done_notify.notify_waiters();
    }
}

/// Apply a single QMI indication to the cached snapshot / native handles.
/// Returns `true` if the supervisor should wake immediately for a full pass
/// (`WDS_PKT_SRVC_STATUS_IND` or an actual `NAS_SYS_INFO_IND` registration transition).
/// While WDS sessions are being started, whether an indication must wait
/// until the start result is known: only WDS indications of a family being
/// started. Everything else is applied at once.
fn indication_waits_for_start(ind: &QmiIndication, start_v4: bool, start_v6: bool) -> bool {
    (ind.tag == "WDS_V4" && start_v4) || (ind.tag == "WDS_V6" && start_v6)
}

async fn apply_qmi_indication(
    h: &DataplaneHub,
    nh: &mut NativeHandles,
    cfg: &DataplaneConfig,
    ind: QmiIndication,
) -> bool {
    let mut flush_fam: Option<Option<u8>> = None;
    let mut should_wake = false;
    {
        let mut s = h.snapshot.write().await;
        s.indications_received += 1;
        s.last_indication = Some(format!(
            "{} {:#06x} ({})",
            qmi::service_name(ind.service),
            ind.msg_id,
            ind.tag
        ));
        if ind.service == SVC_NAS && ind.msg_id == nas::NAS_SYS_INFO_IND {
            let prev_reg = s.nas_sys.as_ref().map(|n| n.registered);
            let parsed = nas::parse_sys_info_tlvs(&ind.tlvs);
            should_wake = prev_reg != Some(parsed.registered);
            s.nas_sys = Some(parsed);
        } else if ind.service == SVC_WDS && ind.msg_id == WDS_PKT_SRVC_STATUS_IND {
            should_wake = true;
            if let Ok(ps) = wds::parse_pkt_srvc_status_tlvs(&ind.tlvs)
                && (ps.reconfig_required || ps.status == PktConnStatus::Disconnected)
            {
                // An indication from a client that has since been replaced says nothing
                // about the current session and must not tear it down.
                let stale = |cur: &Option<Arc<QrtrServiceClient>>| {
                    cur.as_ref().is_some_and(|c| c.local_port != ind.client_port)
                };
                if ind.tag == "WDS_V4" && !stale(&nh.v4_client) {
                    nh.v4_client = None;
                    nh.v4_handle = None;
                    nh.last_v4_ip = None;
                    nh.v4_usable = None;
                    nh.v4_probe_failures = 0;
                    set_wds_family_usable(false, None);
                    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                    s.wds_v4.state = "disconnected";
                    s.wds_v4.pkt_status = Some(ps);
                    flush_fam = Some(if is_wds_connected() {
                        Some(libc::AF_INET as u8)
                    } else {
                        NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                        None
                    });
                } else if ind.tag == "WDS_V6" && !stale(&nh.v6_client) {
                    nh.v6_client = None;
                    nh.v6_handle = None;
                    nh.last_v6_ip = None;
                    nh.last_v6_key = None;
                    nh.v6_usable = None;
                    nh.v6_probe_failures = 0;
                    set_wds_family_usable(true, None);
                    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                    s.wds_v6.state = "disconnected";
                    s.wds_v6.pkt_status = Some(ps);
                    flush_fam = Some(if is_wds_connected() {
                        Some(libc::AF_INET6 as u8)
                    } else {
                        NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                        None
                    });
                }
            }
        }
    }
    if cfg.mode == DataplaneMode::Native
        && let Some(fam) = flush_fam
    {
        let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
        let prev_sig = nh
            .last_applied_sig
            .clone()
            .unwrap_or_else(|| AppliedCfgSig::from(cfg));
        let flush_tbl = prev_sig.route_table;
        let tear_v4 = fam.is_none() || fam == Some(libc::AF_INET as u8);
        let tear_v6 = fam.is_none() || fam == Some(libc::AF_INET6 as u8);
        let mut tear_warns = Vec::new();
        teardown_ipa_and_routes(nh, &flush_if, &prev_sig, tear_v4, tear_v6, &mut tear_warns).await;
        if !is_wds_connected() && cfg.manage_dns && nh.saved_resolv.is_some() {
            nh.applied_dns.clear();
            let _ = restore_native_dns(&mut nh.saved_resolv).await;
        }
        flush_rmnet_stale_family(flush_if, flush_tbl, fam).await;
        persist_native_handoff_state(nh, cfg, true);
    }
    should_wake
}

/// Whether the opt-in flowtable should be installed for this configuration; says why not.
fn effective_flow_offload(cfg: &DataplaneConfig, warnings: &mut Vec<String>) -> bool {
    if !cfg.flow_offload {
        return false;
    }
    match flow_offload_refusal(cfg.preserve_ipa_offload, cfg.ippt, is_sfe_loaded()) {
        Some(why) => {
            warnings.push(why.to_string());
            false
        }
        None => true,
    }
}

/// What an external actor broke on the managed interface: which families have to be
/// re-applied, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetlinkDrift {
    pub reason: String,
    pub v4: bool,
    pub v6: bool,
}

/// Compare a kernel dump with what the daemon installed. The link being gone or down
/// affects every expected family; a missing address or default route only its own.
pub(crate) fn native_netlink_drift(
    links: &[NetlinkLink],
    addrs: &[NetlinkAddr],
    routes: &[NetlinkRoute],
    iface: &str,
    table: u32,
    expect_v4: Option<&str>,
    expect_v6: Option<&str>,
) -> Option<NetlinkDrift> {
    if expect_v4.is_none() && expect_v6.is_none() {
        return None;
    }
    let whole_link = |reason: String| NetlinkDrift {
        reason,
        v4: expect_v4.is_some(),
        v6: expect_v6.is_some(),
    };
    let Some(link) = links.iter().find(|l| l.name == iface) else {
        return Some(whole_link(format!("{iface} disappeared")));
    };
    if !link.up {
        return Some(whole_link(format!("{iface} was set down")));
    }
    let has_default = |family: i32| {
        routes.iter().any(|r| {
            i32::from(r.family) == family && r.dst_len == 0 && r.oif == Some(link.ifindex) && r.table == table
        })
    };
    let mut reasons: Vec<String> = Vec::new();
    let mut v4 = false;
    let mut v6 = false;
    if let Some(want) = expect_v4.and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        let present = addrs.iter().any(|a| {
            a.ifindex == link.ifindex
                && i32::from(a.family) == libc::AF_INET
                && a.address.parse::<Ipv4Addr>().is_ok_and(|ip| ip == want)
        });
        if !present {
            v4 = true;
            reasons.push(format!("IPv4 address {want} missing on {iface}"));
        } else if !has_default(libc::AF_INET) {
            v4 = true;
            reasons.push(format!("IPv4 default route via {iface} missing"));
        }
    }
    if let Some(want) = expect_v6.and_then(|s| s.parse::<Ipv6Addr>().ok()) {
        let present = addrs.iter().any(|a| {
            a.ifindex == link.ifindex
                && i32::from(a.family) == libc::AF_INET6
                && a.address.parse::<Ipv6Addr>().is_ok_and(|ip| ip == want)
        });
        if !present {
            v6 = true;
            reasons.push(format!("IPv6 address {want} missing on {iface}"));
        } else if !has_default(libc::AF_INET6) {
            v6 = true;
            reasons.push(format!("IPv6 default route via {iface} missing"));
        }
    }
    if reasons.is_empty() {
        return None;
    }
    Some(NetlinkDrift {
        reason: reasons.join("; "),
        v4,
        v6,
    })
}

const DRIFT_REAPPLY_MIN_INTERVAL_MS: u64 = 15_000;

/// Outcome of a drift check against a fresh kernel dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DriftCheck {
    /// The kernel matches what was applied.
    Clean,
    /// Drift found and a re-apply of the affected families is now pending.
    Reapply(String),
    /// Drift found inside the rate limit: `drift_recheck_at_ms` says when to look again.
    Deferred,
}

/// Compare a fresh kernel dump with what the daemon applied and flag the families that
/// have to be re-applied (see `rate_limit_drift`).
fn native_drift_needs_reapply(
    nh: &mut NativeHandles,
    links: &[NetlinkLink],
    addrs: &[NetlinkAddr],
    routes: &[NetlinkRoute],
    now_ms: u64,
) -> DriftCheck {
    let drift = match (nh.last_applied_sig.as_ref(), nh.last_resolved_iface.as_deref()) {
        (Some(sig), Some(iface)) => {
            let expect_v4 = nh
                .last_v4_ip
                .as_deref()
                .filter(|_| nh.v4_client.is_some() && NATIVE_WDS_V4_CONNECTED.load(Ordering::Acquire));
            let expect_v6 = nh
                .last_v6_ip
                .as_deref()
                .filter(|_| nh.v6_client.is_some() && NATIVE_WDS_V6_CONNECTED.load(Ordering::Acquire));
            native_netlink_drift(links, addrs, routes, iface, sig.route_table, expect_v4, expect_v6)
        }
        _ => None,
    };
    rate_limit_drift(nh, drift, now_ms)
}

/// Turn a detected drift into a pending re-apply of the affected families. Re-applies
/// are rate-limited so a fight with another actor cannot spin; a drift seen inside the
/// limit is not dropped but re-checked when the limit expires (`nh.drift_recheck_at_ms`,
/// served by the supervisor's wait loop).
fn rate_limit_drift(nh: &mut NativeHandles, drift: Option<NetlinkDrift>, now_ms: u64) -> DriftCheck {
    nh.drift_recheck_at_ms = 0;
    let Some(drift) = drift else {
        return DriftCheck::Clean;
    };
    if nh.last_drift_reapply_ms != 0
        && now_ms.saturating_sub(nh.last_drift_reapply_ms) < DRIFT_REAPPLY_MIN_INTERVAL_MS
    {
        nh.drift_recheck_at_ms = nh.last_drift_reapply_ms + DRIFT_REAPPLY_MIN_INTERVAL_MS;
        return DriftCheck::Deferred;
    }
    // Never 0: that value means "no re-apply yet".
    nh.last_drift_reapply_ms = now_ms.max(1);
    nh.force_reapply_v4 |= drift.v4;
    nh.force_reapply_v6 |= drift.v6;
    nh.netlink_drift_reapplies += 1;
    DriftCheck::Reapply(drift.reason)
}

async fn dump_netlink_filtered(
    managed_iface: &str,
) -> Result<(Vec<NetlinkLink>, Vec<NetlinkAddr>, Vec<NetlinkRoute>), String> {
    let iface = managed_iface.to_string();
    tokio::task::spawn_blocking(move || {
        let links = netlink::list_links()?;
        let addrs = netlink::list_addrs()?;
        let routes = netlink::list_routes(None)?;
        Ok::<_, String>(parse_link_addr_route_filter(links, addrs, routes, &iface))
    })
    .await
    .map_err(|e| format!("netlink task: {e}"))?
}

/// Time until a rate-limited drift has to be checked again, or `None` when none is pending.
pub(crate) fn drift_recheck_due_in(recheck_at_ms: u64, now_ms: u64) -> Option<Duration> {
    (recheck_at_ms != 0).then(|| Duration::from_millis(recheck_at_ms.saturating_sub(now_ms)))
}

/// Time until the next liveness round, or `None` while nothing is connected.
fn liveness_probe_due_in(nh: &NativeHandles, now_ms: u64) -> Option<Duration> {
    let connected_since = NATIVE_CONNECTED_SINCE.load(Ordering::Acquire);
    if connected_since == 0 || !is_wds_connected() {
        return None;
    }
    // 3 s after connect so routes and IPv6 DAD settle before the first probe.
    let settled = connected_since.saturating_add(3_000);
    let pending = nh.v4_probe_failures > 0 || nh.v6_probe_failures > 0;
    let interval = liveness_probe_interval_ms(crate::obs::failover::is_active(), pending);
    let due = if nh.last_liveness_probe_ms == 0 {
        settled
    } else {
        settled.max(nh.last_liveness_probe_ms.saturating_add(interval))
    };
    Some(Duration::from_millis(due.saturating_sub(now_ms)))
}

/// Run one liveness round in its own task; the supervisor stays free to handle
/// indications and bus events while the connects are pending.
fn spawn_liveness_probe(nh: &NativeHandles, iface: String, tx: mpsc::Sender<LivenessResult>) {
    let check_v4 = nh.v4_client.is_some() && NATIVE_WDS_V4_CONNECTED.load(Ordering::Acquire);
    let check_v6 = nh.v6_client.is_some() && NATIVE_WDS_V6_CONNECTED.load(Ordering::Acquire);
    let (v4_session, v6_session) = (nh.v4_session, nh.v6_session);
    tokio::spawn(async move {
        let (v4, v6) = tokio::join!(
            async {
                if check_v4 {
                    Some(probe_family_liveness(&iface, false).await)
                } else {
                    None
                }
            },
            async {
                if check_v6 {
                    Some(probe_family_liveness(&iface, true).await)
                } else {
                    None
                }
            },
        );
        let _ = tx
            .send(LivenessResult {
                v4,
                v6,
                v4_session,
                v6_session,
            })
            .await;
    });
}

/// A verdict counts only for the session it was measured on, while that session is still up.
pub(crate) fn liveness_verdict_applies(
    verdict: Option<bool>,
    measured_session: u64,
    current_session: u64,
    client_present: bool,
) -> Option<bool> {
    verdict.filter(|_| client_present && measured_session == current_session)
}

/// Fold a liveness round into supervisor state. Verdicts for a session that has been
/// replaced since the round started are ignored. Returns true when a family crossed
/// the zombie threshold and the supervisor must run a pass to reconnect it.
fn fold_liveness_result(nh: &mut NativeHandles, res: &LivenessResult, now_ms: u64, failover_active: bool) -> bool {
    let v4 = liveness_verdict_applies(res.v4, res.v4_session, nh.v4_session, nh.v4_client.is_some());
    let v6 = liveness_verdict_applies(res.v6, res.v6_session, nh.v6_session, nh.v6_client.is_some());
    fold_liveness_verdicts(nh, v4, v6, now_ms, failover_active)
}

/// Apply per-family verdicts that are known to belong to the current sessions. A family
/// is flagged a zombie only when it has failed `LIVENESS_ZOMBIE_THRESHOLD` rounds in a
/// row AND that streak has lasted `liveness_zombie_min_streak_ms`.
fn fold_liveness_verdicts(
    nh: &mut NativeHandles,
    v4: Option<bool>,
    v6: Option<bool>,
    now_ms: u64,
    failover_active: bool,
) -> bool {
    let mut zombie = false;
    let min_streak = liveness_zombie_min_streak_ms(failover_active);
    if let Some(ok) = v4 {
        if !ok && nh.v4_probe_failures == 0 {
            nh.v4_first_failure_ms = now_ms;
        }
        let streak = now_ms.saturating_sub(nh.v4_first_failure_ms);
        let (usable, fails, trigger) = evaluate_liveness_probe_outcome(nh.v4_probe_failures, ok, streak, min_streak);
        nh.v4_usable = usable;
        nh.v4_probe_failures = fails;
        set_wds_family_usable(false, usable);
        if trigger {
            nh.v4_zombie_pending = true;
            zombie = true;
        }
    }
    if let Some(ok) = v6 {
        if !ok && nh.v6_probe_failures == 0 {
            nh.v6_first_failure_ms = now_ms;
        }
        let streak = now_ms.saturating_sub(nh.v6_first_failure_ms);
        let (usable, fails, trigger) = evaluate_liveness_probe_outcome(nh.v6_probe_failures, ok, streak, min_streak);
        nh.v6_usable = usable;
        nh.v6_probe_failures = fails;
        set_wds_family_usable(true, usable);
        if trigger {
            nh.v6_zombie_pending = true;
            zombie = true;
        }
    }
    zombie
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn supervisor_loop(state: AppState, h: Arc<DataplaneHub>) {
    h.supervisor_running.store(true, Ordering::Release);
    let _run_guard = SupervisorRunGuard(Arc::clone(&h));

    let (ind_tx, mut ind_rx) = mpsc::channel::<QmiIndication>(256);
    let (live_tx, mut live_rx) = mpsc::channel::<LivenessResult>(4);
    let mut live_inflight = false;
    let mut last_ind_drops = qmi::qrtr::indications_dropped_total();
    let mut last_nl_dump: Option<(u64, String)> = None;
    let mut idle_procs: Option<[bool; 3]> = None;
    // Kernel link/address/route events wake the loop; periodic dumps stay as the slow safety net.
    let nl_wake = Arc::new(Notify::new());
    let _nl_monitor = {
        let w = Arc::clone(&nl_wake);
        match netlink::spawn_event_monitor(move || w.notify_one()).await {
            Ok(task) => {
                state.push_daemon_log("dataplane: subscribed to kernel link/address/route events");
                Some(AbortOnDrop(task))
            }
            Err(e) => {
                state.push_daemon_log(format!(
                    "dataplane: kernel netlink events unavailable ({e}); using periodic dumps only"
                ));
                None
            }
        }
    };
    let mut bus: Option<Arc<QrtrBus>> = None;
    let mut bus_rx: Option<tokio::sync::broadcast::Receiver<QrtrBusEvent>> = None;
    let mut nh = NativeHandles::new();
    let mut ph = ProbeHandles::default();
    let mut native_tick: u64 = 0;
    let mut loop_tick: u64 = 0;
    let mut last_ssr_count: u64 = 0;
    let mut pending_phy_reenable = false;
    let mut flushed_unregistered = false;
    let mut need_orphan_fw_cleanup = true;

    // On crash-restart, hydrate handoff flags from `/var/run/cellcore-native-state.json`
    // so vendor daemons, mwan3, DNS, and created links remain cleanly reversible.
    if let Some(prev) = load_persisted_native_state()
        && prev.native_active
    {
        nh.vendor_daemons_stopped = prev.vendor_daemons_stopped;
        nh.mwan3_stopped = prev.mwan3_stopped;
        nh.created_rmnet_iface = prev.created_rmnet_iface;
        nh.saved_resolv = prev.saved_resolv;
        nh.ippt_dnsmasq_active = prev.ippt_dnsmasq_active;
        nh.ipa_ippt_active = prev.ipa_ippt_active;
        nh.last_resolved_iface = prev.iface;
    }

    loop {
        if h.shutdown_requested.load(Ordering::Acquire) {
            break;
        }
        loop_tick = loop_tick.wrapping_add(1);
        let mut cached_tick_procs: Option<[bool; 3]> = None;
        let cfg = h.config.read().await.clone();
        if bus.is_none() {
            match qmi::qrtr::shared_bus() {
                Ok(b) => {
                    last_ssr_count = b.snapshot().ssr_count;
                    bus_rx = Some(b.subscribe());
                    bus = Some(b);
                    state.push_daemon_log("dataplane: AF_QIPCRTR shared control bus connected");
                }
                Err(e) => {
                    let mut snap = DataplaneSnapshot {
                        updated_at: now_secs(),
                        mode: cfg.mode,
                        supervisor_state: match e {
                            QmiError::Unsupported(_) => "qrtr-unsupported".into(),
                            _ => "qrtr-unavailable".into(),
                        },
                        qrtr: QrtrTelemetry {
                            available: false,
                            modem_node: qmi::qrtr::configured_modem_node(),
                            error: Some(e.to_string()),
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    snap.ipa_cli_present = Path::new(&crate::paths::p("/usr/bin/ipa")).exists();
                    snap.sfe_loaded = is_sfe_loaded();
                    let tw = h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let pre_scanned = if loop_tick % 4 == 1 { None } else { idle_procs };
                    snap.kernel = collect_kernel_telemetry_async(cfg.kernel_tuning, tw, Some(cfg.iface.clone()), pre_scanned).await;
                    idle_procs = Some([snap.kernel.ipacm_running, snap.kernel.qcmap_running, snap.kernel.netmgrd_running]);
                    refresh_netlink_into(&mut snap, &cfg.iface).await;
                    snap.netlink_events_active = netlink::event_monitor_active();
                    *h.snapshot.write().await = snap;
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(15)) => continue,
                        _ = h.wake.notified() => continue,
                    }
                }
            }
        }

        let b = bus.as_ref().expect("QRTR bus initialized");
        let bsnap_initial = b.snapshot();
        if bsnap_initial.ssr_count > last_ssr_count {
            last_ssr_count = bsnap_initial.ssr_count;
            handle_modem_ssr(
                &state,
                &mut ph,
                &mut nh,
                bsnap_initial.modem_node,
                last_ssr_count,
                "SSR counter latched",
            );
            if cfg.mode == DataplaneMode::Native {
                let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                flush_rmnet_stale_state(flush_if, flush_tbl).await;
            }
            pending_phy_reenable = true;
        }
        let prev_counts = {
            let s = h.snapshot.read().await;
            (s.indications_received, s.reconnect_attempts, s.netlink_updates, s.last_indication.clone())
        };
        let mut snap = DataplaneSnapshot {
            updated_at: now_secs(),
            mode: cfg.mode,
            qrtr: qrtr_telemetry_from(bsnap_initial),
            indications_received: prev_counts.0,
            reconnect_attempts: prev_counts.1,
            netlink_updates: prev_counts.2,
            last_indication: prev_counts.3,
            ..Default::default()
        };

        probe_readonly_qmi(b, &ind_tx, &mut ph, &mut snap, &cfg).await;
        if pending_phy_reenable && (snap.nas_sys.is_some() || snap.operating_mode.is_some()) {
            pending_phy_reenable = false;
            let st_phy = state.clone();
            tokio::spawn(async move {
                crate::radio_tuning::enable_phy_telemetry_counters(&st_phy).await;
            });
        }

        let ind_drops_at_start = qmi::qrtr::indications_dropped_total();
        if ind_drops_at_start != last_ind_drops {
            // This pass re-polls every WDS/NAS state, which is the resync for what was lost.
            state.push_daemon_log(format!(
                "dataplane: {} QMI indication(s) were dropped on a full queue; state re-polled from the modem",
                ind_drops_at_start.saturating_sub(last_ind_drops)
            ));
            last_ind_drops = ind_drops_at_start;
        }

        let mut next_sleep = Duration::from_secs(15);
        match cfg.mode {
            DataplaneMode::Coexist => {
                // Vendor daemons rarely change: rescan /proc every 4th tick, reuse in between.
                if loop_tick % 4 != 1 {
                    cached_tick_procs = idle_procs;
                }
                native_tick = 0;
                flushed_unregistered = false;
                let native_was_running = !need_orphan_fw_cleanup;
                need_orphan_fw_cleanup = true;
                NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                set_wds_family_usable(false, None);
                set_wds_family_usable(true, None);
                nh.v4_usable = None;
                nh.v6_usable = None;
                nh.v4_probe_failures = 0;
                nh.v6_probe_failures = 0;
                nh.v4_zombie_pending = false;
                nh.v6_zombie_pending = false;
                nh.wds_tx_drops = None;
                nh.wds_rx_drops = None;
                nh.wds_tx_overflows = None;
                nh.wds_rx_overflows = None;
                if nh.has_native_state() {
                    teardown_native_handles(&state, &mut nh, &cfg, true).await;
                } else if native_was_running {
                    // Native mode was active but had no bearer left to tear down (e.g. a bearer
                    // restart that kept the include): fw4 must not keep re-creating the rule.
                    remove_native_fw4_include();
                }
                if nh.vendor_daemons_stopped {
                    start_vendor_cm_daemons().await;
                    nh.vendor_daemons_stopped = false;
                }
                NATIVE_MODE_ACTIVE.store(false, Ordering::Release);
                if nh.mwan3_stopped {
                    start_mwan3().await;
                    nh.mwan3_stopped = false;
                    state.push_daemon_log("dataplane: restarted mwan3 for coexist mode");
                }
                persist_native_handoff_state(&nh, &cfg, false);
                snap.supervisor_state = "coexist-observing".into();
            }
            DataplaneMode::Native => {
                native_tick = native_tick.wrapping_add(1);
                if need_orphan_fw_cleanup {
                    // Clean up any orphaned iptables/nft rules left across a crash-restart before re-applying.
                    // The fw4 include is kept: native mode is (re)starting, not being left.
                    cleanup_orphaned_native_firewall_rules(&mut snap.warnings, false).await;
                    need_orphan_fw_cleanup = false;
                }

                let cur_sig_pre = AppliedCfgSig::from(&cfg);
                if bearer_restart_needed(nh.last_applied_sig.as_ref(), &cur_sig_pre) {
                    state.push_daemon_log(format!(
                        "dataplane: bearer config changed (profile={}, ip_family={:?}, iface={}); restarting native bearer",
                        cfg.profile_index, cfg.ip_family, cfg.iface
                    ));
                    // Still native: the fw4 include stays unless the interface is changing,
                    // so the restarted bearer does not have to re-validate it.
                    let iface_changing = nh.last_applied_sig.as_ref().is_none_or(|s| s.iface != cfg.iface);
                    teardown_native_handles(&state, &mut nh, &cfg, iface_changing).await;
                } else {
                    if !cfg.ip_family.wants_v4() && (nh.v4_client.is_some() || nh.last_v4_ip.is_some()) {
                        if let (Some(cli), Some(hdl)) = (&nh.v4_client, nh.v4_handle.take()) {
                            let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
                        }
                        nh.v4_client = None;
                        nh.last_v4_ip = None;
                        NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                        let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                        let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                        flush_rmnet_stale_family(flush_if, flush_tbl, Some(libc::AF_INET as u8)).await;
                    }
                    if !cfg.ip_family.wants_v6() && (nh.v6_client.is_some() || nh.last_v6_ip.is_some()) {
                        if let (Some(cli), Some(hdl)) = (&nh.v6_client, nh.v6_handle.take()) {
                            let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
                        }
                        nh.v6_client = None;
                        nh.last_v6_ip = None;
                        nh.last_v6_key = None;
                        NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                        let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                        let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                        flush_rmnet_stale_family(flush_if, flush_tbl, Some(libc::AF_INET6 as u8)).await;
                    }
                }

                let manual_family = h.reconnect_queue.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(ref f) = manual_family {
                    let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                    let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                    if f == "all" || f == "ipv4" {
                        if let (Some(cli), Some(hdl)) = (&nh.v4_client, nh.v4_handle.take()) {
                            let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
                        }
                        nh.v4_client = None;
                        nh.last_v4_ip = None;
                        nh.v4_backoff.reset();
                        nh.v4_next_retry_ms = 0;
                        nh.v4_last_error = None;
                        NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                    }
                    if f == "all" || f == "ipv6" {
                        if let (Some(cli), Some(hdl)) = (&nh.v6_client, nh.v6_handle.take()) {
                            let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
                        }
                        nh.v6_client = None;
                        nh.last_v6_ip = None;
                        nh.last_v6_key = None;
                        nh.v6_backoff.reset();
                        nh.v6_next_retry_ms = 0;
                        nh.v6_last_error = None;
                        NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                    }
                    let flush_fam = match f.as_str() {
                        "ipv4" => Some(libc::AF_INET as u8),
                        "ipv6" => Some(libc::AF_INET6 as u8),
                        _ => None,
                    };
                    if !is_wds_connected() {
                        NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                    }
                    flush_rmnet_stale_family(flush_if, flush_tbl, flush_fam).await;
                    nh.netlink_backoff.reset();
                }

                NATIVE_MODE_ACTIVE.store(true, Ordering::Release);
                // The /proc walk (one read per process) only looks for vendor
                // daemons that started behind our back: every pass while they
                // may still be starting, once a minute after that.
                let scanned_procs = match idle_procs {
                    Some(cached) if !native_proc_scan_due(native_tick, true) => cached.to_vec(),
                    _ => crate::paths::spawn_blocking(|| {
                        proc_comms_present(&["ipacm", "QCMAP_ConnectionManager", "netmgrd"])
                    })
                    .await
                    .unwrap_or_else(|_| vec![false, false, false]),
                };
                let (need_vendor_stop, late_vendor) =
                    should_re_stop_vendor_cm(nh.vendor_daemons_stopped, scanned_procs[1], scanned_procs[2]);
                if need_vendor_stop {
                    if late_vendor {
                        state.push_daemon_log(format!(
                            "dataplane: re-stopping late-started vendor CM daemons in native mode (qcmap={}, netmgrd={})",
                            scanned_procs[1], scanned_procs[2]
                        ));
                    }
                    stop_vendor_cm_daemons().await;
                    nh.vendor_daemons_stopped = true;
                } else {
                    cached_tick_procs = Some([scanned_procs[0], scanned_procs[1], scanned_procs[2]]);
                }
                if mwan3_is_active() {
                    let was_stopped = nh.mwan3_stopped;
                    if stop_mwan3_if_active().await {
                        nh.mwan3_stopped = true;
                        state.push_daemon_log(if was_stopped {
                            "dataplane: re-stopped late-started mwan3 in native mode"
                        } else {
                            "dataplane: stopped mwan3 for native routing"
                        });
                    }
                }

                ensure_native_rmnet_link(&state, &cfg, &mut nh, &mut snap.warnings).await;
                persist_native_handoff_state(&nh, &cfg, true);

                let ps_ready = snap.nas_sys.as_ref().is_some_and(|s| s.registered);
                if !ps_ready {
                    NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                    if !flushed_unregistered {
                        nh.v4_client = None;
                        nh.v6_client = None;
                        nh.v4_handle = None;
                        nh.v6_handle = None;
                        nh.last_v4_ip = None;
                        nh.last_v6_ip = None;
                        nh.last_v6_key = None;
                        let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                        let prev_sig = nh
                            .last_applied_sig
                            .clone()
                            .unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        let flush_tbl = prev_sig.route_table;
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, true, &mut snap.warnings).await;
                        if cfg.manage_dns && nh.saved_resolv.is_some() {
                            nh.applied_dns.clear();
                            if let Err(e) = restore_native_dns(&mut nh.saved_resolv).await {
                                snap.warnings.push(format!("restore native DNS: {e}"));
                            }
                        }
                        flush_rmnet_stale_state(flush_if, flush_tbl).await;
                        persist_native_handoff_state(&nh, &cfg, true);
                        flushed_unregistered = true;
                        state.push_daemon_log("dataplane: immediately flushed stale rmnet/IPA/DNS state after PS registration loss");
                    }
                    snap.supervisor_state = "native-waiting-registration".into();
                } else {
                    flushed_unregistered = false;
                    let mut v4_rt = None;
                    let mut v6_rt = None;
                    let mut v4_failed_this_tick = false;
                    let mut v6_failed_this_tick = false;
                    let mut v4_retry_delay: Option<Duration> = None;
                    let mut v6_retry_delay: Option<Duration> = None;
                    let mut netlink_err = false;
                    let mut netlink_delay: Option<Duration> = None;
                    let now_ms = crate::state::mono_ms();
                    let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                    let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);

                    // 0a. A client whose socket has died can never answer again and would
                    //     otherwise block its family forever: treat it as a dropped bearer.
                    if nh.v4_client.as_ref().is_some_and(|c| !c.is_alive()) {
                        nh.v4_client = None;
                        nh.v4_handle = None;
                        nh.last_v4_ip = None;
                        nh.v4_zombie_pending = false;
                        NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                        snap.wds_v4.state = "disconnected";
                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                    }
                    if nh.v6_client.as_ref().is_some_and(|c| !c.is_alive()) {
                        nh.v6_client = None;
                        nh.v6_handle = None;
                        nh.last_v6_ip = None;
                        nh.last_v6_key = None;
                        nh.v6_zombie_pending = false;
                        NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                        snap.wds_v6.state = "disconnected";
                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                    }

                    // 0b. Zombie PDN flagged by the background liveness probe: stop that family's
                    //     session here so step 2 below starts a fresh one in the same pass.
                    if std::mem::take(&mut nh.v4_zombie_pending) && nh.v4_client.is_some() {
                        let fails = nh.v4_probe_failures;
                        state.push_daemon_log(format!(
                            "dataplane: zombie IPv4 PDN detected on {flush_if} ({fails} consecutive probe failures); triggering surgical IPv4 WDS reconnect"
                        ));
                        crate::obs::emit(
                            crate::obs::EventKind::BearerChange,
                            crate::obs::Severity::Warning,
                            format!("Zombie IPv4 PDN detected on {flush_if}; reconnecting IPv4 bearer"),
                            serde_json::json!({
                                "family": "v4",
                                "iface": flush_if,
                                "reason": "zombie_pdn",
                                "failures": fails,
                            }),
                        );
                        if let (Some(cli), Some(hdl)) = (&nh.v4_client, nh.v4_handle.take()) {
                            let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
                        }
                        nh.v4_client = None;
                        nh.last_v4_ip = None;
                        nh.v4_backoff.reset();
                        nh.v4_next_retry_ms = 0;
                        nh.v4_last_error = Some("zombie PDN probe failure".into());
                        nh.v4_usable = None;
                        nh.v4_probe_failures = 0;
                        set_wds_family_usable(false, None);
                        NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                        // Verify the replacement bearer soon instead of a full standby interval later.
                        nh.last_liveness_probe_ms =
                            crate::state::mono_ms().saturating_sub(LIVENESS_PROBE_STANDBY_MS - LIVENESS_PROBE_RETRY_MS);
                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                    }
                    if std::mem::take(&mut nh.v6_zombie_pending) && nh.v6_client.is_some() {
                        let fails = nh.v6_probe_failures;
                        state.push_daemon_log(format!(
                            "dataplane: zombie IPv6 PDN detected on {flush_if} ({fails} consecutive probe failures); triggering surgical IPv6 WDS reconnect"
                        ));
                        crate::obs::emit(
                            crate::obs::EventKind::BearerChange,
                            crate::obs::Severity::Warning,
                            format!("Zombie IPv6 PDN detected on {flush_if}; reconnecting IPv6 bearer"),
                            serde_json::json!({
                                "family": "v6",
                                "iface": flush_if,
                                "reason": "zombie_pdn",
                                "failures": fails,
                            }),
                        );
                        if let (Some(cli), Some(hdl)) = (&nh.v6_client, nh.v6_handle.take()) {
                            let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
                        }
                        nh.v6_client = None;
                        nh.last_v6_ip = None;
                        nh.last_v6_key = None;
                        nh.v6_backoff.reset();
                        nh.v6_next_retry_ms = 0;
                        nh.v6_last_error = Some("zombie PDN probe failure".into());
                        nh.v6_usable = None;
                        nh.v6_probe_failures = 0;
                        set_wds_family_usable(true, None);
                        NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                        nh.last_liveness_probe_ms =
                            crate::state::mono_ms().saturating_sub(LIVENESS_PROBE_STANDBY_MS - LIVENESS_PROBE_RETRY_MS);
                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                    }

                    // 1. Poll existing live WDS clients; immediately strip stale netlink state on disconnect.
                    if cfg.ip_family.wants_v4()
                        && let Some(cli) = nh.v4_client.clone().filter(|c| c.is_alive())
                    {
                        if let Ok(st) = wds::get_pkt_srvc_status(cli.as_ref()).await {
                            snap.wds_v4.pkt_status = Some(st.clone());
                            if st.status == PktConnStatus::Connected && !st.reconfig_required {
                                match wds::get_runtime_settings(cli.as_ref()).await {
                                    Ok(rt) => {
                                        v4_rt = Some(rt.clone());
                                        snap.wds_v4.runtime = Some(rt);
                                        snap.wds_v4.handle = nh.v4_handle;
                                        snap.wds_v4.state = "connected";
                                        nh.v4_backoff.reset();
                                        nh.v4_next_retry_ms = 0;
                                        nh.v4_last_error = None;
                                        NATIVE_WDS_V4_CONNECTED.store(true, Ordering::Release);
                                    }
                                    Err(e) => {
                                        nh.v4_client = None;
                                        nh.v4_handle = None;
                                        nh.last_v4_ip = None;
                                        NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                                        v4_failed_this_tick = true;
                                        let d = nh.v4_backoff.next_delay();
                                        nh.v4_next_retry_ms = crate::state::mono_ms().saturating_add(d.as_millis() as u64);
                                        v4_retry_delay = Some(d);
                                        let msg = format!("get_runtime_settings: {e}");
                                        nh.v4_last_error = Some(msg.clone());
                                        snap.wds_v4.state = "backoff";
                                        snap.wds_v4.last_error = Some(msg);
                                    }
                                }
                            } else {
                                nh.v4_client = None;
                                nh.v4_handle = None;
                                nh.last_v4_ip = None;
                                NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                                snap.wds_v4.state = "disconnected";
                                let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                                teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                                flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                            }
                        } else {
                            nh.v4_client = None;
                            nh.v4_handle = None;
                            nh.last_v4_ip = None;
                            NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                            snap.wds_v4.state = "disconnected";
                            let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                            teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                            flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                        }
                    }

                    if cfg.ip_family.wants_v6()
                        && let Some(cli) = nh.v6_client.clone().filter(|c| c.is_alive())
                    {
                        if let Ok(st) = wds::get_pkt_srvc_status(cli.as_ref()).await {
                            snap.wds_v6.pkt_status = Some(st.clone());
                            if st.status == PktConnStatus::Connected && !st.reconfig_required {
                                match wds::get_runtime_settings(cli.as_ref()).await {
                                    Ok(mut rt) => {
                                        if !ipv6_bearer_changed(Some(&rt), nh.last_v6_key.as_ref())
                                            && let Some(applied_v6) = nh.last_v6_ip.as_ref()
                                        {
                                            rt.ipv6_addr = Some(applied_v6.clone());
                                        }
                                        v6_rt = Some(rt.clone());
                                        snap.wds_v6.runtime = Some(rt);
                                        snap.wds_v6.handle = nh.v6_handle;
                                        snap.wds_v6.state = "connected";
                                        nh.v6_backoff.reset();
                                        nh.v6_next_retry_ms = 0;
                                        nh.v6_last_error = None;
                                        NATIVE_WDS_V6_CONNECTED.store(true, Ordering::Release);
                                    }
                                    Err(e) => {
                                        nh.v6_client = None;
                                        nh.v6_handle = None;
                                        nh.last_v6_ip = None;
                                        nh.last_v6_key = None;
                                        NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                                        v6_failed_this_tick = true;
                                        let d = nh.v6_backoff.next_delay();
                                        nh.v6_next_retry_ms = crate::state::mono_ms().saturating_add(d.as_millis() as u64);
                                        v6_retry_delay = Some(d);
                                        let msg = format!("get_runtime_settings: {e}");
                                        nh.v6_last_error = Some(msg.clone());
                                        snap.wds_v6.state = "backoff";
                                        snap.wds_v6.last_error = Some(msg);
                                    }
                                }
                            } else {
                                nh.v6_client = None;
                                nh.v6_handle = None;
                                nh.last_v6_ip = None;
                                nh.last_v6_key = None;
                                NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                                snap.wds_v6.state = "disconnected";
                                let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                                teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                                flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                            }
                        } else {
                            nh.v6_client = None;
                            nh.v6_handle = None;
                            nh.last_v6_ip = None;
                            nh.last_v6_key = None;
                            NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                            snap.wds_v6.state = "disconnected";
                            let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                            teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                            flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                        }
                    }

                    // 2. Start missing IPv4 and IPv6 WDS sessions CONCURRENTLY (bounded to 30 s each)
                    //    so dual-stack attach never stalls back-to-back for 4 minutes.
                    let start_v4 = cfg.ip_family.wants_v4()
                        && nh.v4_client.is_none()
                        && !v4_failed_this_tick
                        && now_ms >= nh.v4_next_retry_ms;
                    let start_v6 = cfg.ip_family.wants_v6()
                        && nh.v6_client.is_none()
                        && !v6_failed_this_tick
                        && now_ms >= nh.v6_next_retry_ms;
                    if start_v4 {
                        snap.reconnect_attempts += 1;
                    }
                    if start_v6 {
                        snap.reconnect_attempts += 1;
                    }
                    let mut v4_snap_tmp = snap.wds_v4.clone();
                    let mut v6_snap_tmp = snap.wds_v6.clone();
                    let mut v4_warns = Vec::new();
                    let mut v6_warns = Vec::new();
                    // A start attempt can take up to 30 s. Keep reading indications meanwhile.
                    // Those about a family that is not being started (an established session,
                    // NAS registration) are applied at once, so a PDN drop on the other family
                    // strips its stale rmnet state now, not 30 s later. Only the indications of
                    // a family being started wait, until its new client is known.
                    let mut deferred_inds: Vec<QmiIndication> = Vec::new();
                    let mut applied_during_start = false;
                    let mut wake_after_start = false;
                    let (v4_start_res, v6_start_res) = {
                        let starts = async { tokio::join!(
                        async {
                            if start_v4 {
                                Some(
                                    bring_up_native_family(
                                        b,
                                        &ind_tx,
                                        &cfg,
                                        4,
                                        "WDS_V4",
                                        &mut v4_snap_tmp,
                                        &mut v4_warns,
                                    )
                                    .await,
                                )
                            } else {
                                None
                            }
                        },
                        async {
                            if start_v6 {
                                Some(
                                    bring_up_native_family(
                                        b,
                                        &ind_tx,
                                        &cfg,
                                        6,
                                        "WDS_V6",
                                        &mut v6_snap_tmp,
                                        &mut v6_warns,
                                    )
                                    .await,
                                )
                            } else {
                                None
                            }
                        },
                    ) };
                        tokio::pin!(starts);
                        loop {
                            tokio::select! {
                                biased;
                                res = &mut starts => break res,
                                Some(ind) = ind_rx.recv(), if deferred_inds.len() < 1024 => {
                                    if indication_waits_for_start(&ind, start_v4, start_v6) {
                                        deferred_inds.push(ind);
                                    } else {
                                        applied_during_start = true;
                                        wake_after_start |= apply_qmi_indication(&h, &mut nh, &cfg, ind).await;
                                    }
                                }
                            }
                        }
                    };
                    let after_ms = crate::state::mono_ms();
                    snap.warnings.extend(v4_warns);
                    snap.warnings.extend(v6_warns);

                    if cfg.ip_family.wants_v4() && nh.v4_client.is_none() && !v4_failed_this_tick {
                        if let Some(res) = v4_start_res {
                            snap.wds_v4 = v4_snap_tmp;
                            match res {
                                Ok((c, hdl, rt)) => {
                                    nh.v4_session = nh.v4_session.wrapping_add(1);
                                    nh.v4_client = Some(c);
                                    nh.v4_handle = Some(hdl);
                                    nh.v4_backoff.reset();
                                    nh.v4_next_retry_ms = 0;
                                    nh.v4_last_error = None;
                                    NATIVE_WDS_V4_CONNECTED.store(true, Ordering::Release);
                                    v4_rt = Some(rt);
                                }
                                Err(e) => {
                                    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                                    let d = nh.v4_backoff.next_delay();
                                    nh.v4_next_retry_ms = after_ms.saturating_add(d.as_millis() as u64);
                                    v4_retry_delay = Some(d);
                                    let msg = e.to_string();
                                    nh.v4_last_error = Some(msg.clone());
                                    snap.wds_v4.state = "backoff";
                                    snap.wds_v4.last_error = Some(msg);
                                }
                            }
                        } else {
                            NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                            let rem_ms = nh.v4_next_retry_ms.saturating_sub(after_ms);
                            v4_retry_delay = Some(Duration::from_millis(rem_ms.max(1000)));
                            snap.wds_v4.state = "backoff";
                            snap.wds_v4.last_error = nh.v4_last_error.clone();
                        }
                    }

                    if cfg.ip_family.wants_v6() && nh.v6_client.is_none() && !v6_failed_this_tick {
                        if let Some(res) = v6_start_res {
                            snap.wds_v6 = v6_snap_tmp;
                            match res {
                                Ok((c, hdl, rt)) => {
                                    nh.v6_session = nh.v6_session.wrapping_add(1);
                                    nh.v6_client = Some(c);
                                    nh.v6_handle = Some(hdl);
                                    nh.v6_backoff.reset();
                                    nh.v6_next_retry_ms = 0;
                                    nh.v6_last_error = None;
                                    NATIVE_WDS_V6_CONNECTED.store(true, Ordering::Release);
                                    v6_rt = Some(rt);
                                }
                                Err(e) => {
                                    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                                    let d = nh.v6_backoff.next_delay();
                                    nh.v6_next_retry_ms = after_ms.saturating_add(d.as_millis() as u64);
                                    v6_retry_delay = Some(d);
                                    let msg = e.to_string();
                                    nh.v6_last_error = Some(msg.clone());
                                    snap.wds_v6.state = "backoff";
                                    snap.wds_v6.last_error = Some(msg);
                                }
                            }
                        } else {
                            NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                            let rem_ms = nh.v6_next_retry_ms.saturating_sub(after_ms);
                            v6_retry_delay = Some(Duration::from_millis(rem_ms.max(1000)));
                            snap.wds_v6.state = "backoff";
                            snap.wds_v6.last_error = nh.v6_last_error.clone();
                        }
                    }

                    if !deferred_inds.is_empty() || applied_during_start {
                        let mut wake_again = wake_after_start;
                        for ind in deferred_inds {
                            wake_again |= apply_qmi_indication(&h, &mut nh, &cfg, ind).await;
                        }
                        {
                            let stored = h.snapshot.read().await;
                            snap.indications_received = stored.indications_received;
                            snap.last_indication = stored.last_indication.clone();
                        }
                        // A session that dropped while the other family was starting is gone:
                        // do not configure the kernel for it.
                        if nh.v4_client.is_none() && v4_rt.take().is_some() {
                            snap.wds_v4.state = "disconnected";
                        }
                        if nh.v6_client.is_none() && v6_rt.take().is_some() {
                            snap.wds_v6.state = "disconnected";
                        }
                        if wake_again {
                            h.wake.notify_one();
                        }
                    }

                    NATIVE_WDS_V4_CONNECTED.store(v4_rt.is_some(), Ordering::Release);
                    NATIVE_WDS_V6_CONNECTED.store(v6_rt.is_some(), Ordering::Release);
                    if v4_rt.is_none() && v6_rt.is_none() && cfg.manage_dns && nh.saved_resolv.is_some() {
                        nh.applied_dns.clear();
                        let _ = restore_native_dns(&mut nh.saved_resolv).await;
                        persist_native_handoff_state(&nh, &cfg, true);
                    }

                    let cur_sig = AppliedCfgSig::from(&cfg);
                    let v4_changed = v4_rt.as_ref().and_then(|r| r.ipv4_addr.clone()) != nh.last_v4_ip;
                    let v6_changed = ipv6_bearer_changed(v6_rt.as_ref(), nh.last_v6_key.as_ref());
                    let desired_mtu = resolve_dual_stack_link_mtu(
                        v4_rt.as_ref().and_then(|r| r.mtu),
                        v6_rt.as_ref().and_then(|r| r.mtu),
                    );
                    let mtu_changed = desired_mtu != nh.last_link_mtu;
                    let cfg_changed = nh.last_applied_sig.as_ref() != Some(&cur_sig);
                    // Drift re-applies only the family whose address/route went missing.
                    let force_v4 = std::mem::take(&mut nh.force_reapply_v4);
                    let force_v6 = std::mem::take(&mut nh.force_reapply_v6);
                    let apply_v4 = cfg_changed || v4_changed || (force_v4 && v4_rt.is_some());
                    let apply_v6 = cfg_changed || v6_changed || (force_v6 && v6_rt.is_some());
                    let has_v4 = v4_rt.as_ref().and_then(|r| r.ipv4_addr.as_ref()).is_some();
                    let has_v6 = v6_rt.as_ref().and_then(|r| r.ipv6_addr.as_ref()).is_some();
                    // Keep the `forward` MSS clamp chain active even when `cfg.ippt == true`
                    // (only omit `postrouting masquerade` when `cfg.ippt && cfg.ippt_skip_nat`).
                    let want_masq = has_v4 && !(cfg.ippt && cfg.ippt_skip_nat);
                    if (apply_v4 || apply_v6 || mtu_changed) && (v4_rt.is_some() || v6_rt.is_some()) {
                        if cfg_changed && nh.last_applied_sig.is_some() {
                            // The bearer stays up and NAT is re-applied below in one transaction
                            // (new masquerade/flowtable setting included): do not remove it first.
                            let keep_nat = (has_v4 || has_v6) && native_nat_refresh_is_atomic();
                            teardown_ipa_and_dns(&mut nh, &cfg, !cfg.manage_dns, keep_nat, &mut snap.warnings).await;
                        } else if (apply_v4 || apply_v6)
                            && let Some(prev) = nh.last_applied_sig.as_ref().cloned()
                        {
                            let tear_iface = nh.last_resolved_iface.clone().unwrap_or_else(|| prev.iface.clone());
                            teardown_ipa_and_routes(
                                &mut nh,
                                &tear_iface,
                                &prev,
                                apply_v4,
                                apply_v6,
                                &mut snap.warnings,
                            )
                            .await;
                        }
                        // Firewall first: masquerade, the MSS clamp and the forward-accept rule are
                        // in place before the default route makes the bearer reachable from the LAN.
                        let want_flow = effective_flow_offload(&cfg, &mut snap.warnings);
                        let mut nat_applied = false;
                        if has_v4 || has_v6 {
                            let (pre_if, pre_mux) = (cfg.iface.clone(), cfg.mux_id);
                            let pre_resolved = tokio::task::spawn_blocking(move || {
                                netlink::list_links().ok().and_then(|links| {
                                    netlink::resolve_rmnet_link(&links, &pre_if, pre_mux).map(|l| l.name.clone())
                                })
                            })
                            .await
                            .ok()
                            .flatten();
                            if let Some(pre_iface) = pre_resolved {
                                apply_native_nat(
                                    &mut nh,
                                    &pre_iface,
                                    want_masq,
                                    desired_mtu,
                                    want_flow,
                                    &mut snap.warnings,
                                )
                                .await;
                                nat_applied = true;
                            }
                        }
                        match apply_native_netlink(
                            &cfg,
                            v4_rt.as_ref(),
                            v6_rt.as_ref(),
                            apply_v4,
                            apply_v6,
                            mtu_changed,
                        )
                        .await
                        {
                            Ok(applied) => {
                                let prev_v4_for_ct = nh.last_applied_v4_ip.clone();
                                let prev_v6_key_for_ct = nh.last_applied_v6_key.clone();
                                let prev_v6_ip_for_ct = nh.last_applied_v6_ip.clone();
                                snap.netlink_updates += 1;
                                let resolved_iface = applied.resolved_iface.clone();
                                nh.last_link_mtu = applied.link_mtu;
                                if apply_v4 {
                                    let new_v4 = applied.v4_ip.map(|ip| ip.to_string());
                                    nh.last_v4_ip = new_v4.clone();
                                    if new_v4.is_some() {
                                        nh.last_applied_v4_ip = new_v4;
                                    }
                                    nh.ippt_host_ip = applied.ippt_host_ip;
                                }
                                if apply_v6 {
                                    let new_v6_key = v6_rt.as_ref().and_then(ipv6_bearer_key);
                                    nh.last_v6_ip = applied.v6_addr_str.clone();
                                    nh.last_v6_key = new_v6_key.clone();
                                    if applied.v6_addr_str.is_some() {
                                        nh.last_applied_v6_ip = applied.v6_addr_str.clone();
                                    }
                                    if new_v6_key.is_some() {
                                        nh.last_applied_v6_key = new_v6_key;
                                    }
                                    nh.v6_dns_routes = applied.v6_dns;
                                    if let Some(v6_s) = applied.v6_addr_str.as_deref()
                                        && let Ok(v6_addr) = v6_s.parse::<Ipv6Addr>()
                                        && !v6_addr.is_unspecified()
                                        && !v6_addr.is_loopback()
                                        && !v6_addr.is_multicast()
                                        && !v6_addr.is_unicast_link_local()
                                    {
                                        let new_prefix = mask_ipv6_prefix(v6_addr, 64);
                                        if let Some(old_prefix) = nh.prev_v6_prefix
                                            && old_prefix != new_prefix
                                        {
                                            state.push_daemon_log(format!(
                                                "dataplane: native IPv6 prefix rotated {old_prefix}/64 -> {new_prefix}/64; broadcasting RFC 9096 deprecation RAs on br-lan"
                                            ));
                                            let st_ra = state.clone();
                                            tokio::spawn(async move {
                                                if let Err(e) = send_rfc9096_deprecate_ra_on_lan(old_prefix).await {
                                                    st_ra.push_daemon_log(format!(
                                                        "dataplane: RFC 9096 deprecation RA skipped/failed for {old_prefix}/64: {e}"
                                                    ));
                                                }
                                            });
                                        }
                                        nh.prev_v6_prefix = Some(new_prefix);
                                    }
                                }
                                nh.last_applied_sig = Some(cur_sig);
                                nh.last_resolved_iface = Some(resolved_iface.clone());

                                flush_stale_wan_conntrack_and_reload_odhcpd(
                                    prev_v4_for_ct.as_deref(),
                                    v4_changed && applied.v4_ip.is_some(),
                                    prev_v6_key_for_ct.as_ref(),
                                    prev_v6_ip_for_ct.as_deref(),
                                    v6_changed && applied.v6_addr_str.is_some(),
                                )
                                .await;

                                // Tuning is per interface, not per bearer: a reconnect on the same
                                // interface keeps it (the 60 s drift check re-applies anything lost).
                                if cfg.kernel_tuning != KernelTuningProfile::HighThroughput {
                                    nh.last_tuned_iface = None;
                                } else if nh.last_tuned_iface.as_deref() != Some(resolved_iface.as_str()) {
                                    let tune_if = resolved_iface.clone();
                                    let warns = tokio::task::spawn_blocking(move || {
                                        apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some(&tune_if))
                                    })
                                    .await
                                    .unwrap_or_default();
                                    *h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()) = warns;
                                    nh.last_tuned_iface = Some(resolved_iface.clone());
                                }

                                if apply_v4
                                    && cfg.ippt
                                    && let Some(mac) = cfg.ippt_mac.as_deref()
                                {
                                    let mut ipa_cfg = cfg.clone();
                                    ipa_cfg.iface = resolved_iface.clone();
                                    let args = build_ipa_ippass_enable_args(&ipa_cfg, mac);
                                    match run_ipa_cli(&args).await {
                                        Ok(true) => {
                                            nh.ipa_ippt_active = true;
                                            nh.ipa_ippt_mac = Some(mac.to_string());
                                        }
                                        Ok(false) => {
                                            snap.warnings.push("/usr/bin/ipa not found; hardware IPAv5 IPPT not programmed".into());
                                        }
                                        Err(e) => snap.warnings.push(e),
                                    }
                                    if let Some(v4_ip) = applied.v4_ip {
                                        let gw = v4_rt
                                            .as_ref()
                                            .and_then(|r| r.ipv4_gateway.as_deref())
                                            .and_then(|s| s.parse::<Ipv4Addr>().ok());
                                        match write_ippt_dnsmasq_conf(mac, v4_ip, gw).await {
                                            Ok(()) => nh.ippt_dnsmasq_active = true,
                                            Err(e) => snap.warnings.push(format!("IPPT dnsmasq config: {e}")),
                                        }
                                    }
                                } else if !cfg.ippt
                                    && (nh.ippt_dnsmasq_active
                                        || Path::new(&crate::paths::p(IPPT_DNSMASQ_CONF_PATH)).exists())
                                {
                                    if let Err(e) = remove_ippt_dnsmasq_conf().await {
                                        snap.warnings.push(e);
                                    }
                                    nh.ippt_dnsmasq_active = false;
                                }

                                if apply_v6
                                    && cfg.ipv6_prefix_sharing
                                    && let Some(v6_s) = applied.v6_addr_str.as_deref()
                                    && let Some(prefix64) = ipv6_upper64_prefix(v6_s)
                                {
                                    let args = build_ipa_v6_sharing_enable_args(&prefix64, &resolved_iface);
                                    match run_ipa_cli(&args).await {
                                        Ok(true) => nh.ipa_v6_sharing_prefix = Some(prefix64),
                                        Ok(false) => {}
                                        Err(e) => snap.warnings.push(e),
                                    }
                                }

                                if cfg.manage_dns {
                                    let dns = collect_runtime_dns(v4_rt.as_ref(), v6_rt.as_ref());
                                    if cfg_changed || dns != nh.applied_dns {
                                        match apply_native_dns(&mut nh.saved_resolv, &dns).await {
                                            Ok(true) => nh.applied_dns = dns,
                                            Ok(false) => {
                                                let _ = restore_native_dns(&mut nh.saved_resolv).await;
                                                nh.applied_dns.clear();
                                            }
                                            Err(e) => snap.warnings.push(format!("native DNS: {e}")),
                                        }
                                    }
                                }

                                // Normally done above, before the route. Repeat only if it could not
                                // run there (link not resolvable yet), the kernel resolved a
                                // different interface/MTU, or the first attempt failed.
                                if (has_v4 || has_v6)
                                    && (!nat_applied
                                        || nh.native_nat.as_ref().is_none_or(|st| {
                                            st.iface != resolved_iface
                                                || st.link_mtu != applied.link_mtu.clamp(1280, 1500)
                                        }))
                                {
                                    apply_native_nat(
                                        &mut nh,
                                        &resolved_iface,
                                        want_masq,
                                        applied.link_mtu,
                                        want_flow,
                                        &mut snap.warnings,
                                    )
                                    .await;
                                }
                                // The bearer forwards now; only here is the fw4 include written
                                // and validated (`fw4 check` can take seconds).
                                sync_native_fw4_include(&mut nh, &mut snap.warnings).await;
                                persist_native_handoff_state(&nh, &cfg, true);
                                nh.netlink_backoff.reset();
                            }
                            Err(e) => {
                                netlink_err = true;
                                netlink_delay = Some(nh.netlink_backoff.next_delay());
                                snap.warnings.push(format!("native netlink config: {e}"));
                            }
                        }
                    } else if v4_rt.is_some() || v6_rt.is_some() {
                        nh.netlink_backoff.reset();
                        let forced_heal = FORCE_FW_HEAL.swap(false, Ordering::AcqRel);
                        // Self-heal firewall rules immediately on fw4 reload notification or ~every 60s.
                        if (forced_heal || native_tick.is_multiple_of(4))
                            && let Some(active_iface) = nh.last_resolved_iface.clone()
                        {
                            let last_mtu = nh.last_link_mtu;
                            let want_flow = effective_flow_offload(&cfg, &mut snap.warnings);
                            if heal_native_firewall_if_needed(
                                &mut nh,
                                &active_iface,
                                want_masq,
                                last_mtu,
                                want_flow,
                                &mut snap.warnings,
                            )
                            .await
                            {
                                state.push_daemon_log("dataplane: healed missing fw4/nft/iptables native rules");
                            }
                        }
                    }

                    if v4_rt.is_none() {
                        nh.v4_usable = None;
                        nh.v4_probe_failures = 0;
                        set_wds_family_usable(false, None);
                    }
                    if v6_rt.is_none() {
                        nh.v6_usable = None;
                        nh.v6_probe_failures = 0;
                        set_wds_family_usable(true, None);
                    }

                    // 3. Poll QMI WDS hardware packet statistics (drops/overflows) every 30 s.
                    let stats_now_ms = crate::state::mono_ms();
                    if let Some(cli) = nh
                        .v4_client
                        .as_ref()
                        .or(nh.v6_client.as_ref())
                        .filter(|c| c.is_alive())
                    {
                        if nh.last_wds_stats_ms == 0
                            || stats_now_ms.saturating_sub(nh.last_wds_stats_ms) >= WDS_STATS_POLL_INTERVAL_MS
                        {
                            nh.last_wds_stats_ms = stats_now_ms;
                            if let Ok(pstats) = wds::get_pkt_statistics(cli.as_ref()).await {
                                nh.wds_tx_drops = pstats.tx_dropped;
                                nh.wds_rx_drops = pstats.rx_dropped;
                                nh.wds_tx_overflows = pstats.tx_overflows;
                                nh.wds_rx_overflows = pstats.rx_overflows;
                            }
                        }
                    } else {
                        nh.last_wds_stats_ms = 0;
                        nh.wds_tx_drops = None;
                        nh.wds_rx_drops = None;
                        nh.wds_tx_overflows = None;
                        nh.wds_rx_overflows = None;
                    }

                    // 4. Zombie-PDN detection runs off this loop: the wait below schedules a
                    //    background probe round and step 0b acts on its verdict.
                    let (healthy, sleep_dur, sup_state) = evaluate_native_bearer_health(
                        v4_rt.is_some(),
                        v6_rt.is_some(),
                        netlink_err,
                        v4_retry_delay,
                        v6_retry_delay,
                        netlink_delay,
                    );
                    if healthy {
                        let _ = NATIVE_CONNECTED_SINCE.compare_exchange(
                            0,
                            crate::state::mono_ms(),
                            Ordering::Release,
                            Ordering::Relaxed,
                        );
                    } else if v4_rt.is_none() && v6_rt.is_none() {
                        NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                    }
                    next_sleep = sleep_dur;
                    snap.supervisor_state = sup_state;
                }
            }
        }

        // Self-heal drifted high-throughput sysctls (incl. late S98postboot.init cpu_gov/autosleep)
        // regardless of whether the cellular bearer is attached yet (~every 60s).
        let active_iface = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
        if cfg.kernel_tuning == KernelTuningProfile::HighThroughput && loop_tick.is_multiple_of(4) {
            let iface_chk = active_iface.clone();
            let healed = tokio::task::spawn_blocking(move || {
                if kernel_tuning_drifted(&iface_chk) {
                    Some(apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some(&iface_chk)))
                } else {
                    None
                }
            })
            .await
            .unwrap_or(None);
            if let Some(warns) = healed {
                *h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()) = warns;
                state.push_daemon_log("dataplane: healed drifted high-throughput sysctls");
            }
        }

        if cfg.sfe_fastpath && loop_tick.is_multiple_of(4) && !is_sfe_loaded() {
            snap.warnings.extend(
                reconcile_sfe_fastpath_with_guard(
                    true,
                    false,
                    cfg.preserve_ipa_offload,
                    cfg.ippt,
                )
                .await,
            );
        }

        snap.ipa_cli_present = Path::new(&crate::paths::p("/usr/bin/ipa")).exists();
        snap.sfe_loaded = is_sfe_loaded();
        snap.applied_dns = nh.applied_dns.clone();
        snap.active_ippt_mac = nh.ipa_ippt_mac.clone();
        snap.ipa_ippt_active = nh.ipa_ippt_active;
        snap.ipa_v6_sharing_prefix = nh.ipa_v6_sharing_prefix.clone();
        snap.v4_usable = nh.v4_usable;
        snap.v6_usable = nh.v6_usable;
        snap.v4_probe_failures = nh.v4_probe_failures;
        snap.v6_probe_failures = nh.v6_probe_failures;
        snap.wds_tx_drops = nh.wds_tx_drops;
        snap.wds_rx_drops = nh.wds_rx_drops;
        snap.wds_tx_overflows = nh.wds_tx_overflows;
        snap.wds_rx_overflows = nh.wds_rx_overflows;
        let tw = h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let have_kernel = KERNEL_TELEMETRY_AT_MS.load(Ordering::Relaxed) != 0;
        // Without the process flags of this pass the collection would walk
        // /proc itself, so it runs then as well.
        if cached_tick_procs.is_none()
            || kernel_telemetry_due(loop_tick, dataplane_watched(&state), have_kernel)
        {
            snap.kernel =
                collect_kernel_telemetry_async(cfg.kernel_tuning, tw, Some(active_iface), cached_tick_procs).await;
            KERNEL_TELEMETRY_AT_MS.store(crate::state::mono_ms().max(1), Ordering::Relaxed);
        } else {
            // Nobody is looking: keep the last collection, with this pass's
            // process flags and tuning warnings.
            let mut kernel = h.snapshot.read().await.kernel.clone();
            if let Some(p) = cached_tick_procs {
                kernel.ipacm_running = p[0];
                kernel.qcmap_running = p[1];
                kernel.netmgrd_running = p[2];
            }
            kernel.active_tuning = cfg.kernel_tuning;
            kernel.tuning_warnings = tw;
            snap.kernel = kernel;
        }
        idle_procs = Some([snap.kernel.ipacm_running, snap.kernel.qcmap_running, snap.kernel.netmgrd_running]);
        if cfg.preserve_ipa_offload && !snap.kernel.ipa_dev_present {
            snap.warnings.push("/dev/ipa device not present".into());
        }
        // Full dumps are the safety net. While the kernel reports changes as events, dump
        // only when something changed, and otherwise once every 4th pass (~60 s).
        let nl_events = netlink::event_monitor_active();
        let nl_gen = netlink::event_generation();
        let dump_current = last_nl_dump
            .as_ref()
            .is_some_and(|(g, iface)| *g == nl_gen && *iface == cfg.iface);
        if !nl_events || !dump_current || loop_tick.is_multiple_of(4) {
            refresh_netlink_into(&mut snap, &cfg.iface).await;
            last_nl_dump = Some((nl_gen, cfg.iface.clone()));
            if cfg.mode == DataplaneMode::Native {
                match native_drift_needs_reapply(
                    &mut nh,
                    &snap.links,
                    &snap.addrs,
                    &snap.routes,
                    crate::state::mono_ms(),
                ) {
                    DriftCheck::Reapply(reason) => {
                        state.push_daemon_log(format!(
                            "dataplane: {reason}; re-applying native link configuration"
                        ));
                        h.wake.notify_one();
                    }
                    // Not repaired yet: this dump must not count as current.
                    DriftCheck::Deferred => last_nl_dump = None,
                    DriftCheck::Clean => {}
                }
            } else {
                nh.drift_recheck_at_ms = 0;
            }
        } else {
            let stored = h.snapshot.read().await;
            snap.links = stored.links.clone();
            snap.addrs = stored.addrs.clone();
            snap.routes = stored.routes.clone();
        }
        snap.netlink_events_active = nl_events;
        snap.netlink_drift_reapplies = nh.netlink_drift_reapplies;
        snap.flow_offload_active = nh.native_nat.as_ref().is_some_and(|st| st.flow_offload);
        let ind_drops_now = qmi::qrtr::indications_dropped_total();
        snap.indications_dropped = ind_drops_now;
        if ind_drops_now != ind_drops_at_start {
            // Lost while this pass was already past its polls: run another one straight away.
            h.wake.notify_one();
        }
        snap.qrtr = qrtr_telemetry_from(b.snapshot());
        let need_services = snap.qrtr.services.is_empty();
        *h.snapshot.write().await = snap;

        if h.shutdown_requested.load(Ordering::Acquire) {
            break;
        }

        let sleep_deadline = tokio::time::Instant::now() + next_sleep;
        loop {
            let probe_wait = if cfg.mode == DataplaneMode::Native && !live_inflight {
                liveness_probe_due_in(&nh, crate::state::mono_ms())
            } else {
                None
            };
            let drift_wait = if cfg.mode == DataplaneMode::Native {
                drift_recheck_due_in(nh.drift_recheck_at_ms, crate::state::mono_ms())
            } else {
                None
            };
            tokio::select! {
                _ = tokio::time::sleep_until(sleep_deadline) => break,
                _ = h.wake.notified() => break,
                _ = async {
                    match probe_wait {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending().await,
                    }
                } => {
                    nh.last_liveness_probe_ms = crate::state::mono_ms();
                    // Our own speed test saturates the bearer; a probe then says nothing.
                    if !crate::speedtest::is_self_traffic_active() {
                        let probe_iface = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                        spawn_liveness_probe(&nh, probe_iface, live_tx.clone());
                        live_inflight = true;
                    }
                }
                Some(res) = live_rx.recv() => {
                    live_inflight = false;
                    let zombie = fold_liveness_result(
                        &mut nh,
                        &res,
                        crate::state::mono_ms(),
                        crate::obs::failover::is_active(),
                    );
                    {
                        let mut stored = h.snapshot.write().await;
                        stored.v4_usable = nh.v4_usable;
                        stored.v6_usable = nh.v6_usable;
                        stored.v4_probe_failures = nh.v4_probe_failures;
                        stored.v6_probe_failures = nh.v6_probe_failures;
                    }
                    if zombie {
                        break;
                    }
                }
                kernel_event = async {
                    tokio::select! {
                        _ = nl_wake.notified() => true,
                        // A drift that was rate-limited is looked at again when the limit expires.
                        _ = async {
                            match drift_wait {
                                Some(d) => tokio::time::sleep(d).await,
                                None => std::future::pending().await,
                            }
                        } => false,
                    }
                } => {
                    if kernel_event {
                        // Let a burst (address + routes of one change) settle, then look once.
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                    nh.drift_recheck_at_ms = 0;
                    let nl_gen = netlink::event_generation();
                    if let Ok((links, addrs, routes)) = dump_netlink_filtered(&cfg.iface).await {
                        last_nl_dump = Some((nl_gen, cfg.iface.clone()));
                        let drift = if cfg.mode == DataplaneMode::Native {
                            native_drift_needs_reapply(&mut nh, &links, &addrs, &routes, crate::state::mono_ms())
                        } else {
                            DriftCheck::Clean
                        };
                        if drift == DriftCheck::Deferred {
                            last_nl_dump = None;
                        }
                        {
                            let mut stored = h.snapshot.write().await;
                            stored.links = links;
                            stored.addrs = addrs;
                            stored.routes = routes;
                            stored.netlink_drift_reapplies = nh.netlink_drift_reapplies;
                        }
                        if let DriftCheck::Reapply(reason) = drift {
                            state.push_daemon_log(format!(
                                "dataplane: {reason}; re-applying native link configuration"
                            ));
                            break;
                        }
                    }
                }
                Some(ind) = ind_rx.recv() => {
                    // Process first indication immediately (so WDS PDN drop strips stale rmnet state in <1 ms).
                    // Routine informational NAS_SYS_INFO_IND updates where registration state did not change
                    // update the cached snapshot in place without waking a full heavy supervisor pass.
                    let mut wake_now = apply_qmi_indication(&h, &mut nh, &cfg, ind).await;
                    if wake_now {
                        let burst = drain_coalesced_indications(&mut ind_rx, &h.wake, QMI_IND_DEBOUNCE_WINDOW).await;
                        for extra in burst {
                            let _ = apply_qmi_indication(&h, &mut nh, &cfg, extra).await;
                        }
                        break;
                    }
                    while let Ok(extra) = ind_rx.try_recv() {
                        if apply_qmi_indication(&h, &mut nh, &cfg, extra).await {
                            wake_now = true;
                        }
                    }
                    if wake_now {
                        break;
                    }
                }
                ev = recv_bus_wakeup(bus_rx.as_mut(), Some(b.as_ref()), last_ssr_count, need_services) => {
                    if let QrtrBusEvent::Ssr { node, reason } = ev {
                        let cur_ssr = b.snapshot().ssr_count;
                        if cur_ssr > last_ssr_count {
                            last_ssr_count = cur_ssr;
                            handle_modem_ssr(&state, &mut ph, &mut nh, node, last_ssr_count, &reason);
                            if cfg.mode == DataplaneMode::Native {
                                let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                                let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                                flush_rmnet_stale_state(flush_if, flush_tbl).await;
                            }
                            pending_phy_reenable = true;
                        }
                    }
                    break;
                }
            }
        }
    }

    // Clean shutdown teardown when Native mode was active: stop WDS handles, strip stale
    // rules/addresses, restore vendor QCMAP/netmgrd, mwan3, DNS, and original pre-tuning sysctls.
    let cfg = h.config.read().await.clone();
    let was_native = cfg.mode == DataplaneMode::Native
        || NATIVE_MODE_ACTIVE.load(Ordering::Acquire)
        || nh.has_native_state()
        || nh.vendor_daemons_stopped
        || nh.mwan3_stopped;
    if was_native {
        state.push_daemon_log("dataplane: tearing down native mode cleanly on shutdown");
        teardown_native_handles(&state, &mut nh, &cfg, true).await;
        let iface_opt = Some(cfg.iface.clone());
        let _ = tokio::task::spawn_blocking(move || {
            apply_kernel_tuning(KernelTuningProfile::Default, iface_opt.as_deref())
        })
        .await;
        if nh.vendor_daemons_stopped || cfg.mode == DataplaneMode::Native {
            start_vendor_cm_daemons().await;
            nh.vendor_daemons_stopped = false;
        }
        if nh.mwan3_stopped {
            start_mwan3().await;
            nh.mwan3_stopped = false;
        }
        NATIVE_MODE_ACTIVE.store(false, Ordering::Release);
        clear_persisted_native_state();
    }
}

// ── REST Handlers ───────────────────────────────────────────────────────────

/// A watched supervisor refreshes kernel telemetry every pass (15 s; a start
/// attempt can stretch one to ~30 s). Older than this, the request collects it.
const STATUS_KERNEL_CACHE_MAX_AGE_SECS: u64 = 45;

async fn get_status() -> Response {
    let h = hub();
    let cfg = h.config.read().await.clone();
    let mut snap = h.snapshot.read().await.clone();
    // The supervisor refreshes kernel telemetry every pass while someone is
    // looking (this request counts); serve that copy. Recompute (sysfs/procfs
    // reads plus a /proc walk) only when the last collection is too old: the
    // first request after an idle stretch, or a stalled supervisor.
    let now_mono = crate::state::mono_ms();
    STATUS_REQUEST_AT_MS.store(now_mono.max(1), Ordering::Relaxed);
    let kernel_at = KERNEL_TELEMETRY_AT_MS.load(Ordering::Relaxed);
    let kernel_stale = kernel_at == 0
        || now_mono.saturating_sub(kernel_at) > STATUS_KERNEL_CACHE_MAX_AGE_SECS * 1000;
    if kernel_stale || now_secs().saturating_sub(snap.updated_at) > STATUS_KERNEL_CACHE_MAX_AGE_SECS {
        let tw = h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()).clone();
        snap.kernel = collect_kernel_telemetry_async(cfg.kernel_tuning, tw, Some(cfg.iface.clone()), None).await;
    }
    snap.ipa_cli_present = Path::new(&crate::paths::p("/usr/bin/ipa")).exists();
    snap.sfe_loaded = is_sfe_loaded();
    Json(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "snapshot": snap,
    }))
    .into_response()
}

pub fn validate_full_config(next: &DataplaneConfig) -> Result<(), String> {
    netlink::validate_managed_iface(next.iface.trim())?;
    if !(1..=254).contains(&next.mux_id) {
        return Err("muxId must be between 1 and 254".into());
    }
    if !(1..=16).contains(&next.ep_type) {
        return Err("epType must be between 1 and 16".into());
    }
    if !(1..=32).contains(&next.ep_iface_id) {
        return Err("epIfaceId must be between 1 and 32".into());
    }
    if !(1..=24).contains(&next.profile_index) {
        return Err("profileIndex must be between 1 and 24".into());
    }
    netlink::validate_managed_table(next.route_table)?;
    if let Some(mac) = next.ippt_mac.as_deref() {
        validate_unicast_mac(mac)?;
    }
    validate_ippt_dev_type(&next.ippt_dev_type)?;
    if next.ippt_vlan > 4094 {
        return Err("ipptVlan must be between 0 and 4094".into());
    }
    if next.mode == DataplaneMode::Native && next.ippt && next.ippt_mac.is_none() {
        return Err("ipptMac is required when enabling IP Passthrough in native mode".into());
    }
    Ok(())
}

pub async fn apply_config_from_backup(app: &AppState, mut next: DataplaneConfig) -> Result<(), String> {
    next.iface = next.iface.trim().to_string();
    if let Some(mac) = next.ippt_mac.take() {
        let m = mac.trim();
        if !m.is_empty() {
            next.ippt_mac = Some(validate_unicast_mac(m)?);
        }
    }
    next.ippt_dev_type = validate_ippt_dev_type(&next.ippt_dev_type)?;
    validate_full_config(&next)?;

    let h = hub();
    let prev = h.config.read().await.clone();
    let next_to_save = next.clone();
    crate::paths::spawn_blocking(move || save_config(&next_to_save))
        .await
        .map_err(|e| format!("save dataplane config task panicked: {e}"))?
        .map_err(|e| format!("save dataplane config: {e}"))?;
    if next.kernel_tuning != prev.kernel_tuning || next.iface != prev.iface {
        let iface_s = next.iface.clone();
        let kt = next.kernel_tuning;
        let warns = tokio::task::spawn_blocking(move || apply_kernel_tuning(kt, Some(&iface_s)))
            .await
            .unwrap_or_default();
        *h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()) = warns;
    }
    if next.sfe_fastpath != prev.sfe_fastpath
        || (next.sfe_fastpath
            && (next.preserve_ipa_offload != prev.preserve_ipa_offload || next.ippt != prev.ippt))
    {
        let _ = reconcile_sfe_fastpath_with_guard(
            next.sfe_fastpath,
            !next.sfe_fastpath,
            next.preserve_ipa_offload,
            next.ippt,
        )
        .await;
    }
    *h.config.write().await = next.clone();
    if next.mode == DataplaneMode::Native {
        mark_native_configured(&h);
    }
    h.wake.notify_one();
    app.push_daemon_log(format!(
        "dataplane: config restored (mode={}, iface={}, profile={}, tuning={})",
        next.mode.as_str(),
        next.iface,
        next.profile_index,
        next.kernel_tuning.as_str(),
    ));
    Ok(())
}

async fn get_profiles() -> Response {
    let h = hub();
    let snap = h.snapshot.read().await;
    Json(serde_json::json!({
        "status": "ok",
        "source": snap.profiles_source,
        "profiles": snap.profiles,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigReq {
    #[serde(default)]
    pub mode: Option<DataplaneMode>,
    #[serde(default)]
    pub iface: Option<String>,
    #[serde(default)]
    pub mux_id: Option<u8>,
    #[serde(default)]
    pub ep_type: Option<u32>,
    #[serde(default)]
    pub ep_iface_id: Option<u32>,
    #[serde(default)]
    pub profile_index: Option<u8>,
    #[serde(default)]
    pub ip_family: Option<IpFamily>,
    #[serde(default)]
    pub route_table: Option<u32>,
    #[serde(default)]
    pub ippt: Option<bool>,
    #[serde(default)]
    pub ippt_mac: Option<String>,
    #[serde(default)]
    pub ippt_dev_type: Option<String>,
    #[serde(default)]
    pub ippt_skip_nat: Option<bool>,
    #[serde(default)]
    pub ippt_vlan: Option<u16>,
    #[serde(default)]
    pub manage_dns: Option<bool>,
    #[serde(default)]
    pub ipv6_prefix_sharing: Option<bool>,
    #[serde(default)]
    pub preserve_ipa_offload: Option<bool>,
    #[serde(default)]
    pub kernel_tuning: Option<KernelTuningProfile>,
    #[serde(default)]
    pub sfe_fastpath: Option<bool>,
    #[serde(default)]
    pub flow_offload: Option<bool>,
    #[serde(default)]
    pub confirm: Option<String>,
}

async fn post_config(
    State(ctx): State<HttpCtx>,
    Json(req): Json<ConfigReq>,
) -> Response {
    let h = hub();
    let prev = h.config.read().await.clone();
    let mut next = prev.clone();
    let iface_updated = req.iface.is_some();
    let explicit_mux = req.mux_id.is_some();

    if let Some(m) = req.mode {
        next.mode = m;
    }
    if let Some(iface) = req.iface {
        let iface = iface.trim().to_string();
        if let Err(e) = netlink::validate_managed_iface(&iface) {
            return bad(e);
        }
        next.iface = iface;
    }
    if let Some(mux) = req.mux_id {
        if !(1..=254).contains(&mux) {
            return bad("muxId must be between 1 and 254");
        }
        next.mux_id = mux;
    }
    if iface_updated && !explicit_mux {
        let links = h.snapshot.read().await.links.clone();
        if let Some(link) = netlink::resolve_rmnet_link(&links, &next.iface, next.mux_id)
            && let Some(m) = link.rmnet_mux_id
            && (1..=254).contains(&m)
        {
            next.mux_id = m as u8;
        }
    }
    if let Some(ept) = req.ep_type {
        if !(1..=16).contains(&ept) {
            return bad("epType must be between 1 and 16");
        }
        next.ep_type = ept;
    }
    if let Some(epi) = req.ep_iface_id {
        if !(1..=32).contains(&epi) {
            return bad("epIfaceId must be between 1 and 32");
        }
        next.ep_iface_id = epi;
    }
    if let Some(pidx) = req.profile_index {
        if !(1..=24).contains(&pidx) {
            return bad("profileIndex must be between 1 and 24");
        }
        next.profile_index = pidx;
    }
    if let Some(fam) = req.ip_family {
        next.ip_family = fam;
    }
    if let Some(tbl) = req.route_table {
        if let Err(e) = netlink::validate_managed_table(tbl) {
            return bad(e);
        }
        next.route_table = tbl;
    }
    if let Some(ippt) = req.ippt {
        next.ippt = ippt;
    }
    if let Some(ref mac) = req.ippt_mac {
        if mac.trim().is_empty() {
            next.ippt_mac = None;
        } else {
            match validate_unicast_mac(mac) {
                Ok(norm) => next.ippt_mac = Some(norm),
                Err(e) => return bad(e),
            }
        }
    }
    if let Some(ref dt) = req.ippt_dev_type {
        match validate_ippt_dev_type(dt) {
            Ok(norm) => next.ippt_dev_type = norm,
            Err(e) => return bad(e),
        }
    }
    if let Some(sn) = req.ippt_skip_nat {
        next.ippt_skip_nat = sn;
    }
    if let Some(vlan) = req.ippt_vlan {
        if vlan > 4094 {
            return bad("ipptVlan must be between 0 and 4094");
        }
        next.ippt_vlan = vlan;
    }
    if let Some(md) = req.manage_dns {
        next.manage_dns = md;
    }
    if let Some(v6s) = req.ipv6_prefix_sharing {
        next.ipv6_prefix_sharing = v6s;
    }
    if let Some(ipa) = req.preserve_ipa_offload {
        next.preserve_ipa_offload = ipa;
    }
    if let Some(kt) = req.kernel_tuning {
        next.kernel_tuning = kt;
    }
    if let Some(sfe) = req.sfe_fastpath {
        next.sfe_fastpath = sfe;
    }
    if let Some(fo) = req.flow_offload {
        next.flow_offload = fo;
    }

    if next.mode == DataplaneMode::Native && next.ippt && next.ippt_mac.is_none() {
        return bad("ipptMac is required when enabling IP Passthrough in native mode");
    }

    if next.mode == DataplaneMode::Native && prev.mode != DataplaneMode::Native
        && let Err(r) = require_confirm(
            req.confirm.as_deref(),
            CONFIRM_NATIVE,
            "Switching to native Rust QMI + Netlink mode stops QCMAP/netmgrd and takes direct control of the cellular data bearer while keeping IPA offload enabled.",
        )
    {
        return r;
    }

    let next_to_save = next.clone();
    match crate::paths::spawn_blocking(move || save_config(&next_to_save)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return server(format!("save dataplane config: {e}")),
        Err(e) => return server(format!("save dataplane config task panicked: {e}")),
    }
    if next.kernel_tuning != prev.kernel_tuning || (next.iface != prev.iface && next.kernel_tuning == KernelTuningProfile::HighThroughput) {
        let iface_s = next.iface.clone();
        let kt = next.kernel_tuning;
        let warns = tokio::task::spawn_blocking(move || apply_kernel_tuning(kt, Some(&iface_s)))
            .await
            .unwrap_or_default();
        *h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()) = warns;
    }
    let sfe_warns = if next.sfe_fastpath != prev.sfe_fastpath
        || (next.sfe_fastpath
            && (next.preserve_ipa_offload != prev.preserve_ipa_offload || next.ippt != prev.ippt))
    {
        reconcile_sfe_fastpath_with_guard(
            next.sfe_fastpath,
            !next.sfe_fastpath,
            next.preserve_ipa_offload,
            next.ippt,
        )
        .await
    } else {
        Vec::new()
    };
    *h.config.write().await = next.clone();
    if next.mode == DataplaneMode::Native {
        mark_native_configured(&h);
    }
    h.wake.notify_one();

    ctx.app.push_daemon_log(format!(
        "dataplane: config updated (mode={}, iface={}, profile={}, tuning={}, sfe={})",
        next.mode.as_str(),
        next.iface,
        next.profile_index,
        next.kernel_tuning.as_str(),
        next.sfe_fastpath,
    ));
    ctx.app.audit.event(
        "dataplane",
        "config",
        format!(
            "mode={} iface={} profile={} tuning={} sfe={}",
            next.mode.as_str(),
            next.iface,
            next.profile_index,
            next.kernel_tuning.as_str(),
            next.sfe_fastpath,
        ),
    );

    let mut snap = h.snapshot.read().await.clone();
    snap.warnings.extend(sfe_warns);
    let tw = h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()).clone();
    snap.kernel = collect_kernel_telemetry_async(next.kernel_tuning, tw, Some(next.iface.clone()), None).await;
    snap.ipa_cli_present = Path::new(&crate::paths::p("/usr/bin/ipa")).exists();
    snap.sfe_loaded = is_sfe_loaded();
    Json(serde_json::json!({
        "status": "ok",
        "config": next,
        "snapshot": snap,
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReconnectReq {
    #[serde(default)]
    pub family: Option<String>,
}

async fn post_reconnect(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req: ReconnectReq = match crate::vpn::parse_optional_json(&headers, &body) {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    let family = req.family.as_deref().unwrap_or("all").trim();
    if !matches!(family, "all" | "ipv4" | "ipv6") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "status": "error",
                "error": "family must be one of: all, ipv4, ipv6",
            })),
        )
            .into_response();
    }

    let h = hub();
    *h.reconnect_queue.lock().unwrap_or_else(|e| e.into_inner()) = Some(family.to_string());
    h.wake.notify_one();
    let mode = h.config.read().await.mode;
    ctx.app.audit.event(
        "dataplane",
        "reconnect",
        format!("mode={} family={family}", mode.as_str()),
    );
    Json(serde_json::json!({
        "status": "ok",
        "mode": mode,
        "family": family,
        "triggered": true,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {

    #[test]
    fn only_indications_of_a_family_being_started_wait_for_the_start() {
        let ind = |service, tag| QmiIndication { service, tag, client_port: 7, msg_id: 0x22, tlvs: vec![] };
        // v6 starting while v4 is up: a v4 PDN drop is applied at once.
        assert!(!indication_waits_for_start(&ind(SVC_WDS, "WDS_V4"), false, true));
        assert!(indication_waits_for_start(&ind(SVC_WDS, "WDS_V6"), false, true));
        // NAS registration changes never wait.
        assert!(!indication_waits_for_start(&ind(SVC_NAS, "NAS"), true, true));
        assert!(indication_waits_for_start(&ind(SVC_WDS, "WDS_V4"), true, true));
        assert!(!indication_waits_for_start(&ind(SVC_WDS, "WDS_V6"), true, false));
    }
    use super::*;

    #[test]
    fn a_native_config_without_a_supervisor_is_not_native_mode() {
        // Safe mode: the hub is created by the first status read, with the
        // config file still saying native. The flag must stay off.
        assert!(!native_flag_at_init(true, true));
        assert!(native_flag_at_init(true, false));
        assert!(!native_flag_at_init(false, false));
        assert!(!native_is_driven(true, false));
        assert!(native_is_driven(true, true));
        assert!(!native_is_driven(false, true));
    }

    #[tokio::test]
    async fn reconnect_is_not_queued_when_no_supervisor_would_consume_it() {
        let h = new_hub(DataplaneConfig { mode: DataplaneMode::Native, ..Default::default() });
        // native on paper only (safe mode): the caller must take the ubus path
        assert!(!trigger_native_reconnect_on(&h).await);
        assert!(h.reconnect_queue.lock().unwrap().is_none(), "nothing is left queued for nobody");
        // a running supervisor takes it
        h.supervisor_running.store(true, Ordering::Release);
        assert!(trigger_native_reconnect_on(&h).await);
        assert_eq!(h.reconnect_queue.lock().unwrap().as_deref(), Some("all"));
        // a legacy configuration never does
        let legacy = new_hub(DataplaneConfig::default());
        legacy.supervisor_running.store(true, Ordering::Release);
        assert_eq!(legacy.config.read().await.mode == DataplaneMode::Native, trigger_native_reconnect_on(&legacy).await);
    }
    use axum::{body::Body, extract::ConnectInfo, http::{Method, Request, header}};
    use std::net::SocketAddr;
    use tower::ServiceExt;

    #[test]
    fn reconnect_backoff_follows_exact_schedule() {
        let mut b = ReconnectBackoff::new();
        // First retry is short but never zero; the tail keeps the 60 s cap.
        assert_eq!(b.next_delay(), Duration::from_secs(1));
        assert_eq!(b.next_delay(), Duration::from_secs(3));
        assert_eq!(b.next_delay(), Duration::from_secs(10));
        assert_eq!(b.next_delay(), Duration::from_secs(20));
        assert_eq!(b.next_delay(), Duration::from_secs(40));
        assert_eq!(b.next_delay(), Duration::from_secs(60));
        assert_eq!(b.next_delay(), Duration::from_secs(60));
        b.reset();
        assert_eq!(b.current_step(), 0);
        assert_eq!(b.next_delay(), Duration::from_secs(1));
    }

    #[test]
    fn parses_ipa_eth_driver_and_ioss_statistics() {
        let status = "       protocol|  instance|  pipe_hdl|                     pipe_enum|   pipe_id|     ch_id\n       RTK8125B|         0|         0|  IPA_CLIENT_RTK_ETHERNET_PROD|         8|        17\n";
        assert_eq!(parse_ipa_eth_driver(status).as_deref(), Some("RTK8125B"));
        assert_eq!(parse_ipa_eth_driver(""), None);

        let stats = "hwp_rx_packets: 1000\nhwp_tx_packets: 500\nexp_rx_packets: 50\nexp_tx_packets: 10\n";
        assert_eq!(parse_ioss_statistics(stats), (Some(1000), Some(50), Some(500), Some(10)));
    }

    #[test]
    fn kernel_tuning_is_reversible_in_sandbox() {
        let sbx = crate::paths::TestSandbox::new("dp_tuning");
        for (rel, baseline) in [
            ("/proc/sys/net/core/default_qdisc", "pfifo_fast\n"),
            ("/proc/sys/net/core/rmem_max", "229376\n"),
            ("/proc/sys/net/core/wmem_max", "229376\n"),
            ("/proc/sys/net/core/netdev_max_backlog", "1000\n"),
            ("/proc/sys/net/core/netdev_budget", "300\n"),
            ("/proc/sys/net/core/netdev_budget_usecs", "2000\n"),
            ("/proc/sys/net/ipv4/tcp_congestion_control", "cubic\n"),
            ("/proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic\n"),
            ("/proc/sys/net/ipv4/tcp_fastopen", "1\n"),
            ("/proc/sys/net/ipv4/tcp_notsent_lowat", "4294967295\n"),
            ("/proc/sys/net/netfilter/nf_conntrack_max", "32768\n"),
            ("/proc/sys/net/netfilter/nf_conntrack_count", "25\n"),
            ("/sys/module/nf_conntrack/parameters/hashsize", "8192\n"),
            ("/sys/class/net/eth0/queues/rx-0/rps_cpus", "0\n"),
            ("/sys/class/net/eth0/queues/tx-0/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_ipa0/gro_flush_timeout", "0\n"),
            ("/sys/class/net/rmnet_ipa0/napi_defer_hard_irqs", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/rx-0/rps_cpus", "8\n"),
            ("/sys/class/net/rmnet_ipa0/queues/rx-0/rps_flow_cnt", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/tx-0/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/tx-1/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/tx-2/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/tx-3/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_data1/queues/rx-0/rps_cpus", "0\n"),
            ("/sys/class/net/rmnet_data1/queues/rx-0/rps_flow_cnt", "0\n"),
            ("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "schedutil\n"),
            ("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", "1516800\n"),
            ("/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq", "2208000\n"),
            ("/sys/kernel/debug/ipa/hw_type", "25\n"),
            ("/sys/kernel/debug/ipa/clk_rate", "120000000\n"),
            ("/sys/kernel/debug/ipa/enable_clock_scaling", "1\n"),
            ("/sys/kernel/debug/ipa/clock_scaling_bw_threshold_nominal_mbps", "600\n"),
            ("/sys/kernel/debug/ipa/clock_scaling_bw_threshold_turbo_mbps", "1000\n"),
            ("/sys/kernel/debug/ipa/enable_napi_chain", "1\n"),
            ("/sys/kernel/debug/ipa/eth/status", "protocol|instance\nRTK8125B|0\n"),
            ("/sys/kernel/debug/ioss/devices/eth0/statistics", "hwp_rx_packets: 1000\nexp_rx_packets: 50\nhwp_tx_packets: 500\nexp_tx_packets: 10\n"),
        ] {
            let p = sbx.root.join(rel.trim_start_matches('/'));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, baseline).unwrap();
        }
        let dev_ipa = sbx.root.join("dev/ipa");
        fs::create_dir_all(dev_ipa.parent().unwrap()).unwrap();
        fs::write(&dev_ipa, b"").unwrap();

        let w = apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some("rmnet_data1"));
        assert!(w.is_empty(), "{w:?}");
        let k = collect_kernel_telemetry(KernelTuningProfile::HighThroughput, Vec::new(), Some("rmnet_data1"));
        assert_eq!(k.default_qdisc, "fq_codel");
        assert_eq!(k.rmem_max, Some(16_777_216));
        assert_eq!(k.wmem_max, Some(16_777_216));
        assert_eq!(k.netdev_max_backlog, Some(16_384));
        assert_eq!(k.netdev_budget, Some(1_200));
        assert_eq!(k.netdev_budget_usecs, Some(8_000));
        assert_eq!(k.tcp_fastopen, Some(3));
        assert_eq!(k.tcp_notsent_lowat, Some(131_072));
        assert_eq!(k.conntrack_max, Some(65536));
        assert_eq!(k.conntrack_count, Some(25));
        assert_eq!(k.conntrack_hashsize, Some(16384));
        assert_eq!(k.cpu_governor.as_deref(), Some("performance"));
        assert_eq!(k.cpu_cur_freq_mhz, Some(1516));
        assert_eq!(k.cpu_max_freq_mhz, Some(2208));
        assert_eq!(k.rps_maps.get("eth0:rx-0/rps_cpus").map(String::as_str), Some("c"));
        assert_eq!(k.rps_maps.get("rmnet_data1:rx-0/rps_cpus").map(String::as_str), Some("c"));
        assert_eq!(k.rps_maps.get("rmnet_data1:rx-0/rps_flow_cnt").map(String::as_str), Some("4096"));
        assert_eq!(k.xps_maps.get("rmnet_ipa0:tx-0/xps_cpus").map(String::as_str), Some("4"));
        assert_eq!(k.xps_maps.get("rmnet_ipa0:tx-1/xps_cpus").map(String::as_str), Some("8"));
        assert_eq!(k.xps_maps.get("rmnet_ipa0:tx-2/xps_cpus").map(String::as_str), Some("4"));
        assert_eq!(k.xps_maps.get("rmnet_ipa0:tx-3/xps_cpus").map(String::as_str), Some("8"));
        assert_eq!(read_trimmed("/sys/class/net/rmnet_ipa0/gro_flush_timeout").as_deref(), Some("20000"));
        assert_eq!(read_trimmed("/sys/class/net/rmnet_ipa0/napi_defer_hard_irqs").as_deref(), Some("2"));
        assert_eq!(k.rps_maps.get("rmnet_ipa0:rx-0/rps_flow_cnt").map(String::as_str), Some("4096"));
        assert_eq!(k.ipa_offload.hw_type.as_deref(), Some("25"));
        assert_eq!(k.ipa_offload.clk_rate_mhz, Some(120));
        assert_eq!(k.ipa_offload.nominal_mbps, Some(100));
        assert_eq!(k.ipa_offload.turbo_mbps, Some(300));
        assert_eq!(k.ipa_offload.eth_offload_driver.as_deref(), Some("RTK8125B"));
        assert_eq!(k.ipa_offload.eth_hardware_offload_pct, Some(95));
        assert!(k.ipa_dev_present);

        let w2 = apply_kernel_tuning(KernelTuningProfile::Default, Some("rmnet_data1"));
        assert!(w2.is_empty(), "{w2:?}");
        let k2 = collect_kernel_telemetry(KernelTuningProfile::Default, Vec::new(), Some("rmnet_data1"));
        assert_eq!(k2.default_qdisc, "pfifo_fast");
        assert_eq!(k2.rmem_max, Some(229_376));
        assert_eq!(k2.netdev_max_backlog, Some(1_000));
        assert_eq!(k2.netdev_budget, Some(300));
        assert_eq!(k2.netdev_budget_usecs, Some(2_000));
        assert_eq!(k2.tcp_fastopen, Some(1));
        assert_eq!(k2.conntrack_max, Some(32768));
        assert_eq!(k2.conntrack_hashsize, Some(8192));
        assert_eq!(k2.cpu_governor.as_deref(), Some("schedutil"));
        assert_eq!(k2.rps_maps.get("eth0:rx-0/rps_cpus").map(String::as_str), Some("0"));
        assert_eq!(k2.rps_maps.get("rmnet_data1:rx-0/rps_cpus").map(String::as_str), Some("0"));
        assert_eq!(k2.xps_maps.get("rmnet_ipa0:tx-0/xps_cpus").map(String::as_str), Some("0"));
        assert_eq!(k2.rps_maps.get("rmnet_ipa0:rx-0/rps_flow_cnt").map(String::as_str), Some("0"));
        assert_eq!(k2.ipa_offload.nominal_mbps, Some(600));
        assert_eq!(k2.ipa_offload.turbo_mbps, Some(1000));
    }

    async fn call_router(
        router: &Router,
        auth_hdr: &str,
        method: Method,
        path: &str,
        ct: Option<&str>,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "192.168.228.1")
            .header("authorization", auth_hdr);
        if let Some(c) = ct {
            b = b.header(header::CONTENT_TYPE, c);
        }
        let mut req = b.body(Body::from(body.to_string())).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 168, 228, 50], 40000))));
        let resp = router.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (st, json)
    }

    #[tokio::test]
    async fn dataplane_routes_enforce_validation_confirm_and_rbac() {
        let sbx = crate::paths::TestSandbox::new("dp_api");
        let www = sbx.root.join("www");
        fs::create_dir_all(&www).unwrap();
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(www, auth);
        let (_, rw_tok) = app.tokens.create("ops", crate::tokens::TokenKind::Rw, None).unwrap();
        let (_, rd_tok) = app.tokens.create("mon", crate::tokens::TokenKind::Read, None).unwrap();
        let rw = format!("Bearer {rw_tok}");
        let rd = format!("Bearer {rd_tok}");

        let router = crate::http::build_router(crate::http::HttpCtx {
            app,
            proxy: hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).build_http(),
            enforce_uhttpd_loopback: true,
        });

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let (s, v) = call_router(&router, &rd, Method::GET, "/api/v1/dataplane/status", None, "").await;
                assert_eq!(s, StatusCode::OK, "{v}");
                assert_eq!(v["config"]["mode"], "coexist");
                assert!(v["snapshot"]["ipaCliPresent"].is_boolean());
                assert!(v["snapshot"]["appliedDns"].is_array());

                // `/api/v1/dataplane/profiles` is in READ_DENY (exposes carrier APN profiles)
                let (s, _) = call_router(&router, &rd, Method::GET, "/api/v1/dataplane/profiles", None, "").await;
                assert_eq!(s, StatusCode::FORBIDDEN);
                let (s, _) = call_router(&router, &rw, Method::GET, "/api/v1/dataplane/profiles", None, "").await;
                assert_eq!(s, StatusCode::OK);

                // read token cannot mutate
                let (s, _) = call_router(&router, &rd, Method::POST, "/api/v1/dataplane/reconnect", Some("application/json"), "{}").await;
                assert_eq!(s, StatusCode::FORBIDDEN);

                // native requires confirm: "NATIVE" -> 428
                let (s, v) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), r#"{"mode":"native"}"#).await;
                assert_eq!(s, StatusCode::PRECONDITION_REQUIRED, "{v}");
                assert_eq!(v["confirm"], CONFIRM_NATIVE);

                // protected interfaces/tables refused with 400
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), r#"{"iface":"br-lan"}"#).await;
                assert_eq!(s, StatusCode::BAD_REQUEST);
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), r#"{"routeTable":51820}"#).await;
                assert_eq!(s, StatusCode::BAD_REQUEST);
                // unknown field refused with 422/400
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), r#"{"bogus":1}"#).await;
                assert!(s.is_client_error(), "{s}");
                // invalid ipptMac / ipptDevType refused with 400
                for bad_json in [
                    r#"{"ipptMac":"not-a-mac"}"#,
                    r#"{"ipptMac":"ff:ff:ff:ff:ff:ff"}"#,
                    r#"{"ipptMac":"01:00:5e:00:00:01"}"#,
                    r#"{"ipptDevType":"wlan9"}"#,
                    r#"{"mode":"native","confirm":"NATIVE","ippt":true}"#,
                ] {
                    let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), bad_json).await;
                    assert_eq!(s, StatusCode::BAD_REQUEST, "{bad_json}");
                }
                let (s, v) = call_router(
                    &router,
                    &rw,
                    Method::POST,
                    "/api/v1/dataplane/config",
                    Some("application/json"),
                    r#"{"ipptMac":"AA:BB:CC:DD:EE:FF","ipptDevType":"ETH1"}"#,
                )
                .await;
                assert_eq!(s, StatusCode::OK, "{v}");
                assert_eq!(v["config"]["ipptMac"], "aa:bb:cc:dd:ee:ff");
                assert_eq!(v["config"]["ipptDevType"], "eth1");
                assert!(v["snapshot"]["ipaCliPresent"].is_boolean());
                assert!(v["snapshot"]["appliedDns"].is_array());

                // reconnect optional JSON probes: wrong CT -> 415, bad json -> 400, bad family -> 400, empty -> 200
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/reconnect", Some("text/plain"), "{}").await;
                assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/reconnect", Some("application/json"), "{").await;
                assert_eq!(s, StatusCode::BAD_REQUEST);
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/reconnect", Some("application/json"), r#"{"family":"gre"}"#).await;
                assert_eq!(s, StatusCode::BAD_REQUEST);
                let (s, v) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/reconnect", None, "").await;
                assert_eq!(s, StatusCode::OK, "{v}");
                assert_eq!(v["triggered"], true);
            })
            .await;
    }

    #[test]
    fn bus_event_should_wake_gates_startup_services_and_forwards_ssr() {
        let added = QrtrBusEvent::ServiceAdded(ServiceEndpoint {
            service: SVC_WDS,
            name: "WDS".into(),
            version: 1,
            instance: 0,
            node: 0,
            port: 79,
        });
        let removed = QrtrBusEvent::ServiceRemoved {
            service: SVC_WDS,
            node: 0,
            port: 79,
        };
        let ssr = QrtrBusEvent::Ssr {
            node: 0,
            reason: "bye".into(),
        };
        assert!(bus_event_should_wake(&added, true));
        assert!(!bus_event_should_wake(&added, false));
        // Losing a core service invalidates its clients: the supervisor must re-poll.
        assert!(bus_event_should_wake(&removed, true));
        assert!(bus_event_should_wake(&removed, false));
        let removed_other = QrtrBusEvent::ServiceRemoved {
            service: 0xE3,
            node: 0,
            port: 80,
        };
        assert!(!bus_event_should_wake(&removed_other, false));
        assert!(bus_event_should_wake(&ssr, true));
        assert!(bus_event_should_wake(&ssr, false));
    }

    #[test]
    fn validates_mac_dev_type_prefix_and_ipa_argv() {
        assert_eq!(validate_unicast_mac("AA:BB:CC:DD:EE:FF").unwrap(), "aa:bb:cc:dd:ee:ff");
        for bad in ["", "aa:bb:cc", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "zz:00:00:00:00:01"] {
            assert!(validate_unicast_mac(bad).is_err(), "{bad}");
        }

        assert_eq!(validate_ippt_dev_type("ETH0").unwrap(), "eth0");
        assert!(validate_ippt_dev_type("wlan9").is_err());

        assert_eq!(
            ipv6_upper64_prefix("2607:fb90:1234:5678::1").as_deref(),
            Some("2607:fb90:1234:5678")
        );
        assert_eq!(ipv6_upper64_prefix("2001:db8:a:b:1::2").as_deref(), Some("2001:0db8:000a:000b"));
        assert_eq!(ipv6_upper64_prefix("fe80::1"), None);
        assert_eq!(ipv6_upper64_prefix("::1"), None);

        let cfg = DataplaneConfig {
            iface: "rmnet_data1".into(),
            ippt_dev_type: "eth0".into(),
            ippt_skip_nat: true,
            ippt_vlan: 0,
            ..Default::default()
        };
        assert_eq!(
            build_ipa_ippass_enable_args(&cfg, "aa:bb:cc:dd:ee:ff"),
            vec![
                "ippass", "enable", "dev_type", "eth0", "vlan", "0", "mac", "aa:bb:cc:dd:ee:ff",
                "skip_nat", "1", "default_pdn", "1", "dev_name", "rmnet_data1"
            ]
        );
        assert_eq!(
            build_ipa_ippass_disable_args(&cfg.ippt_dev_type, cfg.ippt_vlan, &cfg.iface),
            vec!["ippass", "disable", "dev_type", "eth0", "vlan", "0", "dev_name", "rmnet_data1"]
        );
        assert_eq!(
            build_ipa_v6_sharing_enable_args("2607:fb90:1234:5678", "rmnet_data1"),
            vec![
                "idu_ipv6_config", "sharing", "ipv6_prefix", "2607:fb90:1234:5678",
                "ipv6_mask", "ffff:ffff:ffff:ffff", "pdn_name", "rmnet_data1"
            ]
        );
        assert_eq!(
            build_ipa_v6_sharing_disable_args("rmnet_data1"),
            vec!["idu_ipv6_config", "disable", "ipv6_prefix", "0", "ipv6_mask", "0", "pdn_name", "rmnet_data1"]
        );
    }

    #[tokio::test]
    async fn native_dns_apply_and_restore_roundtrip_in_sandbox() {
        let sbx = crate::paths::TestSandbox::new("dp_dns");
        let auto = sbx.root.join("tmp/resolv.conf.d/resolv.conf.auto");
        fs::create_dir_all(auto.parent().unwrap()).unwrap();
        fs::write(&auto, b"nameserver 1.1.1.1\n").unwrap();

        let v4 = WdsRuntimeSettings {
            ipv4_dns1: Some("192.0.0.30".into()),
            ..Default::default()
        };
        let v6 = WdsRuntimeSettings {
            ipv6_dns1: Some("fd00:976a::9".into()),
            ipv6_dns2: Some("fd00:976a::10".into()),
            ..Default::default()
        };
        let dns = collect_runtime_dns(Some(&v4), Some(&v6));
        assert_eq!(dns, vec!["192.0.0.30", "fd00:976a::9", "fd00:976a::10"]);

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut saved = None;
                let applied = apply_native_dns(&mut saved, &dns).await.unwrap();
                assert!(applied);
                let lan = sbx.root.join("tmp/resolv.conf.d/resolv.conf.lan.auto");
                let text = fs::read_to_string(&auto).unwrap();
                assert!(text.contains("nameserver 192.0.0.30\n"));
                assert!(text.contains("nameserver fd00:976a::9\n"));
                assert!(text.contains("nameserver fd00:976a::10\n"));
                assert_eq!(fs::read_to_string(&lan).unwrap(), text);

                restore_native_dns(&mut saved).await.unwrap();
                assert_eq!(fs::read_to_string(&auto).unwrap(), "nameserver 1.1.1.1\n");
                assert!(!lan.exists());
            })
            .await;
    }

    #[test]
    fn native_nat_helpers_parse_fw4_iptables_and_build_valid_nft_script() {
        let fw4_single = "chain srcnat {\n\t\toifname \"rmnet_data1\" jump srcnat_wan\n\t}\n";
        let fw4_set = "chain srcnat {\n\t\toifname { \"rmnet_data0\", \"rmnet_data1\" } jump srcnat_wan\n\t}\n";
        assert!(fw4_chain_covers_iface(fw4_single, "rmnet_data1"));
        assert!(!fw4_chain_covers_iface(fw4_single, "rmnet_data0"));
        assert!(fw4_chain_covers_iface(fw4_set, "rmnet_data0"));
        assert!(fw4_chain_covers_iface(fw4_set, "rmnet_data1"));
        assert!(!fw4_chain_covers_iface("chain srcnat {\n\t}\n", "rmnet_data1"));

        let script = build_native_nat_nft_script_ext("rmnet_data1", true, 1500, false, NatTableMode::Flush).unwrap();
        assert!(script.contains("table inet qm_native_nat"));
        assert!(script.contains("oifname \"rmnet_data1\" meta nfproto ipv4 masquerade"));
        assert!(script.contains("oifname \"rmnet_data1\" tcp flags syn / syn,rst tcp option maxseg size set rt mtu"));
        assert!(script.contains("iifname \"rmnet_data1\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1460 tcp option maxseg size set 1460"));
        assert!(script.contains("iifname \"rmnet_data1\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1440 tcp option maxseg size set 1440"));

        // IPPT with skip_nat=true + T-Mobile 1428 MTU: keeps symmetric v4/v6 MSS clamping active with `> {mss}` guard so smaller VPN SYNs are never clamped upward!
        let ippt_mss = build_native_nat_nft_script_ext("rmnet_data1", false, 1428, false, NatTableMode::Flush).unwrap();
        assert!(!ippt_mss.contains("masquerade"));
        assert!(ippt_mss.contains("oifname \"rmnet_data1\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1388 tcp option maxseg size set 1388"));
        assert!(ippt_mss.contains("iifname \"rmnet_data1\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1388 tcp option maxseg size set 1388"));
        assert!(ippt_mss.contains("oifname \"rmnet_data1\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1368 tcp option maxseg size set 1368"));
        assert!(ippt_mss.contains("iifname \"rmnet_data1\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1368 tcp option maxseg size set 1368"));

        assert!(build_native_nat_nft_script_ext("eth0", true, 1500, false, NatTableMode::Flush).is_err());
        assert!(build_native_nat_nft_script_ext("br-lan", true, 1500, false, NatTableMode::Flush).is_err());
        assert!(build_native_nat_nft_script_ext("rmnet_data0\nflush ruleset", true, 1500, false, NatTableMode::Flush).is_err());

        // Dual-stack WDS MTU `.min()` across reported non-zero mtu4/mtu6
        assert_eq!(resolve_dual_stack_link_mtu(Some(1428), Some(1440)), 1428);
        assert_eq!(resolve_dual_stack_link_mtu(Some(1500), Some(1420)), 1420);
        assert_eq!(resolve_dual_stack_link_mtu(Some(0), Some(1430)), 1430);
        assert_eq!(resolve_dual_stack_link_mtu(None, Some(1428)), 1428);
        assert_eq!(resolve_dual_stack_link_mtu(None, None), 1500);
        assert_eq!(resolve_dual_stack_link_mtu(Some(0), Some(0)), 1500);

        let chain_with_handles = concat!(
            "table inet fw4 {\n",
            "\tchain accept_to_wan {\n",
            "\t\toifname \"rmnet_data0\" counter packets 10 bytes 1000 accept # handle 14\n",
            "\t\toifname \"rmnet_data1\" counter packets 0 bytes 0 accept comment \"qm_native\" # handle 77\n",
            "\t\toifname \"rmnet_data2\" counter accept comment \"qm_native\" # handle 88\n",
            "\t}\n",
            "}\n",
        );
        assert_eq!(extract_qm_native_nft_handles(chain_with_handles), vec![77, 88]);

        let ipt_nat = "-A POSTROUTING -o rmnet_data10 -j MASQUERADE\n-A POSTROUTING -o rmnet_data1 -m comment --comment qm_native -j MASQUERADE\n";
        assert!(ipt_oif_covers_iface(ipt_nat, "rmnet_data1"));
        assert!(!ipt_oif_covers_iface("-A POSTROUTING -o rmnet_data10 -j MASQUERADE\n", "rmnet_data1"));

        // ipt_rules_cover_iface must require `-j TCPMSS` on both `-o` and `-i` (ignoring TTL/HL rules).
        let ttl_only = "-A FORWARD -o rmnet_data1 -j TTL --ttl-set 65\n-A FORWARD -i rmnet_data1 -j TTL --ttl-set 65\n";
        assert!(!ipt_rules_cover_iface(ttl_only, "rmnet_data1"));
        let out_only = "-A FORWARD -o rmnet_data1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1388\n";
        assert!(!ipt_rules_cover_iface(out_only, "rmnet_data1"));
        assert!(ipt_tcpmss_covers_dir(out_only, "-o", "rmnet_data1"));
        assert!(!ipt_tcpmss_covers_dir(out_only, "-i", "rmnet_data1"));
        let both_dirs = concat!(
            "-A FORWARD -o rmnet_data1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1388\n",
            "-A FORWARD -i rmnet_data1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1388\n",
        );
        assert!(ipt_rules_cover_iface(both_dirs, "rmnet_data1"));
        assert!(!ipt_rules_cover_iface(both_dirs, "rmnet_data0"));

        let mut nh = NativeHandles::new();
        assert!(!nh.has_native_state());
        nh.created_rmnet_iface = Some("rmnet_data0".into());
        assert!(nh.has_native_state());
    }

    #[test]
    fn cold_boot_vendor_cm_guard_re_stops_late_daemons_only() {
        assert_eq!(should_re_stop_vendor_cm(false, false, false), (true, false));
        assert_eq!(should_re_stop_vendor_cm(true, false, false), (false, false));
        assert_eq!(should_re_stop_vendor_cm(true, true, false), (true, true));
        assert_eq!(should_re_stop_vendor_cm(true, false, true), (true, true));
        assert_eq!(should_re_stop_vendor_cm(true, true, true), (true, true));
    }

    #[test]
    fn ipv6_bearer_key_ignores_privacy_iid_rotation_on_same_prefix() {
        let rt1 = WdsRuntimeSettings {
            ipv6_addr: Some("2607:fb91:1689:832:34d7:7469:3030:da95".into()),
            ipv6_prefix_len: Some(64),
            ..Default::default()
        };
        let rt2 = WdsRuntimeSettings {
            ipv6_addr: Some("2607:fb91:1689:832:f58d:380a:9b62:1366".into()),
            ipv6_prefix_len: Some(64),
            ..Default::default()
        };
        let k1 = ipv6_bearer_key(&rt1).unwrap();
        assert_eq!(Some(k1.clone()), ipv6_bearer_key(&rt2));
        assert!(!ipv6_bearer_changed(Some(&rt2), Some(&k1)));

        let diff_prefix = WdsRuntimeSettings {
            ipv6_addr: Some("2607:fb91:1689:999::1".into()),
            ipv6_prefix_len: Some(64),
            ..Default::default()
        };
        assert!(ipv6_bearer_changed(Some(&diff_prefix), Some(&k1)));

        let diff_plen = WdsRuntimeSettings {
            ipv6_addr: Some("2607:fb91:1689:832::1".into()),
            ipv6_prefix_len: Some(56),
            ..Default::default()
        };
        assert!(ipv6_bearer_changed(Some(&diff_plen), Some(&k1)));

        assert!(ipv6_bearer_changed(None, Some(&k1)));
        assert!(ipv6_bearer_changed(Some(&rt1), None));
        assert!(!ipv6_bearer_changed(None, None));
    }

    #[test]
    fn pins_eth0_msi_irqs_to_cpu2_3_and_gsi_to_cpu1_and_restores_on_default() {
        let sbx = crate::paths::TestSandbox::new("eth0_irqs");
        sbx.write(
            "/proc/interrupts",
            concat!(
                "           CPU0       CPU1       CPU2       CPU3\n",
                " 22:       1000          0          0          0   GICv3 102 Edge      ipcc_0\n",
                " 45:       9000          0          0          0   GICv3 210 Level     gsi\n",
                " 81:          0          0       5000          0   PCI-MSI 524288 Edge      eth0-0\n",
                " 82:          0          0       4000          0   PCI-MSI 524289 Edge      eth0-1\n",
            ),
        );
        let p45 = sbx.write("/proc/irq/45/smp_affinity_list", "0-3\n");
        let p81 = sbx.write("/proc/irq/81/smp_affinity_list", "0-3\n");
        let p82 = sbx.write("/proc/irq/82/smp_affinity_list", "0-3\n");

        let assigned = pin_eth0_irqs_to_cpu2_3();
        assert_eq!(
            assigned,
            vec![("45".into(), "1"), ("81".into(), "2"), ("82".into(), "3")]
        );
        assert_eq!(fs::read_to_string(&p45).unwrap().trim(), "1");
        assert_eq!(fs::read_to_string(&p81).unwrap().trim(), "2");
        assert_eq!(fs::read_to_string(&p82).unwrap().trim(), "3");
        assert!(!kernel_tuning_drifted("rmnet_data0"));

        // Drift detection catches IRQ affinity reset.
        fs::write(&p82, "0-3\n").unwrap();
        assert!(kernel_tuning_drifted("rmnet_data0"));

        // Restore on Default profile reverts saved IRQ affinities.
        let mut warns = Vec::new();
        restore_nic_offloads_and_irqs(&mut warns);
        assert!(warns.is_empty(), "{warns:?}");
        assert_eq!(fs::read_to_string(&p45).unwrap().trim(), "0-3");
        assert_eq!(fs::read_to_string(&p81).unwrap().trim(), "0-3");
        assert_eq!(fs::read_to_string(&p82).unwrap().trim(), "0-3");
    }

    #[tokio::test]
    async fn ssr_preserves_last_applied_ips_for_v4_and_v6_conntrack_eviction() {
        let sbx = crate::paths::TestSandbox::new("dp_ssr_ct");
        let www = sbx.root.join("www");
        fs::create_dir_all(&www).unwrap();
        let app = AppState::for_tests(www, crate::auth::AuthStore::new(sbx.root.join("sessions")));
        let mut ph = ProbeHandles::default();
        let mut nh = NativeHandles::new();
        nh.last_v4_ip = Some("100.64.10.20".into());
        nh.last_applied_v4_ip = Some("100.64.10.20".into());
        nh.last_v6_ip = Some("2607:fb90:1234:5678::1".into());
        nh.last_applied_v6_ip = Some("2607:fb90:1234:5678::1".into());
        nh.last_v6_key = Some(("2607:fb90:1234:5678".into(), 64));
        nh.last_applied_v6_key = Some(("2607:fb90:1234:5678".into(), 64));

        handle_modem_ssr(&app, &mut ph, &mut nh, 0, 1, "test-ssr");
        // Live pointers cleared so netlink re-applies on reconnect...
        assert!(nh.last_v4_ip.is_none());
        assert!(nh.last_v6_ip.is_none());
        assert!(nh.last_v6_key.is_none());
        // ...while last_applied_* remain intact for conntrack eviction!
        assert_eq!(nh.last_applied_v4_ip.as_deref(), Some("100.64.10.20"));
        assert_eq!(
            nh.last_applied_v6_key,
            Some(("2607:fb90:1234:5678".into(), 64))
        );

        let args = build_conntrack_eviction_args(
            nh.last_applied_v4_ip.as_deref(),
            true,
            nh.last_applied_v6_key.as_ref(),
            nh.last_applied_v6_ip.as_deref(),
            true,
        );
        assert_eq!(
            args,
            vec![
                vec!["-D", "-q", "100.64.10.20"],
                vec!["-D", "-s", "100.64.10.20"],
                vec!["-D", "-f", "ipv6", "-s", "2607:fb90:1234:5678::/64"],
                vec!["-D", "-f", "ipv6", "-q", "2607:fb90:1234:5678::/64"],
            ]
        );
    }

    #[test]
    fn ipv6_only_carrier_in_ipv4v6_mode_is_healthy_and_ram_caps_socket_bufs() {
        let (healthy, sleep, state_str) = evaluate_native_bearer_health(
            false,
            true,
            false,
            Some(Duration::from_secs(60)),
            None,
            None,
        );
        assert!(healthy);
        assert_eq!(sleep, Duration::from_secs(15));
        assert_eq!(state_str, "native-connected");

        let (healthy_none, sleep_none, state_none) = evaluate_native_bearer_health(
            false,
            false,
            false,
            Some(Duration::from_secs(10)),
            Some(Duration::from_secs(5)),
            None,
        );
        assert!(!healthy_none);
        assert_eq!(sleep_none, Duration::from_secs(5));
        assert_eq!(state_none, "native-backoff-5s");

        assert_eq!(parse_memtotal_mib("MemTotal:       491520 kB\n"), Some(480));
        assert_eq!(socket_buf_max_bytes_for_ram(Some(480)), 8_388_608);
        assert_eq!(socket_buf_max_bytes_for_ram(Some(512)), 8_388_608);
        assert_eq!(socket_buf_max_bytes_for_ram(Some(1024)), 16_777_216);
        assert_eq!(socket_buf_max_bytes_for_ram(None), 16_777_216);

        let ethtool_k = "rx-gro-list: on\nrx-udp-gro-forwarding: off [requested off]\n";
        assert_eq!(parse_ethtool_gro_features(ethtool_k), (Some(true), Some(false)));
    }

    #[tokio::test]
    async fn ippt_dnsmasq_conf_sfe_guard_corrupt_config_and_metrics_coexist() {
        let sbx = crate::paths::TestSandbox::new("dp_ippt_sfe");
        sbx.write(DATAPLANE_CONFIG_PATH, "{corrupt json");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                // Corrupt dataplane.json is quarantined and returns defaults.
                let cfg = load_config();
                assert_eq!(cfg, DataplaneConfig::default());

                // IPPT dnsmasq config write & clean removal.
                write_ippt_dnsmasq_conf(
                    "AA:BB:CC:DD:EE:FF",
                    Ipv4Addr::new(100, 64, 1, 2),
                    Some(Ipv4Addr::new(100, 64, 1, 1)),
                )
                .await
                .unwrap();
                let real = sbx.root.join(IPPT_DNSMASQ_CONF_PATH.trim_start_matches('/'));
                let body = fs::read_to_string(&real).unwrap();
                assert!(body.contains("dhcp-host=aa:bb:cc:dd:ee:ff,set:cellcore_ippt,100.64.1.2,120s"));
                assert!(body.contains("dhcp-option=tag:cellcore_ippt,option:router,100.64.1.1"));
                assert!(remove_ippt_dnsmasq_conf().await.unwrap());
                assert!(!real.exists());

                // SFE mutual exclusion guard blocks loading when IPA offload or IPPT is active.
                let w_ipa = reconcile_sfe_fastpath_with_guard(true, false, true, false).await;
                assert!(w_ipa.iter().any(|w| w.contains("mutually exclusive")));
                let w_ippt = reconcile_sfe_fastpath_with_guard(true, false, false, true).await;
                assert!(w_ippt.iter().any(|w| w.contains("IP Passthrough")));

                // Monotonic native WAN uptime.
                NATIVE_CONNECTED_SINCE.store(crate::state::mono_ms(), Ordering::Relaxed);
                assert!(native_wan_uptime_secs().is_some_and(|s| s >= 1));
                NATIVE_CONNECTED_SINCE.store(0, Ordering::Relaxed);
                assert!(native_wan_uptime_secs().is_none());

                // DataplaneMetricsView reports "coexist" (never "legacy") and expanded fields.
                let mv = metrics_view().await;
                assert_ne!(mv.mode, "legacy");
                assert!(matches!(mv.mode, "coexist" | "native"));
            })
            .await;
    }

    #[tokio::test]
    async fn persisted_native_baseline_survives_crash_restart_and_restores_cleanly() {
        let sbx = crate::paths::TestSandbox::new("dp_persist_restore");
        let rmem = sbx.write("/proc/sys/net/core/rmem_max", "229376\n");
        let qdisc = sbx.write("/proc/sys/net/core/default_qdisc", "pfifo_fast\n");
        let resolv = sbx.write("/tmp/resolv.conf.d/resolv.conf.auto", "nameserver 9.9.9.9\n");
        let call_log = sbx.root.join("restore_calls.log");
        sbx.write_exec(
            "/etc/init.d/netmgrd",
            &format!("#!/bin/sh\necho \"netmgrd $*\" >> {}\nexit 0\n", call_log.display()),
        );
        sbx.write_exec(
            "/etc/init.d/mwan3",
            &format!("#!/bin/sh\necho \"mwan3 $*\" >> {}\nexit 0\n", call_log.display()),
        );

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                // 1. First tuning pass captures original pre-tuning baseline (229376, pfifo_fast) to disk.
                let _ = apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some("rmnet_data0"));
                assert_eq!(fs::read_to_string(&rmem).unwrap().trim(), "16777216");
                assert_eq!(fs::read_to_string(&qdisc).unwrap().trim(), "fq_codel");

                // 2. Simulate crash-restart: clear in-memory baseline cache and call HighThroughput AGAIN
                //    while sysctls are ALREADY tuned. Must reuse persisted original baseline (229376)!
                if let Some(lock) = BASELINE_SYSCTLS.get() {
                    lock.lock().unwrap().clear();
                }
                let _ = apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some("rmnet_data0"));
                let persisted = load_persisted_native_state().expect("persisted native state file");
                assert!(
                    persisted
                        .baseline_sysctls
                        .iter()
                        .any(|(k, v)| k == "/proc/sys/net/core/rmem_max" && v == "229376"),
                    "crash-restart must reuse pre-tuning baseline, got {:?}",
                    persisted.baseline_sysctls
                );

                // 3. Record native handoff state (vendor daemons + mwan3 stopped, resolv overwritten).
                let mut st = persisted;
                st.native_active = true;
                st.vendor_daemons_stopped = true;
                st.mwan3_stopped = true;
                st.saved_resolv = Some(vec![(
                    "/tmp/resolv.conf.d/resolv.conf.auto".into(),
                    Some(b"nameserver 9.9.9.9\n".to_vec()),
                )]);
                save_persisted_native_state(&st).unwrap();
                fs::write(&resolv, b"nameserver 192.0.0.30\n").unwrap();

                // 4. `restore_from_persisted_state()` restores sysctls, resolv.conf, netmgrd, mwan3, and removes state file.
                let actions = restore_from_persisted_state().await.unwrap();
                assert!(!actions.is_empty());
                assert_eq!(fs::read_to_string(&rmem).unwrap().trim(), "229376");
                assert_eq!(fs::read_to_string(&qdisc).unwrap().trim(), "pfifo_fast");
                assert_eq!(fs::read_to_string(&resolv).unwrap(), "nameserver 9.9.9.9\n");
                assert!(load_persisted_native_state().is_none());
                let calls = fs::read_to_string(&call_log).unwrap_or_default();
                assert!(calls.contains("netmgrd start"), "{calls}");
                assert!(calls.contains("mwan3 start"), "{calls}");
            })
            .await;
    }

    #[test]
    fn bearer_restart_detects_apn_profile_and_ip_family_and_parses_orphan_ipt_rules() {
        let base = DataplaneConfig::default();
        let sig_base = AppliedCfgSig::from(&base);

        let mut apn_changed = base.clone();
        apn_changed.profile_index = 2;
        assert!(bearer_restart_needed(Some(&sig_base), &AppliedCfgSig::from(&apn_changed)));

        let mut fam_changed = base.clone();
        fam_changed.ip_family = IpFamily::Ipv4;
        assert!(bearer_restart_needed(Some(&sig_base), &AppliedCfgSig::from(&fam_changed)));

        let mut dns_only = base.clone();
        dns_only.manage_dns = !base.manage_dns;
        assert!(!bearer_restart_needed(Some(&sig_base), &AppliedCfgSig::from(&dns_only)));
        assert_ne!(sig_base, AppliedCfgSig::from(&dns_only));

        let ipt_dump = concat!(
            "-P POSTROUTING ACCEPT\n",
            "-A POSTROUTING -o eth1 -j MASQUERADE\n",
            "-A POSTROUTING -o rmnet_data0 -m comment --comment \"qm_native\" -j MASQUERADE\n",
            "-A FORWARD -o rmnet_data0 -p tcp --tcp-flags SYN,RST SYN -m comment --comment qm_native -j TCPMSS --set-mss 1388\n",
        );
        let dels = extract_qm_native_ipt_delete_args(ipt_dump);
        assert_eq!(dels.len(), 2);
        assert_eq!(
            dels[0],
            vec!["-D", "POSTROUTING", "-o", "rmnet_data0", "-m", "comment", "--comment", "qm_native", "-j", "MASQUERADE"]
        );
        assert_eq!(dels[1][0], "-D");
        assert!(dels[1].contains(&"TCPMSS".to_string()));
    }

    #[tokio::test]
    async fn coalesces_qmi_indication_bursts_and_tracks_live_wds_connected_flag() {
        let (tx, mut rx) = mpsc::channel::<QmiIndication>(16);
        let wake = Notify::new();
        for i in 0..5u16 {
            tx.send(QmiIndication {
                service: SVC_NAS,
                msg_id: nas::NAS_SYS_INFO_IND,
                tlvs: vec![(0x01, vec![i as u8])],
                tag: "NAS",
                client_port: 7,
            })
            .await
            .unwrap();
        }
        let batch = drain_coalesced_indications(&mut rx, &wake, Duration::from_millis(80)).await;
        assert_eq!(batch.len(), 5, "burst indications must be coalesced into one pass");

        // WDS live state tracking for ipc.rs false-positive guard.
        set_native_wds_state_for_test(true, true, false);
        assert!(is_wds_connected());
        set_native_wds_state_for_test(true, false, true);
        assert!(is_wds_connected());
        set_native_wds_state_for_test(true, false, false);
        assert!(!is_wds_connected());
        set_native_wds_state_for_test(false, false, false);
    }

    #[test]
    fn rfc9096_deprecate_ra_has_exact_rfc4861_wire_layout() {
        let host_addr: Ipv6Addr = "2607:fb90:1234:5678::abcd:1234".parse().unwrap();
        let pkt = build_rfc9096_deprecate_ra(host_addr, 64);
        assert_eq!(pkt.len(), 48, "16-byte RA header + 32-byte PIO");
        // ICMPv6 RA header
        assert_eq!(pkt[0], 134, "ICMPv6 Type must be 134 (Router Advertisement)");
        assert_eq!(pkt[1], 0, "ICMPv6 Code must be 0");
        assert_eq!(&pkt[2..4], &[0, 0], "Checksum left zero for kernel");
        assert_eq!(pkt[4], 64, "Cur Hop Limit");
        assert_eq!(pkt[5], 0, "RA flags");
        assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]), 1800, "Router Lifetime = 1800 s");
        assert_eq!(u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]), 0);
        assert_eq!(u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]), 0);
        // Prefix Information Option (PIO)
        assert_eq!(pkt[16], 3, "PIO Type must be 3");
        assert_eq!(pkt[17], 4, "PIO Length must be 4 (32 bytes)");
        assert_eq!(pkt[18], 64, "Prefix Length must be 64");
        assert_eq!(pkt[19], 0xC0, "PIO Flags must have L=1, A=1 (0xC0)");
        assert_eq!(
            u32::from_be_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]),
            300,
            "Valid Lifetime must be 300 s"
        );
        assert_eq!(
            u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]),
            0,
            "Preferred Lifetime must be 0 s (RFC 9096 deprecated)"
        );
        assert_eq!(u32::from_be_bytes([pkt[28], pkt[29], pkt[30], pkt[31]]), 0);
        let expected_prefix: Ipv6Addr = "2607:fb90:1234:5678::".parse().unwrap();
        assert_eq!(&pkt[32..48], &expected_prefix.octets());
    }

    #[test]
    fn zombie_pdn_needs_three_consecutive_failures_and_a_minimum_streak() {
        assert_eq!(evaluate_liveness_probe_outcome(0, true, 0, 30_000), (Some(true), 0, false));
        assert_eq!(evaluate_liveness_probe_outcome(0, false, 0, 30_000), (Some(false), 1, false));
        assert_eq!(evaluate_liveness_probe_outcome(1, false, 5_000, 30_000), (Some(false), 2, false));
        // Three failures inside a short stall are not a zombie yet; the same count over a
        // long enough streak is.
        assert_eq!(evaluate_liveness_probe_outcome(2, false, 10_000, 30_000), (Some(false), 3, false));
        assert_eq!(evaluate_liveness_probe_outcome(6, false, 30_000, 30_000), (Some(false), 7, true));
        assert_eq!(evaluate_liveness_probe_outcome(2, false, 60_000, 30_000), (Some(false), 3, true));
        assert_eq!(evaluate_liveness_probe_outcome(254, false, 0, 30_000), (Some(false), 255, false));
        assert_eq!(evaluate_liveness_probe_outcome(255, false, 30_000, 30_000), (Some(false), 255, true));
        // A passing probe resets failure streak cleanly.
        assert_eq!(evaluate_liveness_probe_outcome(2, true, 10_000, 30_000), (Some(true), 0, false));
    }
    #[test]
    fn fw4_coverage_understands_wildcards_sets_and_negation() {
        assert!(nft_ifname_pattern_matches("rmnet_data*", "rmnet_data1"));
        assert!(nft_ifname_pattern_matches("rmnet*", "rmnet_data1"));
        assert!(!nft_ifname_pattern_matches("rmnet_data1*", "rmnet_data0"));
        assert!(!nft_ifname_pattern_matches("*", "rmnet_data1"));
        assert!(!nft_ifname_pattern_matches("rmnet_data1", "rmnet_data10"));

        let wildcard = "chain srcnat {\n\t\toifname \"rmnet_data*\" jump srcnat_wan\n\t}\n";
        assert!(fw4_chain_covers_iface(wildcard, "rmnet_data1"));
        assert!(!fw4_chain_covers_iface(wildcard, "wwan0"));
        let wrapped_set = "chain srcnat {\n\t\toifname { \"eth1\",\n\t\t\t\"rmnet_data1\" } jump srcnat_wan\n\t}\n";
        assert!(fw4_chain_covers_iface(wrapped_set, "rmnet_data1"));
        let negated = "chain srcnat {\n\t\toifname != \"rmnet_data1\" jump srcnat_lan\n\t}\n";
        assert!(!fw4_chain_covers_iface(negated, "rmnet_data1"));
        // An inbound match on the same name is not coverage of the outbound direction.
        let inbound = "chain x {\n\t\tiifname \"rmnet_data1\" accept\n\t}\n";
        assert!(!fw4_chain_covers_iface(inbound, "rmnet_data1"));
        assert_eq!(
            nft_rule_ifname_patterns("iifname \"br-lan\" oifname { \"a\", \"b*\" } accept", "oifname"),
            vec!["a".to_string(), "b*".to_string()]
        );
    }

    #[test]
    fn fw4_forward_plan_adds_only_what_is_missing_and_drops_stale_rules() {
        let chain = |body: &str| format!("table inet fw4 {{\n\tchain accept_to_wan {{\n{body}\t}}\n}}\n");

        // Nothing for the iface yet: add ours.
        let p = plan_native_fw4_forward(&chain("\t\toifname \"eth1\" counter accept # handle 9\n"), "rmnet_data1");
        assert!(p.needs_add() && p.native_owned() && p.stale_handles.is_empty());
        assert_eq!(
            build_native_fw4_forward_ops(&p, "rmnet_data1").unwrap(),
            "add rule inet fw4 accept_to_wan oifname \"rmnet_data1\" counter accept comment \"qm_native\"\n"
        );

        // Ours is already there: a heal must not stack a duplicate.
        let present = chain("\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 77\n");
        let p = plan_native_fw4_forward(&present, "rmnet_data1");
        assert!(!p.needs_add() && p.native_present && p.stale_handles.is_empty());
        assert_eq!(build_native_fw4_forward_ops(&p, "rmnet_data1").unwrap(), "");

        // Interface changed: the old accept goes, the new one is added, duplicates collapse.
        let moved = chain(concat!(
            "\t\toifname \"rmnet_data0\" counter accept comment \"qm_native\" # handle 41\n",
            "\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 42\n",
            "\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 43\n",
        ));
        let p = plan_native_fw4_forward(&moved, "rmnet_data1");
        assert!(p.native_present && !p.needs_add());
        assert_eq!(p.stale_handles, vec![41, 43]);
        assert_eq!(
            build_native_fw4_forward_ops(&p, "rmnet_data1").unwrap(),
            "delete rule inet fw4 accept_to_wan handle 41\ndelete rule inet fw4 accept_to_wan handle 43\n"
        );

        // fw4 itself accepts the iface (wildcard): ours is redundant and is removed.
        let covered = chain(concat!(
            "\t\toifname \"rmnet_data*\" counter accept comment \"!fw4: accept wan IPv4/IPv6 traffic\" # handle 5\n",
            "\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 60\n",
        ));
        let p = plan_native_fw4_forward(&covered, "rmnet_data1");
        assert!(p.covered_by_fw4 && !p.native_owned() && !p.needs_add());
        assert_eq!(p.stale_handles, vec![60]);

        // fw4's NAT-leak guard matches the iface but drops: that is not coverage.
        let guard_only = chain(
            "\t\tmeta nfproto ipv4 oifname \"rmnet_data1\" ct state invalid counter drop comment \"!fw4: Prevent NAT leakage\" # handle 4\n",
        );
        assert!(plan_native_fw4_forward(&guard_only, "rmnet_data1").needs_add());

        let include = build_native_fw4_include("rmnet_data1").unwrap();
        assert!(include.contains("chain accept_to_wan {\n\toifname \"rmnet_data1\" counter accept comment \"qm_native\"\n}\n"));
        assert!(build_native_fw4_include("eth0").is_err());
        assert!(build_native_fw4_forward_ops(&Fw4ForwardPlan::default(), "br-lan; flush ruleset").is_err());
    }

    #[test]
    fn native_nft_script_replaces_the_table_atomically_and_gates_flow_offload() {
        let plain = build_native_nat_nft_script_ext("rmnet_data1", true, 1428, false, NatTableMode::Recreate).unwrap();
        assert!(plain.starts_with(
            "add table inet qm_native_nat\ndelete table inet qm_native_nat\nadd table inet qm_native_nat\n"
        ));
        assert!(!plain.contains("flowtable") && !plain.contains("flow add"));
        assert!(plain.contains("masquerade"));

        let ft = build_native_nat_nft_script_ext("rmnet_data1", true, 1428, true, NatTableMode::Flush).unwrap();
        assert!(ft.starts_with("add table inet qm_native_nat\nflush table inet qm_native_nat\n"));
        assert!(ft.contains(
            "add flowtable inet qm_native_nat qm_ft { hook ingress priority filter; devices = { \"br-lan\", \"rmnet_data1\" }; }"
        ));
        // SYNs must hit the MSS clamp before a flow can be offloaded.
        let clamp = ft.find("maxseg size set 1388").unwrap();
        let offload = ft.find("flow add @qm_ft").unwrap();
        assert!(clamp < offload);
        assert!(ft.contains("ct state established flow add @qm_ft"));
        assert!(build_native_nat_nft_script_ext("eth0", true, 1500, true, NatTableMode::Recreate).is_err());

        assert!(flow_offload_refusal(true, false, false).unwrap().contains("IPA"));
        assert!(flow_offload_refusal(false, true, false).unwrap().contains("Passthrough"));
        assert!(flow_offload_refusal(false, false, true).unwrap().contains("SFE"));
        assert!(flow_offload_refusal(false, false, false).is_none());

        // Off by default, and a change re-applies the firewall.
        let mut cfg = DataplaneConfig::default();
        assert!(!cfg.flow_offload);
        let base = AppliedCfgSig::from(&cfg);
        cfg.flow_offload = true;
        assert_ne!(base, AppliedCfgSig::from(&cfg));
        assert!(!bearer_restart_needed(Some(&base), &AppliedCfgSig::from(&cfg)));
        let mut warns = Vec::new();
        assert!(!effective_flow_offload(&cfg, &mut warns), "IPA offload is preserved by default");
        assert_eq!(warns.len(), 1);
    }

    fn fake_nft(sbx: &crate::paths::TestSandbox, fail_on: &str) {
        let root = sbx.root.display();
        sbx.write_exec(
            "/usr/sbin/nft",
            &format!(
                "#!/bin/sh\nR={root}\nif [ \"$1\" = \"-f\" ]; then\n  body=$(cat)\n  printf 'LOAD\\n%s\\nEND\\n' \"$body\" >> $R/nft.log\n  case \"$body\" in *{fail_on}*) echo refused >&2; exit 1;; esac\n  exit 0\nfi\necho \"CMD $*\" >> $R/nft.log\ncase \"$*\" in\n  \"list chain inet fw4 srcnat\") cat $R/srcnat.txt 2>/dev/null; exit 0;;\n  \"-a list chain inet fw4 accept_to_wan\") cat $R/accept.txt 2>/dev/null || exit 1;;\n  \"list table inet qm_native_nat\") [ -f $R/table_present ] || exit 1;;\nesac\nexit 0\n"
            ),
        );
    }

    fn nft_loads(sbx: &crate::paths::TestSandbox) -> Vec<String> {
        let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap_or_default();
        log.split("LOAD\n")
            .skip(1)
            .map(|chunk| chunk.split("END\n").next().unwrap_or("").to_string())
            .collect()
    }

    #[tokio::test]
    async fn native_nat_is_one_transaction_and_heal_adds_only_the_missing_rule() {
        let sbx = crate::paths::TestSandbox::new("dp_nat_atomic");
        fake_nft(&sbx, "@@never@@");
        fs::create_dir_all(sbx.root.join("etc/nftables.d")).unwrap();
        let fw4_log = sbx.root.join("fw4.log");
        sbx.write_exec("/bin/fw4", &format!("#!/bin/sh\necho \"$*\" >> {}\nexit 0\n", fw4_log.display()));
        let accept = |body: &str| {
            sbx.write(
                "accept.txt",
                format!("table inet fw4 {{\n\tchain accept_to_wan {{\n{body}\t}}\n}}\n"),
            );
        };
        let own = "\t\toifname \"eth1\" counter accept # handle 9\n";
        accept(&format!(
            "{own}\t\toifname \"rmnet_data0\" counter accept comment \"qm_native\" # handle 41\n"
        ));
        let include = sbx.root.join("etc/nftables.d/30-cellcore-native-forward.nft");

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, &mut warns).await;
                assert!(warns.is_empty(), "{warns:?}");
                // Nothing slow before the route: the include is written and checked afterwards.
                assert!(!include.exists() && !fw4_log.exists());
                sync_native_fw4_include(&mut nh, &mut warns).await;

                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 1, "table and forward rule must go in as one transaction");
                let tx = &loads[0];
                assert!(tx.contains("add table inet qm_native_nat"));
                assert!(tx.contains("oifname \"rmnet_data1\" meta nfproto ipv4 masquerade"));
                assert!(tx.contains("maxseg size set 1388"));
                assert!(tx.contains("delete rule inet fw4 accept_to_wan handle 41"));
                assert!(tx.contains(
                    "add rule inet fw4 accept_to_wan oifname \"rmnet_data1\" counter accept comment \"qm_native\""
                ));
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(!log.contains("CMD delete"), "nothing may be torn down before the reload: {log}");

                let st = nh.native_nat.clone().unwrap();
                assert!(st.nft_table && st.fw4_forward && !st.flow_offload);
                assert_eq!(fs::read_to_string(&include).unwrap(), build_native_fw4_include("rmnet_data1").unwrap());
                assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\n");

                // Refresh with the rule in place: still one transaction, no duplicate rule,
                // and an unchanged include is neither rewritten nor re-validated.
                accept(&format!(
                    "{own}\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 50\n"
                ));
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, &mut warns).await;
                sync_native_fw4_include(&mut nh, &mut warns).await;
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 2);
                assert!(loads[1].contains("add table inet qm_native_nat"));
                assert!(!loads[1].contains("fw4"));
                assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\n");

                // fw4 reload wiped the accept rule; the NAT table is intact.
                sbx.write("table_present", "");
                accept(own);
                assert!(heal_native_firewall_if_needed(&mut nh, "rmnet_data1", true, 1428, false, &mut warns).await);
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 3);
                assert_eq!(
                    loads[2].trim(),
                    "add rule inet fw4 accept_to_wan oifname \"rmnet_data1\" counter accept comment \"qm_native\"",
                    "heal must not rebuild the NAT/MSS table when only the forward rule is missing"
                );

                // Everything in place: heal is a no-op.
                accept(&format!(
                    "{own}\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 51\n"
                ));
                assert!(!heal_native_firewall_if_needed(&mut nh, "rmnet_data1", true, 1428, false, &mut warns).await);
                assert_eq!(nft_loads(&sbx).len(), 3);

                // Table gone (firewall restart flushed the ruleset): reload it in one piece.
                fs::remove_file(sbx.root.join("table_present")).unwrap();
                assert!(heal_native_firewall_if_needed(&mut nh, "rmnet_data1", true, 1428, false, &mut warns).await);
                assert!(nft_loads(&sbx)[3].contains("add table inet qm_native_nat"));
                assert!(warns.is_empty(), "{warns:?}");

                // A bearer drop keeps the include; leaving native mode removes it.
                teardown_native_nat(&mut nh, &mut warns).await;
                assert!(include.exists());
                cleanup_orphaned_native_firewall_rules(&mut warns, false).await;
                assert!(include.exists());
                cleanup_orphaned_native_firewall_rules(&mut warns, true).await;
                assert!(!include.exists());
            })
            .await;
    }

    #[tokio::test]
    async fn rejected_fw4_include_is_removed_and_refused_flowtable_falls_back() {
        let sbx = crate::paths::TestSandbox::new("dp_nat_fallback");
        fake_nft(&sbx, "flowtable");
        fs::create_dir_all(sbx.root.join("etc/nftables.d")).unwrap();
        let fw4_log = sbx.root.join("fw4.log");
        sbx.write_exec(
            "/bin/fw4",
            &format!("#!/bin/sh\necho \"$*\" >> {}\necho 'syntax error' >&2\nexit 1\n", fw4_log.display()),
        );
        sbx.write("accept.txt", "table inet fw4 {\n\tchain accept_to_wan {\n\t}\n}\n");
        let include = sbx.root.join("etc/nftables.d/30-cellcore-native-forward.nft");

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1500, true, &mut warns).await;
                sync_native_fw4_include(&mut nh, &mut warns).await;

                // The kernel refused the flowtable: same transaction again without it.
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 2);
                assert!(loads[0].contains("add flowtable"));
                assert!(!loads[1].contains("flowtable") && !loads[1].contains("flow add"));
                assert!(loads[1].contains("masquerade"));
                assert!(loads[1].contains("add rule inet fw4 accept_to_wan oifname \"rmnet_data1\""));
                let st = nh.native_nat.clone().unwrap();
                assert!(st.nft_table && st.fw4_forward && !st.flow_offload);
                assert!(warns.iter().any(|w| w.contains("flow offload not applied")), "{warns:?}");

                // fw4 rejected the include: it must not stay on disk, and is not retried.
                assert!(!include.exists());
                assert!(warns.iter().any(|w| w.contains("native fw4 include not installed")), "{warns:?}");
                assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\n");
                warns.clear();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1500, false, &mut warns).await;
                sync_native_fw4_include(&mut nh, &mut warns).await;
                assert!(!include.exists());
                assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\n");
                assert!(warns.is_empty(), "{warns:?}");
            })
            .await;
    }

    #[tokio::test]
    async fn stale_rule_handle_is_retried_and_fallback_never_deletes_the_table_first() {
        // 1. fw4 reloads between the chain listing and the load: handle 41 is gone, the
        //    kernel rejects the transaction. The chain is read again and the same single
        //    transaction is sent once more, without the stale delete.
        let sbx = crate::paths::TestSandbox::new("dp_nat_stale_handle");
        let root = sbx.root.display().to_string();
        sbx.write_exec(
            "/usr/sbin/nft",
            &format!(
                "#!/bin/sh\nR={root}\nif [ \"$1\" = \"-f\" ]; then\n  body=$(cat)\n  printf 'LOAD\\n%s\\nEND\\n' \"$body\" >> $R/nft.log\n  case \"$body\" in *\"handle 41\"*) echo 'No such file or directory' >&2; exit 1;; esac\n  exit 0\nfi\necho \"CMD $*\" >> $R/nft.log\ncase \"$*\" in\n  \"-a list chain inet fw4 accept_to_wan\") if [ -f $R/listed ]; then cat $R/accept2.txt; else : > $R/listed; cat $R/accept.txt; fi;;\nesac\nexit 0\n"
            ),
        );
        sbx.write(
            "accept.txt",
            "table inet fw4 {\n\tchain accept_to_wan {\n\t\toifname \"rmnet_data0\" counter accept comment \"qm_native\" # handle 41\n\t}\n}\n",
        );
        sbx.write("accept2.txt", "table inet fw4 {\n\tchain accept_to_wan {\n\t}\n}\n");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, &mut warns).await;
                assert!(warns.is_empty(), "{warns:?}");
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 2, "one rejected transaction, one retry");
                assert!(loads[0].contains("delete rule inet fw4 accept_to_wan handle 41"));
                assert!(loads[1].contains("add table inet qm_native_nat"));
                assert!(loads[1].contains("masquerade"));
                assert!(!loads[1].contains("handle 41"));
                assert!(loads[1].contains("add rule inet fw4 accept_to_wan oifname \"rmnet_data1\""));
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(!log.contains("CMD delete"), "{log}");
                let st = nh.native_nat.clone().unwrap();
                assert!(st.nft_table && st.fw4_forward);
            })
            .await;

        // 2. The combined transaction keeps failing: table and forward rule go in as two
        //    loads, and the old table is replaced inside its own transaction instead of
        //    being deleted up front.
        let sbx = crate::paths::TestSandbox::new("dp_nat_split_fallback");
        fake_nft(&sbx, "qm_native_nat*accept_to_wan");
        sbx.write("accept.txt", "table inet fw4 {\n\tchain accept_to_wan {\n\t}\n}\n");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, &mut warns).await;
                assert!(warns.is_empty(), "{warns:?}");
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 3, "rejected transaction, table alone, forward rule alone: {loads:?}");
                assert!(loads[1].contains("add table inet qm_native_nat\ndelete table inet qm_native_nat\nadd table"));
                assert!(loads[1].contains("masquerade") && !loads[1].contains("fw4"));
                assert_eq!(
                    loads[2].trim(),
                    "add rule inet fw4 accept_to_wan oifname \"rmnet_data1\" counter accept comment \"qm_native\""
                );
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(!log.contains("CMD delete"), "no standalone table delete: {log}");
                let st = nh.native_nat.clone().unwrap();
                assert!(st.nft_table && st.fw4_forward);
            })
            .await;
    }

    #[tokio::test]
    async fn config_change_keeps_nat_in_place_for_the_atomic_refresh() {
        let sbx = crate::paths::TestSandbox::new("dp_cfg_keep_nat");
        fake_nft(&sbx, "@@never@@");
        sbx.write(
            "accept.txt",
            "table inet fw4 {\n\tchain accept_to_wan {\n\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 50\n\t}\n}\n",
        );
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                assert!(native_nat_refresh_is_atomic());
                let cfg = DataplaneConfig::default();
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, &mut warns).await;
                nh.last_applied_sig = Some(AppliedCfgSig::from(&cfg));
                nh.last_resolved_iface = Some("rmnet_data1".into());

                // Reconfiguration with the bearer up (ippt, manageDns, flowOffload, ...).
                teardown_ipa_and_dns(&mut nh, &cfg, false, true, &mut warns).await;
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(!log.contains("CMD delete"), "NAT and forward rule must stay until replaced: {log}");
                assert!(nh.native_nat.is_some());
                assert!(nh.last_applied_sig.is_none());
                // The re-apply (masquerade no longer wanted) replaces the table in one transaction.
                apply_native_nat(&mut nh, "rmnet_data1", false, 1428, false, &mut warns).await;
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 2);
                assert!(loads[1].contains("delete table inet qm_native_nat\nadd table inet qm_native_nat"));
                assert!(!loads[1].contains("masquerade"));
                assert!(!fs::read_to_string(sbx.root.join("nft.log")).unwrap().contains("CMD delete"));

                // Leaving native mode / losing the bearer really removes it.
                teardown_ipa_and_dns(&mut nh, &cfg, false, false, &mut warns).await;
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(log.contains("CMD delete table inet qm_native_nat"), "{log}");
                assert!(log.contains("CMD delete rule inet fw4 accept_to_wan handle 50"), "{log}");
                assert!(nh.native_nat.is_none());
                assert!(warns.is_empty(), "{warns:?}");
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn liveness_races_both_targets_and_rechecks_failures_quickly() {
        let slow_fail = || async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            false
        };
        let fast_ok = || async {
            tokio::time::sleep(Duration::from_millis(40)).await;
            true
        };
        let t0 = tokio::time::Instant::now();
        assert!(race_first_success(slow_fail(), fast_ok()).await);
        assert!(race_first_success(fast_ok(), slow_fail()).await);
        assert!(t0.elapsed() < Duration::from_millis(200), "a live target must not wait for the dead one");

        // Both dead: one timeout, not two back to back.
        let t1 = tokio::time::Instant::now();
        assert!(!race_first_success(slow_fail(), slow_fail()).await);
        assert!(t1.elapsed() < Duration::from_secs(4));

        assert_eq!(liveness_probe_interval_ms(false, false), 60_000);
        assert_eq!(liveness_probe_interval_ms(true, false), 5_000);
        assert_eq!(liveness_probe_interval_ms(false, true), 5_000);

        // Verdicts from a replaced or dropped session are ignored.
        assert_eq!(liveness_verdict_applies(Some(false), 3, 3, true), Some(false));
        assert_eq!(liveness_verdict_applies(Some(false), 2, 3, true), None);
        assert_eq!(liveness_verdict_applies(Some(false), 3, 3, false), None);
        assert_eq!(liveness_verdict_applies(None, 3, 3, true), None);

        let mut nh = NativeHandles::new();
        let stale = LivenessResult {
            v4: Some(false),
            v6: Some(false),
            v4_session: 9,
            v6_session: 9,
        };
        assert!(!fold_liveness_result(&mut nh, &stale, 1_000, true));
        assert_eq!((nh.v4_probe_failures, nh.v6_probe_failures), (0, 0));
        assert!(!nh.v4_zombie_pending && !nh.v6_zombie_pending);
    }

    #[test]
    fn short_outage_is_not_a_zombie_but_a_sustained_one_is() {
        let (fail, ok) = (Some(false), Some(true));

        // Modem carrying the house: probes fail at T+3, +8, +13 s (3 s timeout, 5 s retry
        // cadence). A 15 s radio stall produces three failures and must not reconnect.
        let mut nh = NativeHandles::new();
        let t0 = 500_000u64;
        for at in [3_000u64, 8_000, 13_000] {
            assert!(!fold_liveness_verdicts(&mut nh, fail, None, t0 + at, true), "failure at {at} ms");
        }
        assert_eq!(nh.v4_probe_failures, 3);
        assert_eq!(nh.v4_usable, Some(false));
        assert!(!nh.v4_zombie_pending, "a 15 s outage must not tear the bearer down");
        // The link recovers: the streak is forgotten.
        assert!(!fold_liveness_verdicts(&mut nh, ok, None, t0 + 18_000, true));
        assert_eq!((nh.v4_probe_failures, nh.v4_usable), (0, Some(true)));

        // A new outage that lasts: no verdict before the streak spans 30 s, one after.
        let t1 = t0 + 100_000;
        let mut at = 3_000u64;
        while at < 33_000 {
            assert!(!fold_liveness_verdicts(&mut nh, fail, None, t1 + at, true), "failure at {at} ms");
            at += 5_000;
        }
        assert!(!nh.v4_zombie_pending);
        assert!(fold_liveness_verdicts(&mut nh, fail, None, t1 + 33_000, true));
        assert!(nh.v4_zombie_pending && !nh.v6_zombie_pending);

        // Standby needs a 60 s streak; IPv6 is tracked on its own clock.
        let mut nh = NativeHandles::new();
        assert!(!fold_liveness_verdicts(&mut nh, ok, fail, t0 + 3_000, false));
        let mut at = 8_000u64;
        while at < 63_000 {
            assert!(!fold_liveness_verdicts(&mut nh, ok, fail, t0 + at, false), "standby failure at {at} ms");
            at += 5_000;
        }
        assert!(fold_liveness_verdicts(&mut nh, ok, fail, t0 + 63_000, false));
        assert!(nh.v6_zombie_pending && !nh.v4_zombie_pending);
        assert_eq!(nh.v4_probe_failures, 0);
        assert_eq!(liveness_zombie_min_streak_ms(true), 30_000);
        assert_eq!(liveness_zombie_min_streak_ms(false), 60_000);
        set_wds_family_usable(false, None);
        set_wds_family_usable(true, None);
    }

    #[test]
    fn netlink_drift_detects_external_changes_to_the_managed_interface() {
        let link = |up: bool| NetlinkLink {
            ifindex: 7,
            name: "rmnet_data1".into(),
            up,
            lower_up: up,
            mtu: 1428,
            kind: Some("rmnet".into()),
            rmnet_mux_id: Some(2),
            master_index: None,
        };
        let addr = |family: i32, address: &str, plen: u8| NetlinkAddr {
            ifindex: 7,
            family: family as u8,
            address: address.into(),
            prefix_len: plen,
            scope: 0,
        };
        let default = |family: i32, table: u32| NetlinkRoute {
            family: family as u8,
            dst: if family == libc::AF_INET { "0.0.0.0/0".into() } else { "::/0".into() },
            dst_len: 0,
            gateway: None,
            oif: Some(7),
            table,
            priority: None,
        };
        let table = netlink::TABLE_MAIN;
        let links = vec![link(true)];
        let addrs = vec![
            addr(libc::AF_INET, "100.64.10.20", 29),
            addr(libc::AF_INET6, "2607:fb90:1234:5678::1", 64),
        ];
        let routes = vec![default(libc::AF_INET, table), default(libc::AF_INET6, table)];
        let v4 = Some("100.64.10.20");
        // Same address in a different textual form must still match.
        let v6 = Some("2607:fb90:1234:5678:0:0:0:1");

        let drift = |links: &[NetlinkLink], addrs: &[NetlinkAddr], routes: &[NetlinkRoute]| {
            native_netlink_drift(links, addrs, routes, "rmnet_data1", table, v4, v6)
        };
        assert_eq!(drift(&links, &addrs, &routes), None);
        // Nothing is expected for a family that is not connected.
        assert_eq!(native_netlink_drift(&links, &[], &[], "rmnet_data1", table, None, None), None);
        assert_eq!(native_netlink_drift(&[], &[], &[], "rmnet_data1", table, None, None), None);

        // The link itself: every connected family is affected.
        let d = drift(&[], &addrs, &routes).unwrap();
        assert!(d.reason.contains("disappeared") && d.v4 && d.v6);
        let d = drift(&[link(false)], &addrs, &routes).unwrap();
        assert!(d.reason.contains("set down") && d.v4 && d.v6);
        let d = native_netlink_drift(&[link(false)], &addrs, &routes, "rmnet_data1", table, v4, None).unwrap();
        assert!(d.v4 && !d.v6);

        // An address or route: only its own family is re-applied.
        let d = drift(&links, &addrs[1..], &routes).unwrap();
        assert!(d.reason.contains("IPv4 address") && d.v4 && !d.v6);
        let d = drift(&links, &addrs, &routes[1..]).unwrap();
        assert!(d.reason.contains("IPv4 default route") && d.v4 && !d.v6);
        let d = drift(&links, &addrs, &routes[..1]).unwrap();
        assert!(d.reason.contains("IPv6 default route") && !d.v4 && d.v6);
        let d = drift(&links, &addrs[..1], &routes).unwrap();
        assert!(d.reason.contains("IPv6 address") && !d.v4 && d.v6);
        let d = drift(&links, &addrs, &[]).unwrap();
        assert!(d.v4 && d.v6 && d.reason.contains("IPv4 default route") && d.reason.contains("IPv6 default route"));
        // A default route in another table does not count.
        let wrong_table = vec![default(libc::AF_INET, 100), default(libc::AF_INET6, table)];
        let d = drift(&links, &addrs, &wrong_table).unwrap();
        assert!(d.v4 && !d.v6);

        let mut nh = NativeHandles::new();
        assert_eq!(native_drift_needs_reapply(&mut nh, &[], &[], &[], 1_000), DriftCheck::Clean, "nothing applied yet");
        assert_eq!(drift_recheck_due_in(0, 5_000), None);
        assert_eq!(drift_recheck_due_in(20_000, 5_000), Some(Duration::from_millis(15_000)));
        assert_eq!(drift_recheck_due_in(20_000, 25_000), Some(Duration::ZERO));
    }

    #[test]
    fn rate_limited_netlink_drift_is_deferred_and_repaired_per_family() {
        let v4_route = || {
            Some(NetlinkDrift {
                reason: "IPv4 default route via rmnet_data1 missing".into(),
                v4: true,
                v6: false,
            })
        };
        let mut nh = NativeHandles::new();
        let t0 = 1_000_000u64;
        assert_eq!(rate_limit_drift(&mut nh, None, t0), DriftCheck::Clean);

        // First removal of the IPv4 default route: repaired at once, IPv4 only.
        let check = rate_limit_drift(&mut nh, v4_route(), t0);
        assert!(matches!(check, DriftCheck::Reapply(ref r) if r.contains("IPv4 default route")), "{check:?}");
        assert!(nh.force_reapply_v4 && !nh.force_reapply_v6, "the healthy family must be left alone");
        assert_eq!((nh.netlink_drift_reapplies, nh.drift_recheck_at_ms), (1, 0));
        nh.force_reapply_v4 = false;

        // Removed again 4 s later: inside the rate limit, so deferred, not dropped.
        assert_eq!(rate_limit_drift(&mut nh, v4_route(), t0 + 4_000), DriftCheck::Deferred);
        assert!(!nh.force_reapply_v4 && !nh.force_reapply_v6);
        assert_eq!(nh.netlink_drift_reapplies, 1);
        assert_eq!(nh.drift_recheck_at_ms, t0 + DRIFT_REAPPLY_MIN_INTERVAL_MS);
        assert_eq!(
            drift_recheck_due_in(nh.drift_recheck_at_ms, t0 + 4_000),
            Some(Duration::from_millis(11_000)),
            "the wait loop must wake when the limit expires"
        );

        // At that deadline the drift is still there: it is repaired now.
        let check = rate_limit_drift(&mut nh, v4_route(), t0 + DRIFT_REAPPLY_MIN_INTERVAL_MS);
        assert!(matches!(check, DriftCheck::Reapply(_)), "{check:?}");
        assert!(nh.force_reapply_v4 && !nh.force_reapply_v6);
        assert_eq!((nh.netlink_drift_reapplies, nh.drift_recheck_at_ms), (2, 0));

        // A deferred drift that healed by itself clears the deadline.
        nh.force_reapply_v4 = false;
        let v6_addr = Some(NetlinkDrift {
            reason: "IPv6 address missing".into(),
            v4: false,
            v6: true,
        });
        assert_eq!(rate_limit_drift(&mut nh, v6_addr, t0 + 16_000), DriftCheck::Deferred);
        assert_ne!(nh.drift_recheck_at_ms, 0);
        assert_eq!(rate_limit_drift(&mut nh, None, t0 + 17_000), DriftCheck::Clean);
        assert_eq!(nh.drift_recheck_at_ms, 0);
        assert!(!nh.force_reapply_v4 && !nh.force_reapply_v6);
    }

    #[test]
    fn native_proc_walk_is_eager_after_start_then_once_a_minute() {
        // Nothing cached: always walk.
        assert!(native_proc_scan_due(100, false));
        // The first passes (late-starting vendor daemons) all walk.
        for tick in 1..=NATIVE_PROC_SCAN_EAGER_TICKS {
            assert!(native_proc_scan_due(tick, true), "tick {tick}");
        }
        // Afterwards one pass in four.
        let later: Vec<u64> = (9..=20).filter(|t| native_proc_scan_due(*t, true)).collect();
        assert_eq!(later, vec![9, 13, 17]);
    }

    #[test]
    fn kernel_telemetry_is_collected_every_pass_only_while_watched() {
        assert!((1..=12).all(|t| kernel_telemetry_due(t, true, true)));
        assert!(kernel_telemetry_due(2, false, false));
        let idle: Vec<u64> = (1..=12).filter(|t| kernel_telemetry_due(*t, false, true)).collect();
        assert_eq!(idle, vec![1, 5, 9]);
    }

    #[test]
    fn vendor_daemons_are_looked_for_among_new_pids_between_full_walks() {
        let sbx = crate::paths::TestSandbox::new("comm-scan-window");
        let targets = ["ipacm", "QCMAP_ConnectionManager", "netmgrd"];
        sbx.write("/proc/1/comm", "procd\n");
        sbx.write("/proc/900/comm", "netmgrd\n");
        sbx.write("/proc/loadavg", "0.00 0.00 0.00 1/200 1000\n");
        let t0 = Instant::now();
        let mut scan = CommScan::new();
        assert_eq!(scan.present(&targets, t0), [false, false, true]);

        // Nothing was started since: no walk. (An entry at an old PID that a
        // walk would have found shows there was none.)
        sbx.write("/proc/50/comm", "ipacm\n");
        assert_eq!(scan.present(&targets, t0 + Duration::from_secs(15)), [false, false, true]);

        // Started since, with the 15-character kernel name: found.
        sbx.write("/proc/1004/comm", "QCMAP_Connectio\n");
        sbx.write("/proc/loadavg", "0.00 0.00 0.00 1/201 1004\n");
        assert_eq!(scan.present(&targets, t0 + Duration::from_secs(30)), [false, true, true]);

        // A known process that went away: everything is walked again, which
        // also finds the old-PID one.
        std::fs::remove_dir_all(sbx.root.join("proc/900")).unwrap();
        assert_eq!(scan.present(&targets, t0 + Duration::from_secs(45)), [true, true, false]);

        // The full walk also returns on its period.
        sbx.write("/proc/60/comm", "netmgrd\n");
        assert_eq!(scan.present(&targets, t0 + Duration::from_secs(60)), [true, true, false]);
        assert_eq!(
            scan.present(&targets, t0 + Duration::from_secs(45) + COMM_FULL_RESCAN),
            [true, true, true]
        );

        // Other names asked for, or no /proc/loadavg: a full walk each time.
        assert_eq!(scan.present(&["procd"], t0), [true]);
        std::fs::remove_file(sbx.root.join("proc/loadavg")).unwrap();
        sbx.write("/proc/61/comm", "ipacm\n");
        std::fs::remove_dir_all(sbx.root.join("proc/50")).unwrap();
        let mut scan = CommScan::new();
        assert_eq!(scan.present(&targets, t0), [true, true, true]);
        std::fs::remove_dir_all(sbx.root.join("proc/61")).unwrap();
        assert_eq!(scan.present(&targets, t0), [false, true, true]);
    }
}
