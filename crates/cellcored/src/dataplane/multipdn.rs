//! Multi-PDN 5G SA `802.1Q` VLAN Slicing (`rmnet_data*` + pure-Rust `AF_NETLINK` VLAN & FIB rules).
//!
//! A slice has its own carrier session, its own VLAN and its own routing table, and its devices use
//! nothing else. [`keep_running`] brings a session back that was refused or lost.
//!
//! Zero external binaries (`/sbin/ip`, `/sbin/vconfig`, `/sbin/uci` are never spawned).
//! Opt-in default `slices = []` guarantees zero changes on existing routers until an
//! operator explicitly configures a slice.

use std::{
    collections::{HashMap, HashSet},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    response::Response,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc};

use crate::{
    admin::{
        audit, bad, mutate_lock, ok, server,
        validate::{is_ipv4_cidr, is_label, is_mac},
    },
    http::HttpCtx,
    netlink,
    qmi::{
        QmiError, QmiIndication, SVC_WDS,
        qrtr::{self, QrtrBus, QrtrServiceClient},
        wds::{self, PktConnStatus, StartParams, WdsRuntimeSettings},
    },
    state::{atomic_write, mono_ms},
};

use super::{
    ipv6::mask_ipv6_prefix,
    lan_ra, resolve_dual_stack_link_mtu,
    slice_lan::{self, SliceDevice},
};

pub const SLICES_CONFIG_PATH: &str = "/etc/cellcore/slices.json";
pub const MAX_PDN_SLICES: usize = 4;
pub const SLICE_TABLE_BASE: u32 = 260;
pub const SLICE_RULE_PRIORITY_BASE: u32 = 2600;
const SLICE_WDS_OPEN_TIMEOUT: Duration = Duration::from_secs(3);
const SLICE_WDS_START_TIMEOUT: Duration = Duration::from_secs(10);
const SLICE_WDS_STOP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdnSliceConfig {
    /// Slug (`a-z0-9-`, 1..=32 chars).
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// QMI WDS profile index (`1..=24`).
    pub profile_index: u8,
    /// `"ipv4"` | `"ipv6"` | `"ipv4v6"`.
    #[serde(default = "default_ip_family")]
    pub ip_family: String,
    /// QMAPv5 mux ID (`2..=8`), never the one the main connection uses.
    pub mux_id: u8,
    /// 802.1Q VLAN ID (`2..=4094`).
    pub vlan_id: u16,
    /// Parent LAN interface (`"eth0"` or `"br-lan"`).
    #[serde(default = "default_parent_iface")]
    pub parent_iface: String,
    /// `"nat"` | `"ippt"`.
    #[serde(default = "default_forwarding_mode")]
    pub forwarding_mode: String,
    #[serde(default)]
    pub ippt_mac: Option<String>,
    #[serde(default)]
    pub subnet_cidr: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_ip_family() -> String {
    "ipv4v6".into()
}

fn default_parent_iface() -> String {
    "eth0".into()
}

fn default_forwarding_mode() -> String {
    "nat".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PdnSlicesConfig {
    pub slices: Vec<PdnSliceConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdnSliceRuntime {
    pub id: String,
    pub enabled: bool,
    pub vlan_iface: String,
    pub rmnet_iface: String,
    pub route_table: u32,
    pub rule_priority: u32,
    pub vlan_up: bool,
    /// `"connected" | "connecting" | "no_sim_or_rf" | "refused" | "disabled" | "error"`
    pub bearer_state: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub active: bool,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
    /// Since the interface was created.
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    /// Devices that got an address from this slice's DHCP server.
    pub devices: Vec<SliceDevice>,
}

/// A slice as it was set up; anything that differs is taken down and set up again.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedSlice {
    /// Without its name, which changes nothing.
    cfg: PdnSliceConfig,
    vlan_iface: String,
    rmnet_iface: String,
    route_table: u32,
    rule_priority: u32,
}

impl AppliedSlice {
    fn wanted(idx: usize, s: &PdnSliceConfig) -> Self {
        Self {
            cfg: PdnSliceConfig { name: String::new(), ..s.clone() },
            vlan_iface: slice_vlan_iface(&s.parent_iface, s.vlan_id),
            rmnet_iface: slice_rmnet_iface(s.mux_id),
            route_table: slice_route_table(idx),
            rule_priority: slice_rule_priority(idx),
        }
    }

    fn status(&self, state: &str, vlan_up: bool, last_error: Option<String>) -> PdnSliceRuntime {
        PdnSliceRuntime {
            id: self.cfg.id.clone(),
            enabled: self.cfg.enabled,
            vlan_iface: self.vlan_iface.clone(),
            rmnet_iface: self.rmnet_iface.clone(),
            route_table: self.route_table,
            rule_priority: self.rule_priority,
            vlan_up,
            bearer_state: state.into(),
            ipv4: None,
            ipv6: None,
            active: false,
            last_error,
            updated_at_ms: mono_ms(),
            rx_bytes: None,
            tx_bytes: None,
            devices: Vec::new(),
        }
    }
}

/// One started call. The modem ends it once its client is gone.
#[derive(Clone)]
struct Call {
    client: Arc<QrtrServiceClient>,
    handle: u32,
}

impl Call {
    async fn is_up(&self) -> bool {
        if !self.client.is_alive() {
            return false;
        }
        match wds::get_pkt_srvc_status(self.client.as_ref()).await {
            Ok(s) => matches!(s.status, PktConnStatus::Connected | PktConnStatus::Suspended) && !s.reconfig_required,
            // A busy modem is no reason to end a call.
            Err(QmiError::Timeout) => true,
            Err(_) => false,
        }
    }

    async fn end(self) {
        if self.client.is_alive() {
            let _ = tokio::time::timeout(
                SLICE_WDS_STOP_TIMEOUT,
                wds::stop_network_interface(self.client.as_ref(), self.handle),
            )
            .await;
        }
    }
}

#[derive(Clone, Default)]
struct SliceSession {
    v4: Option<Call>,
    v6: Option<Call>,
}

impl SliceSession {
    /// Everything that was started still runs. A family the carrier refused does not count.
    async fn is_up(&self) -> bool {
        let mut any = false;
        for call in self.v4.iter().chain(self.v6.iter()) {
            if !call.is_up().await {
                return false;
            }
            any = true;
        }
        any
    }
}

static APPLIED_SLICES: OnceLock<Mutex<Vec<AppliedSlice>>> = OnceLock::new();
static RUNTIME_STATUS: OnceLock<Mutex<Vec<PdnSliceRuntime>>> = OnceLock::new();
static SLICE_SESSIONS: OnceLock<Mutex<HashMap<String, SliceSession>>> = OnceLock::new();
/// One change at a time, whoever asks for it.
static RECONCILE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static CHANGED: Notify = Notify::const_new();

fn applied_slot() -> &'static Mutex<Vec<AppliedSlice>> {
    APPLIED_SLICES.get_or_init(|| Mutex::new(Vec::new()))
}

fn runtime_slot() -> &'static Mutex<Vec<PdnSliceRuntime>> {
    RUNTIME_STATUS.get_or_init(|| Mutex::new(Vec::new()))
}

fn sessions_slot() -> &'static Mutex<HashMap<String, SliceSession>> {
    SLICE_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn slice_route_table(idx: usize) -> u32 {
    SLICE_TABLE_BASE + idx as u32
}

pub fn slice_rule_priority(idx: usize) -> u32 {
    SLICE_RULE_PRIORITY_BASE + idx as u32
}

pub fn slice_vlan_iface(parent_iface: &str, vlan_id: u16) -> String {
    format!("{}.{vlan_id}", parent_iface.trim())
}

pub fn slice_rmnet_iface(mux_id: u8) -> String {
    format!("rmnet_data{}", mux_id.saturating_sub(1))
}

pub const SLICES_FIREWALL_PENDING_PATH: &str = "/etc/cellcore/slices-firewall.pending";

pub fn slices_firewall_pending() -> bool {
    Path::new(&crate::paths::p(SLICES_FIREWALL_PENDING_PATH)).exists()
}

pub fn load_slices_config_checked() -> Result<PdnSlicesConfig, String> {
    let path = crate::paths::p(SLICES_CONFIG_PATH);
    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PdnSlicesConfig::default());
        }
        Err(e) => return Err(format!("read {path}: {e}")),
    };
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))?;
    let Some(obj) = val.as_object() else {
        return Err(format!("{path} must be a JSON object"));
    };
    if let Some(arr) = obj.get("slices") {
        let Some(items) = arr.as_array() else {
            return Err(format!("{path} `slices` field must be an array"));
        };
        if !items.iter().all(|v| v.is_object()) {
            return Err(format!("{path} slice entries must be JSON objects"));
        }
    }
    serde_json::from_value::<PdnSlicesConfig>(val).map_err(|e| format!("decode {path}: {e}"))
}

pub fn load_slices_config() -> PdnSlicesConfig {
    load_slices_config_checked().unwrap_or_default()
}

pub fn save_slices_config(cfg: &PdnSlicesConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("serialize slices.json: {e}"))?;
    let path = crate::paths::p(SLICES_CONFIG_PATH);
    atomic_write(Path::new(&path), &bytes, 0o600)?;
    CHANGED.notify_one();
    Ok(())
}

fn validate_slug(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 32
        || (!id.as_bytes()[0].is_ascii_lowercase() && !id.as_bytes()[0].is_ascii_digit())
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!(
            "invalid slice id {id:?} (expected slug a-z0-9-, 1..=32 chars)"
        ));
    }
    Ok(())
}

pub fn validate_slice(s: &PdnSliceConfig) -> Result<(), String> {
    validate_slug(&s.id)?;
    if !is_label(&s.name) {
        return Err(format!("invalid slice name {:?}", s.name));
    }
    if !(1..=24).contains(&s.profile_index) {
        return Err(format!(
            "slice {}: profileIndex {} out of range (expected 1..=24)",
            s.id, s.profile_index
        ));
    }
    if !matches!(s.ip_family.as_str(), "ipv4" | "ipv6" | "ipv4v6") {
        return Err(format!(
            "slice {}: invalid ipFamily {:?} (expected ipv4, ipv6, or ipv4v6)",
            s.id, s.ip_family
        ));
    }
    if !(2..=8).contains(&s.mux_id) {
        return Err(format!(
            "slice {}: muxId {} out of range (expected 2..=8)",
            s.id, s.mux_id
        ));
    }
    if !(2..=4094).contains(&s.vlan_id) {
        return Err(format!(
            "slice {}: vlanId {} out of range (expected 2..=4094)",
            s.id, s.vlan_id
        ));
    }
    if !matches!(s.parent_iface.as_str(), "eth0" | "br-lan") {
        return Err(format!(
            "slice {}: invalid parentIface {:?} (expected eth0 or br-lan)",
            s.id, s.parent_iface
        ));
    }
    if !matches!(s.forwarding_mode.as_str(), "nat" | "ippt") {
        return Err(format!(
            "slice {}: invalid forwardingMode {:?} (expected nat or ippt)",
            s.id, s.forwarding_mode
        ));
    }
    if let Some(ref mac) = s.ippt_mac
        && !mac.trim().is_empty()
        && !is_mac(mac.trim())
    {
        return Err(format!("slice {}: invalid ipptMac {mac:?}", s.id));
    }
    if let Some(ref cidr) = s.subnet_cidr
        && !cidr.trim().is_empty()
        && !is_ipv4_cidr(cidr.trim())
    {
        return Err(format!("slice {}: invalid subnetCidr {cidr:?}", s.id));
    }
    Ok(())
}

pub fn validate_slices_config(cfg: &PdnSlicesConfig) -> Result<(), String> {
    if cfg.slices.len() > MAX_PDN_SLICES {
        return Err(format!("at most {MAX_PDN_SLICES} PDN slices are allowed"));
    }
    let mut ids = HashSet::new();
    let mut vlans = HashSet::new();
    let mut muxes = HashSet::new();
    for s in &cfg.slices {
        validate_slice(s)?;
        if !ids.insert(s.id.as_str()) {
            return Err(format!("duplicate slice id {:?}", s.id));
        }
        if !vlans.insert(s.vlan_id) {
            return Err(format!("duplicate VLAN ID {}", s.vlan_id));
        }
        if !muxes.insert(s.mux_id) {
            return Err(format!("duplicate muxId {}", s.mux_id));
        }
    }
    let nets: Vec<(&str, Ipv4Addr, u8)> = cfg.slices.iter().filter_map(|s| lan_subnet(s).map(|(ip, p)| (s.id.as_str(), ip, p))).collect();
    for (i, (id, ip, p)) in nets.iter().enumerate() {
        if let Some((other, ..)) = nets[..i].iter().find(|(_, o_ip, o_p)| overlap((*ip, *p), (*o_ip, *o_p))) {
            return Err(format!("slices {other} and {id} use the same addresses"));
        }
    }
    Ok(())
}

/// The address and size of the subnet a NAT slice serves.
fn lan_subnet(s: &PdnSliceConfig) -> Option<(Ipv4Addr, u8)> {
    (s.forwarding_mode == "nat").then(|| s.subnet_cidr.as_deref().and_then(parse_v4_cidr)).flatten()
}

fn overlap(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let p = a.1.min(b.1);
    mask_ipv4_network(a.0, p) == mask_ipv4_network(b.0, p)
}

/// Why a slice cannot run next to the main connection, if so.
fn clash_with_main(s: &PdnSliceConfig, main_mux: u8, main_iface: &str) -> Option<String> {
    (s.mux_id == main_mux || slice_rmnet_iface(s.mux_id) == main_iface).then(|| {
        format!("slice {}: mux ID {} belongs to the main connection; choose another", s.id, s.mux_id)
    })
}

/// What only this gateway can tell: the main connection and the LAN are not to be touched.
fn validate_for_this_gateway(cfg: &PdnSlicesConfig) -> Result<(), String> {
    let main = crate::dataplane::load_config();
    let lan = crate::dataplane::dhcp_lan::load_network_config();
    let lan_net = lan.lan_ip.parse::<Ipv4Addr>().ok().map(|ip| (ip, lan.lan_prefix));
    for s in cfg.slices.iter().filter(|s| s.enabled) {
        if let Some(e) = clash_with_main(s, main.mux_id, &main.iface) {
            return Err(e);
        }
        if let (Some(net), Some(lan)) = (lan_subnet(s), lan_net)
            && overlap(net, lan)
        {
            return Err(format!("slice {}: its subnet is already used by the LAN", s.id));
        }
    }
    Ok(())
}

/// For the main connection's settings: is this channel taken by a slice?
pub fn slice_using(mux_id: u8, iface: &str) -> Option<String> {
    load_slices_config()
        .slices
        .into_iter()
        .find(|s| s.enabled && clash_with_main(s, mux_id, iface).is_some())
        .map(|s| s.name)
}

/// The name of a slice that starts its session from this modem profile.
pub(super) fn slice_with_profile(index: u8) -> Option<String> {
    load_slices_config().slices.into_iter().find(|s| s.profile_index == index).map(|s| s.name)
}

/// A modem profile was changed: slices that use it start again with it.
pub(super) async fn profile_changed(index: u8) {
    let _one = RECONCILE.lock().await;
    for s in load_slices_config().slices.iter().filter(|s| s.enabled && s.profile_index == index) {
        stop_slice_wds_session(&s.id).await;
    }
    CHANGED.notify_one();
}

/// The two interfaces of a slice, for the firewall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceLinks {
    pub vlan: String,
    pub rmnet: String,
    pub passthrough: bool,
}

fn links_of(cfg: &PdnSlicesConfig) -> Vec<SliceLinks> {
    let main = crate::dataplane::load_config();
    cfg.slices
        .iter()
        .filter(|s| s.enabled && clash_with_main(s, main.mux_id, &main.iface).is_none())
        .map(|s| SliceLinks {
            vlan: slice_vlan_iface(&s.parent_iface, s.vlan_id),
            rmnet: slice_rmnet_iface(s.mux_id),
            passthrough: s.forwarding_mode == "ippt",
        })
        .collect()
}

pub fn configured_links() -> Vec<SliceLinks> {
    links_of(&load_slices_config())
}

/// Carrier interfaces of slices that are set up, for traffic counting.
pub fn active_rmnet_ifaces() -> Vec<String> {
    applied_slot().lock().unwrap_or_else(|e| e.into_inner()).iter().map(|a| a.rmnet_iface.clone()).collect()
}

fn parse_v4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, plen_s) = cidr.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let plen: u8 = plen_s.parse().ok()?;
    (1..=30).contains(&plen).then_some((ip, plen))
}

pub(crate) fn mask_ipv4_network(ip: Ipv4Addr, plen: u8) -> Ipv4Addr {
    let p = plen.min(32);
    let mask = if p == 0 {
        0u32
    } else {
        u32::MAX << (32 - u32::from(p))
    };
    Ipv4Addr::from(u32::from(ip) & mask)
}

pub(super) fn parse_mac_bytes(raw: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

pub(crate) fn classify_qmi_bearer_error(err: &QmiError) -> (&'static str, String) {
    let msg = err.to_string();
    match err {
        QmiError::Unsupported(_)
        | QmiError::ServiceUnavailable(_)
        | QmiError::Timeout
        | QmiError::Ssr => ("no_sim_or_rf", msg),
        QmiError::Protocol { code } if matches!(*code, 0x000e | 0x0034 | 0x0036 | 0x0046) => {
            ("no_sim_or_rf", msg)
        }
        QmiError::Io(raw) if raw.starts_with("Refused by ") => ("refused", raw.clone()),
        QmiError::Io(raw) => {
            let lower = raw.to_ascii_lowercase();
            if lower.contains("call_end_reason")
                || lower.contains("qmi=0x000e")
                || lower.contains("qmi=0xe")
                || lower.contains("no sim")
                || lower.contains("no network")
                || lower.contains("unavailable")
                || lower.contains("cme 906")
            {
                ("no_sim_or_rf", msg)
            } else {
                ("error", msg)
            }
        }
        _ => ("error", msg),
    }
}

async fn stop_slice_wds_session(id: &str) {
    let removed = sessions_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(id);
    if let Some(SliceSession { v4, v6 }) = removed {
        for call in v4.into_iter().chain(v6) {
            call.end().await;
        }
    }
}

fn wants_v4(s: &PdnSliceConfig) -> bool {
    matches!(s.ip_family.as_str(), "ipv4" | "ipv4v6")
}

fn wants_v6(s: &PdnSliceConfig) -> bool {
    matches!(s.ip_family.as_str(), "ipv6" | "ipv4v6")
}

/// Our address on the VLAN of a passthrough slice: the device's way out, seen by nobody else.
fn passthrough_gateway(vlan_id: u16) -> Ipv4Addr {
    let [hi, lo] = vlan_id.to_be_bytes();
    Ipv4Addr::new(169, 254, 100 + hi, lo)
}

fn teardown_applied_slice_netlink(a: &AppliedSlice) {
    let _ = netlink::flush_table_routes(a.route_table);
    if wants_v4(&a.cfg) {
        let _ = netlink::del_iif_rule(
            libc::AF_INET as u8,
            &a.vlan_iface,
            a.route_table,
            a.rule_priority,
        );
    }
    if wants_v6(&a.cfg) {
        let _ = netlink::del_iif_rule(
            libc::AF_INET6 as u8,
            &a.vlan_iface,
            a.route_table,
            a.rule_priority,
        );
    }
    let _ = netlink::delete_link_by_name(&a.vlan_iface);
    if let Ok(links) = netlink::list_links()
        && let Some(rl) = netlink::resolve_rmnet_link(&links, &a.rmnet_iface, a.cfg.mux_id)
    {
        let _ = netlink::flush_iface_addrs(&rl.name, rl.ifindex, None);
        let _ = netlink::set_link_up(&rl.name, rl.ifindex, false);
    }
}

fn setup_slice_links_blocking(a: &AppliedSlice) -> Result<(), String> {
    let AppliedSlice { cfg: s, vlan_iface, rmnet_iface, route_table, rule_priority } = a;
    let links = netlink::list_links()?;
    let parent_link = links
        .iter()
        .find(|l| l.name == s.parent_iface)
        .ok_or_else(|| {
            format!(
                "parent interface {} not found in kernel netlink",
                s.parent_iface
            )
        })?;
    let vlan_link = netlink::create_vlan_link(parent_link.ifindex, vlan_iface, s.vlan_id)?;
    netlink::set_virtual_link_up(vlan_iface, vlan_link.ifindex, true)?;

    if let Some((ip, plen)) = lan_subnet(s) {
        netlink::replace_virtual_addr(vlan_iface, vlan_link.ifindex, IpAddr::V4(ip), plen)?;
    } else if s.forwarding_mode == "ippt" {
        let ip = passthrough_gateway(s.vlan_id);
        netlink::replace_virtual_addr(vlan_iface, vlan_link.ifindex, IpAddr::V4(ip), 32)?;
    }

    if wants_v4(s) {
        netlink::add_iif_rule(libc::AF_INET as u8, vlan_iface, *route_table, *rule_priority)?;
    }
    if wants_v6(s) {
        netlink::add_iif_rule(libc::AF_INET6 as u8, vlan_iface, *route_table, *rule_priority)?;
    }

    // Ensure the QMAP child rmnet link (`rmnet_data{mux_id - 1}`) exists on `rmnet_ipa0` and is UP.
    // On non-Qualcomm hosts without `rmnet_ipa0` (e.g. unit tests), leave VLAN bring-up intact.
    if let Some(existing) = netlink::resolve_rmnet_link(&links, rmnet_iface, s.mux_id) {
        let _ = netlink::set_link_up(&existing.name, existing.ifindex, true);
    } else if links.iter().any(|l| l.name == "rmnet_ipa0")
        && let Ok((created_link, _)) =
            netlink::create_rmnet_link("rmnet_ipa0", rmnet_iface, u16::from(s.mux_id))
    {
        let _ = netlink::set_link_up(&created_link.name, created_link.ifindex, true);
    }

    Ok(())
}

async fn start_slice_wds_family(
    bus: &Arc<QrtrBus>,
    ep_type: u32,
    ep_iface_id: u32,
    mux_id: u8,
    profile_index: u8,
    ip_family: u8,
) -> Result<(Arc<QrtrServiceClient>, u32, WdsRuntimeSettings), QmiError> {
    let tag = if ip_family == 6 {
        "SLICE_WDS_V6"
    } else {
        "SLICE_WDS_V4"
    };
    let (ind_tx, _ind_rx) = mpsc::channel::<QmiIndication>(16);
    let cli = bus
        .open_service(SVC_WDS, tag, ind_tx, SLICE_WDS_OPEN_TIMEOUT)
        .await?;
    wds::bind_mux_data_port(cli.as_ref(), ep_type, ep_iface_id, mux_id).await?;
    wds::set_client_ip_family_pref(cli.as_ref(), ip_family).await?;
    let params = StartParams {
        profile_index,
        ip_family,
        ..Default::default()
    };
    let handle = tokio::time::timeout(
        SLICE_WDS_START_TIMEOUT,
        wds::start_network_interface(cli.as_ref(), &params),
    )
    .await
    .map_err(|_| QmiError::Timeout)??;
    let rt = wds::get_runtime_settings(cli.as_ref()).await?;
    Ok((cli, handle, rt))
}

/// What the carrier gave, and why a family that was asked for is missing.
#[derive(Default)]
struct Bearer {
    v4: Option<WdsRuntimeSettings>,
    v6: Option<WdsRuntimeSettings>,
    missing: Option<String>,
}

/// Start what is not running yet; a call that is up is left alone.
async fn ensure_slice_wds_bearer(
    s: &PdnSliceConfig,
    ep_type: u32,
    ep_iface_id: u32,
) -> Result<Bearer, (&'static str, String)> {
    let mut session = sessions_slot().lock().unwrap_or_else(|e| e.into_inner()).remove(&s.id).unwrap_or_default();
    let bus = qrtr::shared_bus().map_err(|e| classify_qmi_bearer_error(&e))?;
    let mut out = Bearer::default();
    let mut first_err: Option<QmiError> = None;

    for (family, wanted) in [(4u8, wants_v4(s)), (6, wants_v6(s))] {
        if !wanted {
            continue;
        }
        let call = if family == 4 { &mut session.v4 } else { &mut session.v6 };
        let mut settings = None;
        if let Some(c) = call.as_ref()
            && c.is_up().await
        {
            settings = wds::get_runtime_settings(c.client.as_ref()).await.ok();
        }
        if settings.is_none() {
            if let Some(old) = call.take() {
                old.end().await;
            }
            match start_slice_wds_family(&bus, ep_type, ep_iface_id, s.mux_id, s.profile_index, family).await {
                Ok((client, handle, rt)) => {
                    *call = Some(Call { client, handle });
                    settings = Some(rt);
                }
                Err(e) => {
                    out.missing.get_or_insert_with(|| format!("The carrier gave no IPv{family} address: {e}"));
                    first_err.get_or_insert(e);
                }
            }
        }
        if family == 4 { out.v4 = settings } else { out.v6 = settings }
    }

    if out.v4.is_some() || out.v6.is_some() {
        sessions_slot().lock().unwrap_or_else(|e| e.into_inner()).insert(s.id.clone(), session);
        Ok(out)
    } else {
        let err = first_err.unwrap_or_else(|| QmiError::Io("WDS bearer failed to connect".into()));
        Err(classify_qmi_bearer_error(&err))
    }
}

/// The carrier's address goes to the device on the VLAN, for packets from anywhere. An address from
/// before is taken away.
fn route_passthrough_address(vlan_iface: &str, vlan_ifindex: i32, ip: Option<Ipv4Addr>) -> Result<(), String> {
    for old in netlink::list_routes(Some(netlink::TABLE_MAIN))? {
        if old.oif == Some(vlan_ifindex)
            && old.family == libc::AF_INET as u8
            && old.dst_len == 32
            && let Some(dst) = old.dst.split('/').next().and_then(|d| d.parse::<Ipv4Addr>().ok())
            && Some(dst) != ip
        {
            let _ = netlink::del_static_route_v4(dst, 32, None, Some(vlan_ifindex), netlink::TABLE_MAIN, None);
        }
    }
    match ip {
        Some(ip) => netlink::replace_host_route_v4_in_table(vlan_iface, ip, netlink::TABLE_MAIN),
        None => Ok(()),
    }
}

/// What devices on the slice are given.
fn lan_side(s: &PdnSliceConfig, b: &Bearer) -> (Option<slice_lan::Dhcp>, Option<lan_ra::Announcement>) {
    let passthrough = s.forwarding_mode == "ippt";
    let v4 = b.v4.as_ref();
    let dns = |list: [Option<&String>; 2]| list.into_iter().flatten().filter_map(|d| d.parse::<Ipv4Addr>().ok()).collect();
    let dhcp = if passthrough { Some((passthrough_gateway(s.vlan_id), 32)) } else { lan_subnet(s) }
        .filter(|_| wants_v4(s))
        .map(|(ip, prefix)| slice_lan::Dhcp {
            ip,
            prefix,
            passthrough: passthrough
                .then(|| s.ippt_mac.as_deref().map(str::trim).filter(|m| !m.is_empty()).map(str::to_string)),
            carrier_ip: v4.and_then(|r| r.ipv4_addr.as_deref()?.parse().ok()),
            dns: v4.map(|r| dns([r.ipv4_dns1.as_ref(), r.ipv4_dns2.as_ref()])).unwrap_or_default(),
        });
    let ra = b.v6.as_ref().and_then(|r| {
        let ip: Ipv6Addr = r.ipv6_addr.as_deref()?.parse().ok()?;
        Some(lan_ra::Announcement {
            prefix: mask_ipv6_prefix(ip, 64),
            rdnss: [&r.ipv6_dns1, &r.ipv6_dns2].into_iter().flatten().filter_map(|d| d.parse().ok()).collect(),
            mtu: r.mtu.filter(|m| (1280..=1500).contains(m)).unwrap_or(1428),
        })
    });
    (dhcp, ra)
}

fn program_slice_bearer_routes_blocking(
    s: &PdnSliceConfig,
    vlan_iface: &str,
    rmnet_iface: &str,
    route_table: u32,
    v4_rt: Option<&WdsRuntimeSettings>,
    v6_rt: Option<&WdsRuntimeSettings>,
) -> Result<(Option<String>, Option<String>), String> {
    let links = netlink::list_links()?;
    let vlan_link = links
        .iter()
        .find(|l| l.name == vlan_iface)
        .ok_or_else(|| format!("VLAN slice link {vlan_iface} missing in kernel netlink"))?;
    let rmnet_link = netlink::resolve_rmnet_link(&links, rmnet_iface, s.mux_id)
        .ok_or_else(|| format!("rmnet link {rmnet_iface} (mux={}) missing in kernel netlink", s.mux_id))?;

    netlink::set_link_up(&rmnet_link.name, rmnet_link.ifindex, true)?;
    let mtu4 = v4_rt.and_then(|r| r.mtu).filter(|m| (1280..=1500).contains(m));
    let mtu6 = v6_rt.and_then(|r| r.mtu).filter(|m| (1280..=1500).contains(m));
    let link_mtu = resolve_dual_stack_link_mtu(mtu4, mtu6);
    netlink::set_link_mtu(&rmnet_link.name, rmnet_link.ifindex, link_mtu)?;

    // Flush any stale routes in this slice's dedicated table (`260..=263`) before populating.
    let _ = netlink::flush_table_routes(route_table);

    // 1. Connected LAN subnet route in table `260 + idx` when `subnet_cidr` is configured.
    if let Some(ref cidr) = s.subnet_cidr
        && !cidr.trim().is_empty()
        && let Some((ip, plen)) = parse_v4_cidr(cidr)
    {
        let net = mask_ipv4_network(ip, plen);
        netlink::replace_static_route_v4(
            net,
            plen,
            None,
            Some(vlan_link.ifindex),
            route_table,
            None,
        )?;
    }

    // 2. IPv4 bearer address + default route (+ IPPT `/32` host route & proxy-ARP when `ippt`).
    let mut ipv4_out = None;
    if let Some(rt4) = v4_rt
        && let Some(ip_s) = rt4.ipv4_addr.as_deref()
        && let Ok(v4_ip) = ip_s.parse::<Ipv4Addr>()
    {
        let plen = rt4.ipv4_prefix_len.unwrap_or(32);
        ipv4_out = Some(format!("{v4_ip}/{plen}"));
        netlink::flush_iface_addrs(&rmnet_link.name, rmnet_link.ifindex, Some(libc::AF_INET as u8))?;
        if s.forwarding_mode == "ippt" {
            netlink::replace_default_route_v4(
                &rmnet_link.name,
                rmnet_link.ifindex,
                None,
                route_table,
                None,
                mtu4,
            )?;
            netlink::replace_host_route_v4_in_table(vlan_iface, v4_ip, route_table)?;
            route_passthrough_address(vlan_iface, vlan_link.ifindex, Some(v4_ip))?;
            netlink::set_proxy_arp(vlan_iface, true)?;
            if let Some(ref mac_raw) = s.ippt_mac
                && let Some(mac) = parse_mac_bytes(mac_raw)
            {
                let _ = netlink::replace_neigh_v4(vlan_iface, vlan_link.ifindex, v4_ip, mac);
            }
        } else {
            let _ = netlink::set_proxy_arp(vlan_iface, false);
            netlink::replace_addr(&rmnet_link.name, rmnet_link.ifindex, IpAddr::V4(v4_ip), plen)?;
            let v4_gw = rt4
                .ipv4_gateway
                .as_deref()
                .and_then(|g| g.parse::<Ipv4Addr>().ok());
            if let Err(gw_err) = netlink::replace_default_route_v4(
                &rmnet_link.name,
                rmnet_link.ifindex,
                v4_gw,
                route_table,
                None,
                mtu4,
            ) {
                if v4_gw.is_some() {
                    netlink::replace_default_route_v4(
                        &rmnet_link.name,
                        rmnet_link.ifindex,
                        None,
                        route_table,
                        None,
                        mtu4,
                    )?;
                } else {
                    return Err(gw_err);
                }
            }
        }
    }

    // 3. IPv6 bearer address + default route in table `260 + idx`.
    let mut ipv6_out = None;
    if let Some(rt6) = v6_rt
        && let Some(ip_s) = rt6.ipv6_addr.as_deref()
        && let Ok(v6_ip) = ip_s.parse::<Ipv6Addr>()
    {
        let plen = rt6.ipv6_prefix_len.unwrap_or(64);
        ipv6_out = Some(format!("{v6_ip}/{plen}"));
        netlink::flush_iface_addrs(&rmnet_link.name, rmnet_link.ifindex, Some(libc::AF_INET6 as u8))?;
        netlink::replace_addr(&rmnet_link.name, rmnet_link.ifindex, IpAddr::V6(v6_ip), plen)?;
        let v6_gw = rt6
            .ipv6_gateway
            .as_deref()
            .and_then(|g| g.parse::<Ipv6Addr>().ok());
        if let Some(gw) = v6_gw {
            if netlink::replace_static_route_v6(
                Ipv6Addr::UNSPECIFIED,
                0,
                Some(gw),
                Some(rmnet_link.ifindex),
                route_table,
                None,
            )
            .is_err()
            {
                netlink::replace_default_route_v6(
                    &rmnet_link.name,
                    rmnet_link.ifindex,
                    route_table,
                    None,
                    mtu6,
                )?;
            }
        } else {
            netlink::replace_default_route_v6(
                &rmnet_link.name,
                rmnet_link.ifindex,
                route_table,
                None,
                mtu6,
            )?;
        }
    }

    Ok((ipv4_out, ipv6_out))
}

fn vlan_exists(a: &AppliedSlice) -> bool {
    Path::new(&crate::paths::p(&format!("/sys/class/net/{}", a.vlan_iface))).exists()
}

/// A slice that runs as it should, with its status from when it was set up.
async fn running_status(a: &AppliedSlice) -> Option<PdnSliceRuntime> {
    let same = applied_slot().lock().unwrap_or_else(|e| e.into_inner()).contains(a);
    if !same || !vlan_exists(a) {
        return None;
    }
    let status = {
        let g = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
        g.iter().find(|r| r.id == a.cfg.id && r.active).cloned()
    }?;
    let session = sessions_slot().lock().unwrap_or_else(|e| e.into_inner()).get(&a.cfg.id).cloned()?;
    session.is_up().await.then_some(status)
}

/// Set up one slice: VLAN and rules, carrier session, routes, addresses for its devices.
async fn bring_up(a: &AppliedSlice, ep_type: u32, ep_iface_id: u32) -> (bool, PdnSliceRuntime) {
    let links = a.clone();
    let linked = tokio::task::spawn_blocking(move || setup_slice_links_blocking(&links))
        .await
        .unwrap_or_else(|e| Err(format!("setup_slice_links task panicked: {e}")));
    if let Err(e) = linked {
        return (false, a.status("error", false, Some(e)));
    }
    let bearer = match ensure_slice_wds_bearer(&a.cfg, ep_type, ep_iface_id).await {
        Ok(b) => b,
        Err((state, msg)) => {
            // No route out while there is no session.
            let table = a.route_table;
            let _ = tokio::task::spawn_blocking(move || netlink::flush_table_routes(table)).await;
            // Devices keep the address they have; it works again once the session is back.
            slice_lan::serve_if_new(&a.cfg.id, &a.vlan_iface, lan_side(&a.cfg, &Bearer::default()).0);
            return (true, a.status(state, true, Some(msg)));
        }
    };
    let (dhcp, ra) = lan_side(&a.cfg, &bearer);
    let missing = bearer.missing.clone();
    let c = a.clone();
    let routed = tokio::task::spawn_blocking(move || {
        program_slice_bearer_routes_blocking(
            &c.cfg,
            &c.vlan_iface,
            &c.rmnet_iface,
            c.route_table,
            bearer.v4.as_ref(),
            bearer.v6.as_ref(),
        )
    })
    .await
    .unwrap_or_else(|e| Err(format!("program_slice_bearer_routes task panicked: {e}")));
    let status = match routed {
        Ok((None, None)) => a.status("error", true, Some("The carrier's answer held no address".into())),
        Ok((ipv4, ipv6)) => {
            slice_lan::serve(&a.cfg.id, &a.vlan_iface, dhcp, ra);
            PdnSliceRuntime { ipv4, ipv6, active: true, ..a.status("connected", true, missing) }
        }
        Err(e) => a.status("error", true, Some(e)),
    };
    (true, status)
}

async fn reconcile_slices_locked(cfg: &PdnSlicesConfig) -> Result<Vec<PdnSliceRuntime>, String> {
    validate_slices_config(cfg)?;
    let main = crate::dataplane::load_config();
    let wanted: Vec<(AppliedSlice, Option<String>)> = cfg
        .slices
        .iter()
        .enumerate()
        .map(|(idx, s)| (AppliedSlice::wanted(idx, s), clash_with_main(s, main.mux_id, &main.iface)))
        .collect();
    let keep = |a: &AppliedSlice| wanted.iter().any(|(w, clash)| w == a && w.cfg.enabled && clash.is_none());

    // 1. Take down what was removed, switched off or changed.
    let stale: Vec<AppliedSlice> = {
        let mut prev = applied_slot().lock().unwrap_or_else(|e| e.into_inner());
        let (kept, stale) = std::mem::take(&mut *prev).into_iter().partition(|a| keep(a));
        *prev = kept;
        stale
    };
    for old in &stale {
        slice_lan::stop(&old.cfg.id).await;
        stop_slice_wds_session(&old.cfg.id).await;
    }
    if !stale.is_empty() {
        let _ = tokio::task::spawn_blocking(move || stale.iter().for_each(teardown_applied_slice_netlink)).await;
    }

    // 2. Set up the rest.
    let mut statuses = Vec::with_capacity(wanted.len());
    for (a, clash) in &wanted {
        let status = if !a.cfg.enabled {
            a.status("disabled", false, None)
        } else if let Some(e) = clash {
            a.status("error", false, Some(e.clone()))
        } else if let Some(running) = running_status(a).await {
            running
        } else {
            let (linked, status) = bring_up(a, main.ep_type, main.ep_iface_id).await;
            let mut applied = applied_slot().lock().unwrap_or_else(|e| e.into_inner());
            if linked && !applied.contains(a) {
                applied.push(a.clone());
            }
            status
        };
        statuses.push(status);
    }
    runtime_slot().lock().unwrap_or_else(|e| e.into_inner()).clone_from(&statuses);
    Ok(with_live_figures(statuses))
}

/// Reconcile Multi-PDN VLAN links, FIB policy rules, secondary QMI WDS bearers,
/// and dedicated per-slice routing tables (`260..=263`) against `cfg`. Slices that run are not
/// touched.
#[allow(dead_code)]
pub async fn reconcile_slices(cfg: &PdnSlicesConfig) -> Result<Vec<PdnSliceRuntime>, String> {
    validate_slices_config(cfg)?;
    let _one = RECONCILE.lock().await;
    reconcile_slices_locked(cfg).await
}

/// Reconcile slices from `/etc/cellcore/slices.json` on startup or CLI invocation.
pub async fn reconcile_from_disk() -> Result<Vec<PdnSliceRuntime>, String> {
    let _one = RECONCILE.lock().await;
    if slices_firewall_pending() {
        return Err("slices firewall apply is pending (/etc/cellcore/slices-firewall.pending); refusing to apply slices".into());
    }
    let cfg = load_slices_config_checked()?;
    reconcile_slices_locked(&cfg).await
}

const CHECK_EVERY: Duration = Duration::from_secs(30);

/// A carrier that refuses is asked less and less often.
fn next_check(failures: u32) -> Duration {
    CHECK_EVERY * 2u32.saturating_pow(failures.saturating_sub(1)).min(10)
}

/// Look after the slices for as long as the daemon runs. Without any, this only waits.
pub async fn keep_running(state: crate::state::AppState) {
    let mut failures = 0;
    loop {
        if slices_firewall_pending() {
            let _ = tokio::time::timeout(next_check(failures + 1), CHANGED.notified()).await;
            continue;
        }
        let cfg = match load_slices_config_checked() {
            Ok(c) => c,
            Err(e) => {
                state.push_daemon_log(format!("multipdn: {e}; keeping existing slice state"));
                let _ = tokio::time::timeout(next_check(failures + 1), CHANGED.notified()).await;
                continue;
            }
        };
        let on: Vec<AppliedSlice> =
            cfg.slices.iter().enumerate().filter(|(_, s)| s.enabled).map(|(i, s)| AppliedSlice::wanted(i, s)).collect();
        if on.is_empty() {
            failures = 0;
            CHANGED.notified().await;
            continue;
        }
        let mut down = Vec::new();
        for a in &on {
            if running_status(a).await.is_none() {
                down.push(a.cfg.id.clone());
            }
        }
        if down.is_empty() {
            failures = 0;
        } else {
            let now = {
                let _one = RECONCILE.lock().await;
                if slices_firewall_pending() {
                    Vec::new()
                } else {
                    match load_slices_config_checked() {
                        Ok(fresh) => reconcile_slices_locked(&fresh).await.unwrap_or_default(),
                        Err(_) => Vec::new(),
                    }
                }
            };
            let back: Vec<&str> =
                now.iter().filter(|r| r.active && down.contains(&r.id)).map(|r| r.id.as_str()).collect();
            if !back.is_empty() {
                state.push_daemon_log(format!("VLAN slices connected: {}", back.join(", ")));
            }
            failures = if back.len() == down.len() { 0 } else { failures + 1 };
        }
        let _ = tokio::time::timeout(next_check(failures), CHANGED.notified()).await;
    }
}

fn with_live_figures(mut list: Vec<PdnSliceRuntime>) -> Vec<PdnSliceRuntime> {
    for r in list.iter_mut().filter(|r| r.enabled && r.vlan_up) {
        let count = |dir: &str| {
            fs::read_to_string(crate::paths::p(&format!("/sys/class/net/{}/statistics/{dir}_bytes", r.rmnet_iface)))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        (r.rx_bytes, r.tx_bytes) = (count("rx"), count("tx"));
        let (devices, dhcp_error) = slice_lan::devices(&r.id);
        r.devices = devices;
        if r.last_error.is_none() {
            r.last_error = dhcp_error.map(|e| format!("Devices get no address: {e}"));
        }
    }
    list
}

pub fn current_runtime() -> Vec<PdnSliceRuntime> {
    with_live_figures(runtime_slot().lock().unwrap_or_else(|e| e.into_inner()).clone())
}

/// Save new slices and put them in place, together with the firewall rules they need.
/// Enforces `admin save -> firewall -> reconcile` under `RECONCILE`, writing
/// `/etc/cellcore/slices-firewall.pending` before saving changed slices and clearing
/// it only after firewall apply succeeds.
pub async fn store_and_apply(cfg: &PdnSlicesConfig) -> Result<Vec<PdnSliceRuntime>, String> {
    validate_slices_config(cfg)?;
    let _one = RECONCILE.lock().await;
    let before = configured_links();
    let changed_links = links_of(cfg) != before;
    let need_fw = changed_links || slices_firewall_pending();
    if changed_links {
        let pending_path = crate::paths::p(SLICES_FIREWALL_PENDING_PATH);
        atomic_write(Path::new(&pending_path), b"1\n", 0o600)?;
    }
    save_slices_config(cfg)?;
    if need_fw {
        super::firewall_nft::reapply_live_firewall()
            .await
            .map_err(|e| format!("saved, but the firewall refused: {e}"))?;
        let pending_path = crate::paths::p(SLICES_FIREWALL_PENDING_PATH);
        match fs::remove_file(&pending_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("clear slices firewall pending marker: {e}")),
        }
    }
    reconcile_slices_locked(cfg).await
}

/// CLI / diagnostics status summary.
pub async fn list_slices_status() -> serde_json::Value {
    let cfg = load_slices_config();
    serde_json::json!({
        "config": cfg,
        "runtime": current_runtime(),
    })
}

// ── HTTP routes (`/api/v1/dataplane/slices*`) ────────────────────────────────

pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/dataplane/slices", get(get_slices).put(put_slices))
        .route(
            "/api/v1/dataplane/slices/{id}",
            post(upsert_slice).delete(delete_slice),
        )
}

pub async fn get_slices() -> Response {
    ok(serde_json::json!({
        "status": "ok",
        "config": load_slices_config(),
        "runtime": current_runtime(),
        "mainMuxId": crate::dataplane::load_config().mux_id,
    }))
}

pub async fn put_slices(
    State(ctx): State<HttpCtx>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let Some(obj) = body.as_object() else {
        return bad("slices config must be a JSON object");
    };
    if let Some(arr) = obj.get("slices") {
        let Some(items) = arr.as_array() else {
            return bad("`slices` must be an array");
        };
        if !items.iter().all(|v| v.is_object()) {
            return bad("each slice entry must be a JSON object");
        }
    }
    let cfg: PdnSlicesConfig = match crate::admin::whole_config::<PdnSlicesConfig, _>(&body, &[]) {
        Ok(c) => c,
        Err(e) => return bad(e),
    };
    if let Err(e) = validate_slices_config(&cfg).and_then(|()| validate_for_this_gateway(&cfg)) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let runtime = match store_and_apply(&cfg).await {
        Ok(rt) => rt,
        Err(e) => return server(e),
    };
    audit(
        &ctx,
        format!("multipdn: reconciled {} slice(s)", cfg.slices.len()),
    );
    ok(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "runtime": runtime,
    }))
}

pub async fn upsert_slice(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !body.is_object() {
        return bad("slice payload must be a JSON object");
    }
    let mut slice: PdnSliceConfig = match serde_json::from_value(body) {
        Ok(s) => s,
        Err(e) => return bad(format!("invalid slice JSON: {e}")),
    };
    slice.id = id;
    if let Err(e) = validate_slice(&slice) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let mut cfg = match load_slices_config_checked() {
        Ok(c) => c,
        Err(e) => return server(e),
    };
    if let Some(slot) = cfg.slices.iter_mut().find(|s| s.id == slice.id) {
        *slot = slice.clone();
    } else {
        cfg.slices.push(slice.clone());
    }
    if let Err(e) = validate_slices_config(&cfg).and_then(|()| validate_for_this_gateway(&cfg)) {
        return bad(e);
    }
    let runtime = match store_and_apply(&cfg).await {
        Ok(rt) => rt,
        Err(e) => return server(e),
    };
    audit(
        &ctx,
        format!(
            "multipdn: upsert slice {} (vlan={}, mux={}, table={})",
            slice.id,
            slice.vlan_id,
            slice.mux_id,
            slice_route_table(
                cfg.slices
                    .iter()
                    .position(|s| s.id == slice.id)
                    .unwrap_or(0)
            )
        ),
    );
    ok(serde_json::json!({
        "status": "ok",
        "slice": slice,
        "runtime": runtime,
    }))
}

pub async fn delete_slice(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let _g = mutate_lock().await;
    let mut cfg = match load_slices_config_checked() {
        Ok(c) => c,
        Err(e) => return server(e),
    };
    let before = cfg.slices.len();
    cfg.slices.retain(|s| s.id != id);
    if cfg.slices.len() == before {
        return bad(format!("unknown slice {id:?}"));
    }
    let runtime = match store_and_apply(&cfg).await {
        Ok(rt) => rt,
        Err(e) => return server(e),
    };
    audit(&ctx, format!("multipdn: deleted slice {id}"));
    ok(serde_json::json!({
        "status": "ok",
        "deleted": id,
        "runtime": runtime,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_slice(id: &str, mux_id: u8, vlan_id: u16) -> PdnSliceConfig {
        PdnSliceConfig {
            id: id.into(),
            name: format!("Slice {id}"),
            enabled: true,
            profile_index: mux_id,
            ip_family: "ipv4v6".into(),
            mux_id,
            vlan_id,
            parent_iface: "eth0".into(),
            forwarding_mode: "nat".into(),
            ippt_mac: None,
            subnet_cidr: Some("10.200.10.1/24".into()),
        }
    }

    #[test]
    fn default_is_empty_and_validates_bounds_uniqueness_and_tables() {
        let def = PdnSlicesConfig::default();
        assert!(def.slices.is_empty());
        assert!(validate_slices_config(&def).is_ok());

        // Valid 4 slices (max)
        let cfg = PdnSlicesConfig {
            slices: vec![
                sample_slice("iot", 2, 100),
                sample_slice("work", 3, 200),
                sample_slice("guest", 4, 300),
                sample_slice("voip", 5, 400),
            ],
        };
        let same_addresses = validate_slices_config(&cfg).unwrap_err();
        assert!(same_addresses.contains("iot and work use the same addresses"), "{same_addresses}");
        let mut cfg = cfg;
        for (i, s) in cfg.slices.iter_mut().enumerate() {
            s.subnet_cidr = Some(format!("10.200.{}.1/24", 10 + i));
        }
        assert!(validate_slices_config(&cfg).is_ok());
        assert_eq!(slice_route_table(0), 260);
        assert_eq!(slice_route_table(3), 263);
        assert_eq!(slice_rule_priority(0), 2600);
        assert_eq!(slice_vlan_iface("eth0", 100), "eth0.100");
        assert_eq!(slice_vlan_iface("br-lan", 4094), "br-lan.4094");
        assert_eq!(slice_rmnet_iface(2), "rmnet_data1");

        // 5th slice rejected
        let mut too_many = cfg.clone();
        too_many.slices.push(PdnSliceConfig { subnet_cidr: None, ..sample_slice("extra", 6, 500) });
        assert!(validate_slices_config(&too_many).unwrap_err().contains("at most"));

        // The main connection keeps its channel, whichever that is.
        assert!(clash_with_main(&cfg.slices[0], 2, "rmnet_data1").is_some());
        assert!(clash_with_main(&cfg.slices[0], 1, "rmnet_data1").is_some());
        assert!(clash_with_main(&cfg.slices[0], 1, "rmnet_data0").is_none());

        // Duplicate VLAN rejected
        let dup_vlan = PdnSlicesConfig {
            slices: vec![sample_slice("a", 2, 100), sample_slice("b", 3, 100)],
        };
        assert!(validate_slices_config(&dup_vlan).is_err());

        // Duplicate mux_id rejected
        let dup_mux = PdnSlicesConfig {
            slices: vec![sample_slice("a", 2, 100), sample_slice("b", 2, 200)],
        };
        assert!(validate_slices_config(&dup_mux).is_err());

        // Out-of-range mux_id (1 reserved for primary WAN, 9 > max 8)
        assert!(validate_slice(&sample_slice("badmux1", 1, 100)).is_err());
        assert!(validate_slice(&sample_slice("badmux9", 9, 100)).is_err());

        // Out-of-range vlan_id (1, 4095)
        assert!(validate_slice(&sample_slice("badvid1", 2, 1)).is_err());
        assert!(validate_slice(&sample_slice("badvid2", 2, 4095)).is_err());

        // Invalid parent_iface
        let mut bad_parent = sample_slice("badpar", 2, 100);
        bad_parent.parent_iface = "rmnet_data0".into();
        assert!(validate_slice(&bad_parent).is_err());

        // Invalid slug
        assert!(validate_slice(&sample_slice("UPPER_BAD", 2, 100)).is_err());
    }

    #[test]
    fn devices_on_a_slice_get_what_its_own_session_brought() {
        let mut s = sample_slice("iot", 3, 300);
        let b = Bearer {
            v4: Some(WdsRuntimeSettings {
                ipv4_addr: Some("100.64.1.9".into()),
                ipv4_dns1: Some("10.177.0.34".into()),
                ..Default::default()
            }),
            v6: Some(WdsRuntimeSettings {
                ipv6_addr: Some("2607:fb90:1:2:3:4:5:6".into()),
                ipv6_dns1: Some("fd00:976a::9".into()),
                mtu: Some(1428),
                ..Default::default()
            }),
            missing: None,
        };
        let (dhcp, ra) = lan_side(&s, &b);
        let dhcp = dhcp.unwrap();
        assert_eq!((dhcp.ip.to_string().as_str(), dhcp.prefix, &dhcp.passthrough), ("10.200.10.1", 24, &None));
        assert_eq!(dhcp.dns, vec![Ipv4Addr::new(10, 177, 0, 34)]);
        let ra = ra.unwrap();
        assert_eq!((ra.prefix.to_string().as_str(), ra.rdnss.len(), ra.mtu), ("2607:fb90:1:2::", 1, 1428));

        // No subnet: nothing to hand out. Passthrough: the carrier's address, to one device.
        s.subnet_cidr = None;
        assert!(lan_side(&s, &b).0.is_none());
        s.forwarding_mode = "ippt".into();
        s.ippt_mac = Some(" ".into());
        let dhcp = lan_side(&s, &b).0.unwrap();
        assert_eq!((dhcp.ip.to_string().as_str(), dhcp.prefix, dhcp.passthrough), ("169.254.101.44", 32, Some(None)));
        assert_eq!(dhcp.carrier_ip, Some(Ipv4Addr::new(100, 64, 1, 9)));
        s.ip_family = "ipv6".into();
        assert!(lan_side(&s, &b).0.is_none());
    }

    #[test]
    fn a_refused_slice_is_asked_less_and_less_often() {
        let secs: Vec<u64> = (0..8).map(|n| next_check(n).as_secs()).collect();
        assert_eq!(secs, [30, 30, 60, 120, 240, 300, 300, 300]);
        assert_eq!(next_check(u32::MAX).as_secs(), 300);
    }

    #[test]
    fn classifies_qmi_bearer_errors_and_masks_slice_subnets_honestly() {
        assert_eq!(
            classify_qmi_bearer_error(&QmiError::ServiceUnavailable(SVC_WDS)).0,
            "no_sim_or_rf"
        );
        assert_eq!(classify_qmi_bearer_error(&QmiError::Timeout).0, "no_sim_or_rf");
        assert_eq!(
            classify_qmi_bearer_error(&QmiError::Protocol { code: 0x000e }).0,
            "no_sim_or_rf"
        );
        assert_eq!(
            classify_qmi_bearer_error(&QmiError::Protocol { code: 0x0034 }).0,
            "no_sim_or_rf"
        );
        assert_eq!(
            classify_qmi_bearer_error(&QmiError::Io(
                "WDS start failed: qmi=0xe call_end_reason=1018".into()
            ))
            .0,
            "no_sim_or_rf"
        );
        let no = "Refused by the network: the plan does not include this APN (cause 33)";
        assert_eq!(classify_qmi_bearer_error(&QmiError::Io(no.into())), ("refused", no.to_string()));
        assert_eq!(
            classify_qmi_bearer_error(&QmiError::Malformed("bad tlv".into())).0,
            "error"
        );

        assert_eq!(
            mask_ipv4_network(Ipv4Addr::new(10, 200, 10, 1), 24),
            Ipv4Addr::new(10, 200, 10, 0)
        );
        assert_eq!(
            mask_ipv4_network(Ipv4Addr::new(192, 168, 55, 129), 25),
            Ipv4Addr::new(192, 168, 55, 128)
        );
        assert_eq!(
            parse_mac_bytes("aa:bb:cc:dd:ee:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(parse_mac_bytes("not-a-mac"), None);

        // Honest runtime: VLAN UP without a connected bearer MUST report active=false.
        let rt = PdnSliceRuntime {
            id: "iot".into(),
            enabled: true,
            vlan_iface: "eth0.100".into(),
            rmnet_iface: "rmnet_data1".into(),
            route_table: 260,
            rule_priority: 2600,
            vlan_up: true,
            bearer_state: "no_sim_or_rf".into(),
            ipv4: None,
            ipv6: None,
            active: false,
            last_error: Some("QMI error code 14".into()),
            updated_at_ms: 1,
            rx_bytes: None,
            tx_bytes: None,
            devices: Vec::new(),
        };
        let json = serde_json::to_value(&rt).unwrap();
        assert_eq!(json["vlanUp"], true);
        assert_eq!(json["bearerState"], "no_sim_or_rf");
        assert_eq!(json["active"], false);
    }
}
