//! Multi-PDN 5G SA `802.1Q` VLAN Slicing (`rmnet_data*` + pure-Rust `AF_NETLINK` VLAN & FIB rules).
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
use tokio::sync::mpsc;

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
        wds::{self, StartParams, WdsRuntimeSettings},
    },
    state::{atomic_write, mono_ms},
};

use super::resolve_dual_stack_link_mtu;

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
    /// QMAPv5 mux ID (`2..=8`; mux 1 is reserved for primary WAN).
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
    /// `"connected" | "connecting" | "no_sim_or_rf" | "disabled" | "error"`
    pub bearer_state: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub active: bool,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedSlice {
    id: String,
    vlan_iface: String,
    rmnet_iface: String,
    mux_id: u8,
    profile_index: u8,
    ip_family: String,
    route_table: u32,
    rule_priority: u32,
    v4_rule: bool,
    v6_rule: bool,
}

struct SliceWdsSession {
    mux_id: u8,
    profile_index: u8,
    ip_family: String,
    v4_client: Option<Arc<QrtrServiceClient>>,
    v4_handle: Option<u32>,
    v6_client: Option<Arc<QrtrServiceClient>>,
    v6_handle: Option<u32>,
}

static APPLIED_SLICES: OnceLock<Mutex<Vec<AppliedSlice>>> = OnceLock::new();
static RUNTIME_STATUS: OnceLock<Mutex<Vec<PdnSliceRuntime>>> = OnceLock::new();
static SLICE_SESSIONS: OnceLock<Mutex<HashMap<String, SliceWdsSession>>> = OnceLock::new();

fn applied_slot() -> &'static Mutex<Vec<AppliedSlice>> {
    APPLIED_SLICES.get_or_init(|| Mutex::new(Vec::new()))
}

fn runtime_slot() -> &'static Mutex<Vec<PdnSliceRuntime>> {
    RUNTIME_STATUS.get_or_init(|| Mutex::new(Vec::new()))
}

fn sessions_slot() -> &'static Mutex<HashMap<String, SliceWdsSession>> {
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

pub fn load_slices_config() -> PdnSlicesConfig {
    let path = crate::paths::p(SLICES_CONFIG_PATH);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<PdnSlicesConfig>(&raw).ok())
        .unwrap_or_default()
}

pub fn save_slices_config(cfg: &PdnSlicesConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("serialize slices.json: {e}"))?;
    let path = crate::paths::p(SLICES_CONFIG_PATH);
    atomic_write(Path::new(&path), &bytes, 0o600)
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
            "slice {}: muxId {} out of range (expected 2..=8; mux 1 is primary WAN)",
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
    Ok(())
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

fn parse_mac_bytes(raw: &str) -> Option<[u8; 6]> {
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

async fn stop_wds_session_handles(session: SliceWdsSession) {
    if let (Some(cli), Some(hdl)) = (session.v4_client, session.v4_handle)
        && cli.is_alive()
    {
        let _ = tokio::time::timeout(
            SLICE_WDS_STOP_TIMEOUT,
            wds::stop_network_interface(cli.as_ref(), hdl),
        )
        .await;
    }
    if let (Some(cli), Some(hdl)) = (session.v6_client, session.v6_handle)
        && cli.is_alive()
    {
        let _ = tokio::time::timeout(
            SLICE_WDS_STOP_TIMEOUT,
            wds::stop_network_interface(cli.as_ref(), hdl),
        )
        .await;
    }
}

async fn stop_slice_wds_session(id: &str) {
    let removed = sessions_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(id);
    if let Some(sess) = removed {
        stop_wds_session_handles(sess).await;
    }
}

fn teardown_applied_slice_netlink(a: &AppliedSlice) {
    let _ = netlink::flush_table_routes(a.route_table);
    if a.v4_rule {
        let _ = netlink::del_iif_rule(
            libc::AF_INET as u8,
            &a.vlan_iface,
            a.route_table,
            a.rule_priority,
        );
    }
    if a.v6_rule {
        let _ = netlink::del_iif_rule(
            libc::AF_INET6 as u8,
            &a.vlan_iface,
            a.route_table,
            a.rule_priority,
        );
    }
    let _ = netlink::delete_link_by_name(&a.vlan_iface);
    if let Ok(links) = netlink::list_links()
        && let Some(rl) = netlink::resolve_rmnet_link(&links, &a.rmnet_iface, a.mux_id)
    {
        let _ = netlink::flush_iface_addrs(&rl.name, rl.ifindex, None);
    }
}

fn setup_slice_links_blocking(
    s: &PdnSliceConfig,
    vlan_iface: &str,
    rmnet_iface: &str,
    route_table: u32,
    rule_priority: u32,
) -> Result<AppliedSlice, String> {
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

    if s.forwarding_mode == "nat"
        && let Some(ref cidr) = s.subnet_cidr
        && !cidr.trim().is_empty()
        && let Some((ip, plen)) = parse_v4_cidr(cidr)
    {
        netlink::replace_virtual_addr(vlan_iface, vlan_link.ifindex, IpAddr::V4(ip), plen)?;
    }

    let v4_rule = matches!(s.ip_family.as_str(), "ipv4" | "ipv4v6");
    let v6_rule = matches!(s.ip_family.as_str(), "ipv6" | "ipv4v6");
    if v4_rule {
        netlink::add_iif_rule(libc::AF_INET as u8, vlan_iface, route_table, rule_priority)?;
    }
    if v6_rule {
        netlink::add_iif_rule(libc::AF_INET6 as u8, vlan_iface, route_table, rule_priority)?;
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

    Ok(AppliedSlice {
        id: s.id.clone(),
        vlan_iface: vlan_iface.to_string(),
        rmnet_iface: rmnet_iface.to_string(),
        mux_id: s.mux_id,
        profile_index: s.profile_index,
        ip_family: s.ip_family.clone(),
        route_table,
        rule_priority,
        v4_rule,
        v6_rule,
    })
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

async fn ensure_slice_wds_bearer(
    s: &PdnSliceConfig,
    ep_type: u32,
    ep_iface_id: u32,
) -> Result<(Option<WdsRuntimeSettings>, Option<WdsRuntimeSettings>), (&'static str, String)> {
    let wants_v4 = matches!(s.ip_family.as_str(), "ipv4" | "ipv4v6");
    let wants_v6 = matches!(s.ip_family.as_str(), "ipv6" | "ipv4v6");

    // Reuse an already-connected live session for this slice if parameters match.
    let existing = {
        let g = sessions_slot().lock().unwrap_or_else(|e| e.into_inner());
        match g.get(&s.id) {
            Some(sess)
                if sess.mux_id == s.mux_id
                    && sess.profile_index == s.profile_index
                    && sess.ip_family == s.ip_family =>
            {
                let v4_ok = !wants_v4
                    || sess.v4_client.as_ref().is_some_and(|c| c.is_alive())
                        && sess.v4_handle.is_some();
                let v6_ok = !wants_v6
                    || sess.v6_client.as_ref().is_some_and(|c| c.is_alive())
                        && sess.v6_handle.is_some();
                if v4_ok && v6_ok {
                    Some((sess.v4_client.clone(), sess.v6_client.clone()))
                } else {
                    None
                }
            }
            _ => None,
        }
    };

    if let Some((v4_cli, v6_cli)) = existing {
        let v4_rt = match v4_cli {
            Some(ref c) => wds::get_runtime_settings(c.as_ref()).await.ok(),
            None => None,
        };
        let v6_rt = match v6_cli {
            Some(ref c) => wds::get_runtime_settings(c.as_ref()).await.ok(),
            None => None,
        };
        if v4_rt.is_some() || v6_rt.is_some() {
            return Ok((v4_rt, v6_rt));
        }
        // Session went stale; tear it down before bringing up a fresh one.
        stop_slice_wds_session(&s.id).await;
    } else {
        stop_slice_wds_session(&s.id).await;
    }

    let bus = qrtr::shared_bus().map_err(|e| classify_qmi_bearer_error(&e))?;

    type WdsStartResult = Result<(Arc<QrtrServiceClient>, u32, WdsRuntimeSettings), QmiError>;
    let mut v4_res: Option<WdsStartResult> = None;
    let mut v6_res: Option<WdsStartResult> = None;

    if wants_v4 {
        v4_res = Some(
            start_slice_wds_family(&bus, ep_type, ep_iface_id, s.mux_id, s.profile_index, 4).await,
        );
    }
    if wants_v6 {
        v6_res = Some(
            start_slice_wds_family(&bus, ep_type, ep_iface_id, s.mux_id, s.profile_index, 6).await,
        );
    }

    let mut sess = SliceWdsSession {
        mux_id: s.mux_id,
        profile_index: s.profile_index,
        ip_family: s.ip_family.clone(),
        v4_client: None,
        v4_handle: None,
        v6_client: None,
        v6_handle: None,
    };
    let mut v4_rt = None;
    let mut v6_rt = None;
    let mut first_err: Option<QmiError> = None;

    if let Some(r) = v4_res {
        match r {
            Ok((cli, hdl, rt)) => {
                sess.v4_client = Some(cli);
                sess.v4_handle = Some(hdl);
                v4_rt = Some(rt);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if let Some(r) = v6_res {
        match r {
            Ok((cli, hdl, rt)) => {
                sess.v6_client = Some(cli);
                sess.v6_handle = Some(hdl);
                v6_rt = Some(rt);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    if v4_rt.is_some() || v6_rt.is_some() {
        sessions_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(s.id.clone(), sess);
        Ok((v4_rt, v6_rt))
    } else {
        let err = first_err.unwrap_or_else(|| QmiError::Io("WDS bearer failed to connect".into()));
        Err(classify_qmi_bearer_error(&err))
    }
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

/// Reconcile Multi-PDN VLAN links, FIB policy rules, secondary QMI WDS bearers,
/// and dedicated per-slice routing tables (`260..=263`) against `cfg`.
pub async fn reconcile_slices(cfg: &PdnSlicesConfig) -> Result<Vec<PdnSliceRuntime>, String> {
    validate_slices_config(cfg)?;
    let desired: Vec<AppliedSlice> = cfg
        .slices
        .iter()
        .enumerate()
        .filter(|(_, s)| s.enabled)
        .map(|(idx, s)| AppliedSlice {
            id: s.id.clone(),
            vlan_iface: slice_vlan_iface(&s.parent_iface, s.vlan_id),
            rmnet_iface: slice_rmnet_iface(s.mux_id),
            mux_id: s.mux_id,
            profile_index: s.profile_index,
            ip_family: s.ip_family.clone(),
            route_table: slice_route_table(idx),
            rule_priority: slice_rule_priority(idx),
            v4_rule: matches!(s.ip_family.as_str(), "ipv4" | "ipv4v6"),
            v6_rule: matches!(s.ip_family.as_str(), "ipv6" | "ipv4v6"),
        })
        .collect();

    // 1. Tear down any previously managed slices that were removed, disabled, or modified.
    let to_teardown: Vec<AppliedSlice> = {
        let mut prev = applied_slot().lock().unwrap_or_else(|e| e.into_inner());
        let mut stale = Vec::new();
        for old in prev.iter() {
            if !desired.iter().any(|d| d == old) {
                stale.push(old.clone());
            }
        }
        prev.retain(|old| desired.iter().any(|d| d == old));
        stale
    };
    for old in &to_teardown {
        stop_slice_wds_session(&old.id).await;
    }
    if !to_teardown.is_empty() {
        let stale_netlink = to_teardown;
        let _ = tokio::task::spawn_blocking(move || {
            for old in &stale_netlink {
                teardown_applied_slice_netlink(old);
            }
        })
        .await;
    }

    // Stop any orphaned WDS sessions whose slice ID is no longer enabled.
    let enabled_ids: HashSet<&str> = desired.iter().map(|d| d.id.as_str()).collect();
    let orphan_ids: Vec<String> = sessions_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .filter(|id| !enabled_ids.contains(id.as_str()))
        .cloned()
        .collect();
    for oid in orphan_ids {
        stop_slice_wds_session(&oid).await;
    }

    let dp_cfg = crate::dataplane::load_config();
    let mut statuses = Vec::with_capacity(cfg.slices.len());
    let mut new_applied = Vec::new();
    let now = mono_ms();

    // 2. Reconcile each slice: VLAN + iif rules + QMAP rmnet link -> QMI WDS -> table 260..263.
    for (idx, s) in cfg.slices.iter().enumerate() {
        let vlan_iface = slice_vlan_iface(&s.parent_iface, s.vlan_id);
        let rmnet_iface = slice_rmnet_iface(s.mux_id);
        let route_table = slice_route_table(idx);
        let rule_priority = slice_rule_priority(idx);

        if !s.enabled {
            statuses.push(PdnSliceRuntime {
                id: s.id.clone(),
                enabled: false,
                vlan_iface,
                rmnet_iface,
                route_table,
                rule_priority,
                vlan_up: false,
                bearer_state: "disabled".into(),
                ipv4: None,
                ipv6: None,
                active: false,
                last_error: None,
                updated_at_ms: now,
            });
            continue;
        }

        let s_clone = s.clone();
        let vlan_c = vlan_iface.clone();
        let rmnet_c = rmnet_iface.clone();
        let link_res = tokio::task::spawn_blocking(move || {
            setup_slice_links_blocking(&s_clone, &vlan_c, &rmnet_c, route_table, rule_priority)
        })
        .await
        .map_err(|e| format!("setup_slice_links task panicked: {e}"))?;

        let applied = match link_res {
            Ok(app) => app,
            Err(e) => {
                statuses.push(PdnSliceRuntime {
                    id: s.id.clone(),
                    enabled: true,
                    vlan_iface,
                    rmnet_iface,
                    route_table,
                    rule_priority,
                    vlan_up: false,
                    bearer_state: "error".into(),
                    ipv4: None,
                    ipv6: None,
                    active: false,
                    last_error: Some(e),
                    updated_at_ms: now,
                });
                continue;
            }
        };
        new_applied.push(applied);

        match ensure_slice_wds_bearer(s, dp_cfg.ep_type, dp_cfg.ep_iface_id).await {
            Ok((v4_rt, v6_rt)) => {
                let s_rt = s.clone();
                let vlan_rt = vlan_iface.clone();
                let rmnet_rt = rmnet_iface.clone();
                let route_res = tokio::task::spawn_blocking(move || {
                    program_slice_bearer_routes_blocking(
                        &s_rt,
                        &vlan_rt,
                        &rmnet_rt,
                        route_table,
                        v4_rt.as_ref(),
                        v6_rt.as_ref(),
                    )
                })
                .await
                .map_err(|e| format!("program_slice_bearer_routes task panicked: {e}"))?;

                match route_res {
                    Ok((ipv4, ipv6)) => {
                        let bearer_connected = ipv4.is_some() || ipv6.is_some();
                        statuses.push(PdnSliceRuntime {
                            id: s.id.clone(),
                            enabled: true,
                            vlan_iface,
                            rmnet_iface,
                            route_table,
                            rule_priority,
                            vlan_up: true,
                            bearer_state: if bearer_connected {
                                "connected".into()
                            } else {
                                "error".into()
                            },
                            ipv4,
                            ipv6,
                            active: bearer_connected,
                            last_error: if bearer_connected {
                                None
                            } else {
                                Some("WDS runtime settings returned no IPv4 or IPv6 address".into())
                            },
                            updated_at_ms: mono_ms(),
                        });
                    }
                    Err(e) => {
                        statuses.push(PdnSliceRuntime {
                            id: s.id.clone(),
                            enabled: true,
                            vlan_iface,
                            rmnet_iface,
                            route_table,
                            rule_priority,
                            vlan_up: true,
                            bearer_state: "error".into(),
                            ipv4: None,
                            ipv6: None,
                            active: false,
                            last_error: Some(e),
                            updated_at_ms: mono_ms(),
                        });
                    }
                }
            }
            Err((state_str, err_msg)) => {
                // Ensure no stale routes remain in table `260 + idx` when no WAN bearer is up.
                let _ = tokio::task::spawn_blocking(move || netlink::flush_table_routes(route_table)).await;
                statuses.push(PdnSliceRuntime {
                    id: s.id.clone(),
                    enabled: true,
                    vlan_iface,
                    rmnet_iface,
                    route_table,
                    rule_priority,
                    vlan_up: true,
                    bearer_state: state_str.into(),
                    ipv4: None,
                    ipv6: None,
                    active: false,
                    last_error: Some(err_msg),
                    updated_at_ms: mono_ms(),
                });
            }
        }
    }

    *applied_slot().lock().unwrap_or_else(|e| e.into_inner()) = new_applied;
    *runtime_slot().lock().unwrap_or_else(|e| e.into_inner()) = statuses.clone();
    Ok(statuses)
}

/// Reconcile slices from `/etc/cellcore/slices.json` on startup or CLI invocation.
pub async fn reconcile_from_disk() -> Result<Vec<PdnSliceRuntime>, String> {
    let cfg = load_slices_config();
    reconcile_slices(&cfg).await
}

pub fn current_runtime() -> Vec<PdnSliceRuntime> {
    runtime_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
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
    }))
}

pub async fn put_slices(
    State(ctx): State<HttpCtx>,
    Json(cfg): Json<PdnSlicesConfig>,
) -> Response {
    if let Err(e) = validate_slices_config(&cfg) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let runtime = match reconcile_slices(&cfg).await {
        Ok(rt) => rt,
        Err(e) => return server(e),
    };
    if let Err(e) = save_slices_config(&cfg) {
        return server(e);
    }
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
    Json(mut slice): Json<PdnSliceConfig>,
) -> Response {
    slice.id = id;
    if let Err(e) = validate_slice(&slice) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let mut cfg = load_slices_config();
    if let Some(slot) = cfg.slices.iter_mut().find(|s| s.id == slice.id) {
        *slot = slice.clone();
    } else {
        cfg.slices.push(slice.clone());
    }
    if let Err(e) = validate_slices_config(&cfg) {
        return bad(e);
    }
    let runtime = match reconcile_slices(&cfg).await {
        Ok(rt) => rt,
        Err(e) => return server(e),
    };
    if let Err(e) = save_slices_config(&cfg) {
        return server(e);
    }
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
    let mut cfg = load_slices_config();
    let before = cfg.slices.len();
    cfg.slices.retain(|s| s.id != id);
    if cfg.slices.len() == before {
        return bad(format!("unknown slice {id:?}"));
    }
    let runtime = match reconcile_slices(&cfg).await {
        Ok(rt) => rt,
        Err(e) => return server(e),
    };
    if let Err(e) = save_slices_config(&cfg) {
        return server(e);
    }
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
        assert!(validate_slices_config(&cfg).is_ok());
        assert_eq!(slice_route_table(0), 260);
        assert_eq!(slice_route_table(3), 263);
        assert_eq!(slice_rule_priority(0), 2600);
        assert_eq!(slice_vlan_iface("eth0", 100), "eth0.100");
        assert_eq!(slice_vlan_iface("br-lan", 4094), "br-lan.4094");
        assert_eq!(slice_rmnet_iface(2), "rmnet_data1");

        // 5th slice rejected
        let mut too_many = cfg.clone();
        too_many.slices.push(sample_slice("extra", 6, 500));
        assert!(validate_slices_config(&too_many).is_err());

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
        };
        let json = serde_json::to_value(&rt).unwrap();
        assert_eq!(json["vlanUp"], true);
        assert_eq!(json["bearerState"], "no_sim_or_rf");
        assert_eq!(json["active"], false);
    }
}
