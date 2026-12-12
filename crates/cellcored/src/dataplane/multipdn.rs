//! Multi-PDN 5G SA `802.1Q` VLAN Slicing (`rmnet_data*` + pure-Rust `AF_NETLINK` VLAN & FIB rules).
//!
//! Zero external binaries (`/sbin/ip`, `/sbin/vconfig`, `/sbin/uci` are never spawned).
//! Opt-in default `slices = []` guarantees zero changes on existing routers until an
//! operator explicitly configures a slice.

use std::{
    collections::HashSet,
    fs,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::{Mutex, OnceLock},
};

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    response::Response,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};

use crate::{
    admin::{
        audit, bad, mutate_lock, ok, server,
        validate::{is_ipv4_cidr, is_label, is_mac},
    },
    http::HttpCtx,
    netlink,
    state::{atomic_write, mono_ms},
};

pub const SLICES_CONFIG_PATH: &str = "/etc/cellcore/slices.json";
pub const MAX_PDN_SLICES: usize = 4;
pub const SLICE_TABLE_BASE: u32 = 260;
pub const SLICE_RULE_PRIORITY_BASE: u32 = 2600;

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
    pub active: bool,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedSlice {
    id: String,
    vlan_iface: String,
    route_table: u32,
    rule_priority: u32,
    v4_rule: bool,
    v6_rule: bool,
}

static APPLIED_SLICES: OnceLock<Mutex<Vec<AppliedSlice>>> = OnceLock::new();
static RUNTIME_STATUS: OnceLock<Mutex<Vec<PdnSliceRuntime>>> = OnceLock::new();

fn applied_slot() -> &'static Mutex<Vec<AppliedSlice>> {
    APPLIED_SLICES.get_or_init(|| Mutex::new(Vec::new()))
}

fn runtime_slot() -> &'static Mutex<Vec<PdnSliceRuntime>> {
    RUNTIME_STATUS.get_or_init(|| Mutex::new(Vec::new()))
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

fn teardown_applied_slice(a: &AppliedSlice) {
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
}

fn reconcile_slices_blocking(cfg: &PdnSlicesConfig) -> Result<Vec<PdnSliceRuntime>, String> {
    validate_slices_config(cfg)?;
    let desired: Vec<(usize, &PdnSliceConfig, AppliedSlice)> = cfg
        .slices
        .iter()
        .enumerate()
        .filter(|(_, s)| s.enabled)
        .map(|(idx, s)| {
            let vlan_iface = slice_vlan_iface(&s.parent_iface, s.vlan_id);
            let applied = AppliedSlice {
                id: s.id.clone(),
                vlan_iface,
                route_table: slice_route_table(idx),
                rule_priority: slice_rule_priority(idx),
                v4_rule: matches!(s.ip_family.as_str(), "ipv4" | "ipv4v6"),
                v6_rule: matches!(s.ip_family.as_str(), "ipv6" | "ipv4v6"),
            };
            (idx, s, applied)
        })
        .collect();

    // Tear down any previously managed slices that were removed, disabled, or moved.
    {
        let mut prev = applied_slot().lock().unwrap_or_else(|e| e.into_inner());
        for old in prev.iter() {
            let still_same = desired.iter().any(|(_, _, d)| d == old);
            if !still_same {
                teardown_applied_slice(old);
            }
        }
        prev.retain(|old| desired.iter().any(|(_, _, d)| d == old));
    }

    let links = if desired.is_empty() {
        Vec::new()
    } else {
        netlink::list_links()?
    };

    let mut statuses = Vec::with_capacity(cfg.slices.len());
    let mut new_applied = Vec::new();
    let now = mono_ms();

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
                active: false,
                last_error: None,
                updated_at_ms: now,
            });
            continue;
        }

        let parent = links.iter().find(|l| l.name == s.parent_iface);
        let apply_res: Result<AppliedSlice, String> = (|| {
            let parent_link = parent.ok_or_else(|| {
                format!("parent interface {} not found in kernel netlink", s.parent_iface)
            })?;
            let vlan_link = netlink::create_vlan_link(parent_link.ifindex, &vlan_iface, s.vlan_id)?;
            netlink::set_virtual_link_up(&vlan_iface, vlan_link.ifindex, true)?;

            if s.forwarding_mode == "nat"
                && let Some(ref cidr) = s.subnet_cidr
                && !cidr.trim().is_empty()
                && let Some((ip, plen)) = parse_v4_cidr(cidr)
            {
                netlink::replace_virtual_addr(
                    &vlan_iface,
                    vlan_link.ifindex,
                    IpAddr::V4(ip),
                    plen,
                )?;
            }

            let v4_rule = matches!(s.ip_family.as_str(), "ipv4" | "ipv4v6");
            let v6_rule = matches!(s.ip_family.as_str(), "ipv6" | "ipv4v6");
            if v4_rule {
                netlink::add_iif_rule(libc::AF_INET as u8, &vlan_iface, route_table, rule_priority)?;
            }
            if v6_rule {
                netlink::add_iif_rule(
                    libc::AF_INET6 as u8,
                    &vlan_iface,
                    route_table,
                    rule_priority,
                )?;
            }
            Ok(AppliedSlice {
                id: s.id.clone(),
                vlan_iface: vlan_iface.clone(),
                route_table,
                rule_priority,
                v4_rule,
                v6_rule,
            })
        })();

        match apply_res {
            Ok(app) => {
                new_applied.push(app);
                statuses.push(PdnSliceRuntime {
                    id: s.id.clone(),
                    enabled: true,
                    vlan_iface,
                    rmnet_iface,
                    route_table,
                    rule_priority,
                    active: true,
                    last_error: None,
                    updated_at_ms: now,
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
                    active: false,
                    last_error: Some(e),
                    updated_at_ms: now,
                });
            }
        }
    }

    *applied_slot().lock().unwrap_or_else(|e| e.into_inner()) = new_applied;
    *runtime_slot().lock().unwrap_or_else(|e| e.into_inner()) = statuses.clone();
    Ok(statuses)
}

/// Reconcile Multi-PDN VLAN links and FIB policy rules against `cfg`.
pub async fn reconcile_slices(cfg: &PdnSlicesConfig) -> Result<Vec<PdnSliceRuntime>, String> {
    let cfg_clone = cfg.clone();
    tokio::task::spawn_blocking(move || reconcile_slices_blocking(&cfg_clone))
        .await
        .map_err(|e| format!("reconcile_slices task panicked: {e}"))?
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
}
