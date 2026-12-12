//! Pure-Rust `AF_NETLINK` LAN manager, static-route store, embedded RFC 2131
//! DHCPv4 server, and Dynamic-MAC `/32` IP Passthrough (IPPT) engine.
//!
//! Safety guarantees:
//! - On first boot (when `/etc/cellcore/network.json` does not exist), snapshots
//!   live LAN IP/prefix (`br-lan` else `eth0`), non-link-local kernel static
//!   routes, and `/etc/resolv.conf` DNS into `/etc/cellcore/network.json`.
//! - All netlink reconciles are strictly diff-only: NEVER flushes existing LAN
//!   IPv4 addresses or kernel static routes.

use std::{
    collections::{HashMap, HashSet},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4},
    os::fd::AsRawFd,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    response::Response,
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use crate::{
    admin::{
        audit, bad,
        exec::{ExecOpts, KIB, run},
        mutate_lock, ok, server,
        validate::{is_host_label, is_ip_or_cidr, is_label, is_mac, parse_ipv4},
    },
    auth::now_secs,
    http::HttpCtx,
    netlink::{self, NetlinkAddr, NetlinkLink, NetlinkRoute, TABLE_MAIN},
};

pub const NETWORK_CONFIG_PATH: &str = "/etc/cellcore/network.json";
pub const DHCP_LEASES_PATH: &str = "/tmp/cellcore/dhcp_leases.json";
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;

// RFC 2131 / RFC 2132 DHCPv4 message types
pub const DHCPDISCOVER: u8 = 1;
pub const DHCPOFFER: u8 = 2;
pub const DHCPREQUEST: u8 = 3;
pub const DHCPDECLINE: u8 = 4;
pub const DHCPACK: u8 = 5;
pub const DHCPNAK: u8 = 6;
pub const DHCPRELEASE: u8 = 7;
pub const DHCPINFORM: u8 = 8;

// DHCP option codes
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_HOSTNAME: u8 = 12;
const OPT_DOMAIN_NAME: u8 = 15;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_CLASSLESS_STATIC_ROUTE: u8 = 121;
const OPT_END: u8 = 255;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticRoute {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// CIDR target (`"10.0.0.0/8"` or `"2001:db8::/32"`).
    pub target: String,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub metric: Option<u32>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DhcpReservation {
    pub id: String,
    pub mac: String,
    pub ip: String,
    #[serde(default)]
    pub hostname: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DhcpConfig {
    pub enabled: bool,
    pub start_ip: String,
    pub end_ip: String,
    pub lease_secs: u32,
    pub dns_servers: Vec<String>,
    pub domain: String,
    pub reservations: Vec<DhcpReservation>,
}

impl Default for DhcpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            start_ip: "192.168.1.100".into(),
            end_ip: "192.168.1.200".into(),
            lease_secs: 43_200,
            dns_servers: Vec::new(),
            domain: "lan".into(),
            reservations: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IpptLanConfig {
    pub enabled: bool,
    /// `"auto"` (or empty) to auto-learn the first downstream MAC, or explicit `xx:xx:xx:xx:xx:xx`.
    pub mac: String,
    /// Short IPPT `/32` lease duration clamped to `60..=120` seconds.
    pub lease_secs: u32,
}

impl Default for IpptLanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mac: "auto".into(),
            lease_secs: 90,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NetworkConfig {
    pub lan_iface: String,
    pub lan_ip: String,
    pub lan_prefix: u8,
    pub dns_servers: Vec<String>,
    pub static_routes: Vec<StaticRoute>,
    pub dhcp: DhcpConfig,
    pub ippt: IpptLanConfig,
}

fn default_true() -> bool {
    true
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            lan_iface: "br-lan".into(),
            lan_ip: "192.168.1.1".into(),
            lan_prefix: 24,
            dns_servers: Vec::new(),
            static_routes: Vec::new(),
            dhcp: DhcpConfig::default(),
            ippt: IpptLanConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DhcpLease {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub expires_at: u64,
    pub ippt: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpptLiveContext {
    pub wan_ipv4: Option<Ipv4Addr>,
    pub wan_dns: Vec<Ipv4Addr>,
}

#[derive(Debug, Default)]
pub struct DhcpServerState {
    pub leases: HashMap<String, DhcpLease>,
    pub learned_ippt_mac: Option<String>,
    pub live_ippt: IpptLiveContext,
}

static DHCP_STATE: OnceLock<Arc<Mutex<DhcpServerState>>> = OnceLock::new();

pub fn dhcp_state() -> &'static Arc<Mutex<DhcpServerState>> {
    DHCP_STATE.get_or_init(|| {
        let mut st = DhcpServerState::default();
        if let Ok(raw) = fs::read_to_string(crate::paths::p(DHCP_LEASES_PATH))
            && let Ok(list) = serde_json::from_str::<Vec<DhcpLease>>(&raw)
        {
            for l in list {
                st.leases.insert(l.mac.to_ascii_lowercase(), l);
            }
        }
        Arc::new(Mutex::new(st))
    })
}

pub fn update_live_ippt_wan(wan_ipv4: Option<Ipv4Addr>, wan_dns: Vec<Ipv4Addr>) {
    let mut st = dhcp_state().lock().unwrap_or_else(|e| e.into_inner());
    st.live_ippt = IpptLiveContext { wan_ipv4, wan_dns };
}

pub fn learned_ippt_mac() -> Option<String> {
    dhcp_state()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .learned_ippt_mac
        .clone()
}

pub fn reset_learned_ippt_mac() -> Option<String> {
    let mut st = dhcp_state().lock().unwrap_or_else(|e| e.into_inner());
    let prev = st.learned_ippt_mac.take();
    // Evict any prior IPPT lease so the next downstream router can immediately obtain a fresh lease.
    st.leases.retain(|_, l| !l.ippt);
    let list: Vec<DhcpLease> = st.leases.values().cloned().collect();
    drop(st);
    persist_leases(&list);
    prev
}

fn persist_leases(leases: &[DhcpLease]) {
    let path = crate::paths::p(DHCP_LEASES_PATH);
    if let Ok(bytes) = serde_json::to_vec(leases) {
        let _ = crate::state::atomic_write(Path::new(&path), &bytes, 0o644);
    }
}

// ── Snapshot & Persistence ───────────────────────────────────────────────────

pub fn parse_resolv_conf_dns(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("nameserver") {
            let ip = rest.split_whitespace().next().unwrap_or("");
            if ip.parse::<IpAddr>().is_ok() && !out.iter().any(|x| x == ip) {
                out.push(ip.to_string());
            }
        }
    }
    out
}

/// Build an initial `NetworkConfig` snapshot from live kernel netlink links,
/// addresses, static routes, and `/etc/resolv.conf`.
pub fn build_snapshot_from_kernel(
    links: &[NetlinkLink],
    addrs: &[NetlinkAddr],
    routes: &[NetlinkRoute],
    resolv_conf: &str,
) -> NetworkConfig {
    let mut cfg = NetworkConfig::default();

    // Pick `br-lan` if present, else `eth0`
    let lan_link = links
        .iter()
        .find(|l| l.name == "br-lan")
        .or_else(|| links.iter().find(|l| l.name == "eth0"));

    if let Some(link) = lan_link {
        cfg.lan_iface = link.name.clone();
        if let Some(a) = addrs
            .iter()
            .find(|a| a.ifindex == link.ifindex && a.family as i32 == libc::AF_INET && a.scope < 254)
        {
            cfg.lan_ip = a.address.clone();
            cfg.lan_prefix = a.prefix_len;
            if let Ok(ip) = a.address.parse::<Ipv4Addr>() {
                let (s, e) = default_pool_for_lan(ip, a.prefix_len);
                cfg.dhcp.start_ip = s.to_string();
                cfg.dhcp.end_ip = e.to_string();
            }
        }
    }

    let ifname_by_idx: HashMap<i32, &str> =
        links.iter().map(|l| (l.ifindex, l.name.as_str())).collect();

    // Capture non-link-local, non-default static routes in TABLE_MAIN that have a gateway
    let mut idx = 0usize;
    for r in routes {
        if r.table != TABLE_MAIN || r.dst_len == 0 {
            continue;
        }
        let Some(ref gw) = r.gateway else { continue };
        let iface = r.oif.and_then(|o| ifname_by_idx.get(&o).copied());
        // Skip cellular WAN routes
        if iface.is_some_and(netlink::is_cellular_iface_name) {
            continue;
        }
        idx += 1;
        cfg.static_routes.push(StaticRoute {
            id: format!("snap-{idx}"),
            name: format!("Imported route {idx}"),
            target: r.dst.clone(),
            gateway: Some(gw.clone()),
            interface: iface.map(str::to_string),
            metric: r.priority,
            enabled: true,
        });
    }

    cfg.dns_servers = parse_resolv_conf_dns(resolv_conf);
    cfg
}

fn default_pool_for_lan(lan_ip: Ipv4Addr, prefix: u8) -> (Ipv4Addr, Ipv4Addr) {
    let p = prefix.clamp(8, 30);
    let mask = u32::MAX << (32 - u32::from(p));
    let net = u32::from(lan_ip) & mask;
    let bcast = net | !mask;
    let first = (net + 100).min(bcast.saturating_sub(1));
    let last = (net + 200).min(bcast.saturating_sub(1));
    if first <= last {
        (Ipv4Addr::from(first), Ipv4Addr::from(last))
    } else {
        (Ipv4Addr::from(net + 2), Ipv4Addr::from(bcast.saturating_sub(1)))
    }
}

/// Ensure `/etc/cellcore/network.json` exists; if missing, snapshot current kernel
/// LAN IP/prefix, non-link-local static routes, and `/etc/resolv.conf` DNS.
pub fn ensure_network_snapshot() -> NetworkConfig {
    let path = crate::paths::p(NETWORK_CONFIG_PATH);
    if Path::new(&path).exists()
        && let Ok(raw) = fs::read_to_string(&path)
        && let Ok(cfg) = serde_json::from_str::<NetworkConfig>(&raw)
    {
        return cfg;
    }
    let links = netlink::list_links().unwrap_or_default();
    let addrs = netlink::list_addrs().unwrap_or_default();
    let routes = netlink::list_routes(Some(TABLE_MAIN)).unwrap_or_default();
    let resolv = fs::read_to_string(crate::paths::p("/etc/resolv.conf")).unwrap_or_default();
    let cfg = build_snapshot_from_kernel(&links, &addrs, &routes, &resolv);
    let _ = save_network_config(&cfg);
    cfg
}

pub fn load_network_config() -> NetworkConfig {
    let path = crate::paths::p(NETWORK_CONFIG_PATH);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<NetworkConfig>(&raw).ok())
        .unwrap_or_default()
}

pub fn save_network_config(cfg: &NetworkConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("serialize network.json: {e}"))?;
    let path = crate::paths::p(NETWORK_CONFIG_PATH);
    crate::state::atomic_write(Path::new(&path), &bytes, 0o600)
}

// ── Validation ───────────────────────────────────────────────────────────────

pub fn validate_static_route(r: &StaticRoute) -> Result<(), String> {
    if r.id.is_empty()
        || r.id.len() > 48
        || !r
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("invalid static route id {:?}", r.id));
    }
    if !r.name.is_empty() && !is_label(&r.name) {
        return Err(format!("invalid static route name {:?}", r.name));
    }
    if !is_ip_or_cidr(r.target.trim()) {
        return Err(format!("invalid route target {:?}", r.target));
    }
    if let Some(ref gw) = r.gateway
        && !gw.trim().is_empty()
        && gw.trim().parse::<IpAddr>().is_err()
    {
        return Err(format!("invalid route gateway {gw:?}"));
    }
    if r.gateway.as_deref().map(str::trim).unwrap_or("").is_empty()
        && r.interface.as_deref().map(str::trim).unwrap_or("").is_empty()
    {
        return Err("static route requires gateway or interface".into());
    }
    Ok(())
}

pub fn validate_reservation(r: &DhcpReservation) -> Result<(), String> {
    if r.id.is_empty() || r.id.len() > 48 {
        return Err(format!("invalid reservation id {:?}", r.id));
    }
    if !is_mac(r.mac.trim()) {
        return Err(format!("invalid reservation MAC {:?}", r.mac));
    }
    if parse_ipv4(r.ip.trim()).is_none() {
        return Err(format!("invalid reservation IP {:?}", r.ip));
    }
    if !r.hostname.is_empty() && !is_host_label(&r.hostname) {
        return Err(format!("invalid reservation hostname {:?}", r.hostname));
    }
    Ok(())
}

pub fn validate_network_config(cfg: &NetworkConfig) -> Result<(), String> {
    netlink::validate_lan_iface(&cfg.lan_iface)?;
    let lan_ip = parse_ipv4(cfg.lan_ip.trim())
        .ok_or_else(|| format!("invalid lanIp {:?}", cfg.lan_ip))?;
    if lan_ip.is_unspecified() || lan_ip.is_loopback() || lan_ip.is_multicast() {
        return Err(format!("disallowed lanIp {lan_ip}"));
    }
    if !(8..=30).contains(&cfg.lan_prefix) {
        return Err(format!("lanPrefix must be 8..=30 (got {})", cfg.lan_prefix));
    }
    for d in &cfg.dns_servers {
        if d.trim().parse::<IpAddr>().is_err() {
            return Err(format!("invalid DNS server {d:?}"));
        }
    }
    let mut rt_ids = HashSet::new();
    for r in &cfg.static_routes {
        validate_static_route(r)?;
        if !rt_ids.insert(r.id.as_str()) {
            return Err(format!("duplicate static route id {:?}", r.id));
        }
    }
    if cfg.dhcp.enabled {
        let start = parse_ipv4(cfg.dhcp.start_ip.trim())
            .ok_or_else(|| format!("invalid dhcp.startIp {:?}", cfg.dhcp.start_ip))?;
        let end = parse_ipv4(cfg.dhcp.end_ip.trim())
            .ok_or_else(|| format!("invalid dhcp.endIp {:?}", cfg.dhcp.end_ip))?;
        if u32::from(start) > u32::from(end) {
            return Err("dhcp.startIp must be <= dhcp.endIp".into());
        }
        if cfg.dhcp.lease_secs < 60 {
            return Err("dhcp.leaseSecs must be >= 60".into());
        }
    }
    let mut res_macs = HashSet::new();
    for r in &cfg.dhcp.reservations {
        validate_reservation(r)?;
        if !res_macs.insert(r.mac.to_ascii_lowercase()) {
            return Err(format!("duplicate DHCP reservation MAC {:?}", r.mac));
        }
    }
    let mac = cfg.ippt.mac.trim();
    if !mac.is_empty() && !mac.eq_ignore_ascii_case("auto") && !is_mac(mac) {
        return Err(format!("invalid ippt.mac {mac:?} (expected 'auto' or xx:xx:xx:xx:xx:xx)"));
    }
    Ok(())
}

// ── Diff-Only Netlink Reconciler ─────────────────────────────────────────────

fn parse_cidr_v4(s: &str) -> Option<(Ipv4Addr, u8)> {
    match s.trim().split_once('/') {
        Some((ip, p)) => Some((ip.parse().ok()?, p.parse::<u8>().ok().filter(|&n| n <= 32)?)),
        None => Some((s.trim().parse().ok()?, 32)),
    }
}

fn parse_cidr_v6(s: &str) -> Option<(Ipv6Addr, u8)> {
    match s.trim().split_once('/') {
        Some((ip, p)) => Some((ip.parse().ok()?, p.parse::<u8>().ok().filter(|&n| n <= 128)?)),
        None => Some((s.trim().parse().ok()?, 128)),
    }
}

/// Diff-only `AF_NETLINK` reconciler for LAN IPv4 address & static routes.
/// NEVER flushes existing LAN addresses or kernel static routes!
pub fn reconcile_lan_netlink(cfg: &NetworkConfig) -> Result<Vec<String>, String> {
    validate_network_config(cfg)?;
    let links = netlink::list_links()?;
    let mut notes = Vec::new();

    if let Some(lan_link) = links.iter().find(|l| l.name == cfg.lan_iface) {
        let lan_ip: Ipv4Addr = cfg.lan_ip.trim().parse().map_err(|_| "invalid lanIp")?;
        if netlink::ensure_lan_addr_v4(&cfg.lan_iface, lan_link.ifindex, lan_ip, cfg.lan_prefix)? {
            notes.push(format!("added {lan_ip}/{} on {}", cfg.lan_prefix, cfg.lan_iface));
        }
    }

    let existing_routes = netlink::list_routes(Some(TABLE_MAIN)).unwrap_or_default();
    let ifidx_by_name: HashMap<&str, i32> =
        links.iter().map(|l| (l.name.as_str(), l.ifindex)).collect();

    for r in cfg.static_routes.iter().filter(|r| r.enabled) {
        let oif = r
            .interface
            .as_deref()
            .and_then(|n| ifidx_by_name.get(n.trim()).copied());
        let already = existing_routes.iter().any(|er| {
            er.dst == r.target.trim()
                && er.gateway.as_deref() == r.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty())
        });
        if already {
            continue;
        }
        if let Some((dst, plen)) = parse_cidr_v4(&r.target) {
            let gw = r
                .gateway
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            netlink::replace_static_route_v4(dst, plen, gw, oif, TABLE_MAIN, r.metric)?;
            notes.push(format!("installed static v4 route {}", r.target));
        } else if let Some((dst, plen)) = parse_cidr_v6(&r.target) {
            let gw = r
                .gateway
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| s.parse::<Ipv6Addr>().ok());
            netlink::replace_static_route_v6(dst, plen, gw, oif, TABLE_MAIN, r.metric)?;
            notes.push(format!("installed static v6 route {}", r.target));
        }
    }
    Ok(notes)
}

/// Remove a single static route from the kernel routing table via `AF_NETLINK`.
pub fn remove_static_route_kernel(r: &StaticRoute) -> Result<(), String> {
    let links = netlink::list_links().unwrap_or_default();
    let oif = r
        .interface
        .as_deref()
        .and_then(|n| links.iter().find(|l| l.name == n.trim()).map(|l| l.ifindex));
    if let Some((dst, plen)) = parse_cidr_v4(&r.target) {
        let gw = r
            .gateway
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        netlink::del_static_route_v4(dst, plen, gw, oif, TABLE_MAIN, r.metric)
    } else if let Some((dst, plen)) = parse_cidr_v6(&r.target) {
        let gw = r
            .gateway
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<Ipv6Addr>().ok());
        netlink::del_static_route_v6(dst, plen, gw, oif, TABLE_MAIN, r.metric)
    } else {
        Ok(())
    }
}

// ── RFC 2131 DHCPv4 Wire Packet Codec & Engine ───────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpPacket {
    pub op: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub msg_type: u8,
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub hostname: Option<String>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub lease_secs: Option<u32>,
    pub domain: Option<String>,
    pub classless_default_gw: Option<Ipv4Addr>,
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

#[allow(dead_code)]
pub fn parse_mac_bytes(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

pub fn parse_dhcp_packet(buf: &[u8]) -> Option<DhcpPacket> {
    if buf.len() < 240 || buf[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let op = buf[0];
    let hlen = buf[2];
    if hlen != 6 {
        return None;
    }
    let xid = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let flags = u16::from_be_bytes([buf[10], buf[11]]);
    let ciaddr = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
    let yiaddr = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
    let siaddr = Ipv4Addr::new(buf[20], buf[21], buf[22], buf[23]);
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&buf[28..34]);

    let mut msg_type = 0u8;
    let mut requested_ip = None;
    let mut server_id = None;
    let mut hostname = None;
    let mut subnet_mask = None;
    let mut router = None;
    let mut dns_servers = Vec::new();
    let mut lease_secs = None;
    let mut domain = None;
    let mut classless_default_gw = None;

    let mut i = 240;
    while i < buf.len() {
        let code = buf[i];
        i += 1;
        if code == 0 {
            continue;
        }
        if code == OPT_END {
            break;
        }
        if i >= buf.len() {
            break;
        }
        let len = buf[i] as usize;
        i += 1;
        if i + len > buf.len() {
            break;
        }
        let val = &buf[i..i + len];
        i += len;
        match code {
            OPT_MSG_TYPE if len == 1 => msg_type = val[0],
            OPT_REQUESTED_IP if len == 4 => {
                requested_ip = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_SERVER_ID if len == 4 => {
                server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_SUBNET_MASK if len == 4 => {
                subnet_mask = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_ROUTER if len >= 4 => {
                router = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_DNS => {
                for c in val.as_chunks::<4>().0 {
                    dns_servers.push(Ipv4Addr::new(c[0], c[1], c[2], c[3]));
                }
            }
            OPT_LEASE_TIME if len == 4 => {
                lease_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            OPT_HOSTNAME => {
                let s = String::from_utf8_lossy(val).trim().to_string();
                if !s.is_empty() && s.len() <= 63 {
                    hostname = Some(s);
                }
            }
            OPT_DOMAIN_NAME => {
                let s = String::from_utf8_lossy(val).trim().to_string();
                if !s.is_empty() {
                    domain = Some(s);
                }
            }
            OPT_CLASSLESS_STATIC_ROUTE if len >= 5 && val[0] == 0 => {
                classless_default_gw = Some(Ipv4Addr::new(val[1], val[2], val[3], val[4]));
            }
            _ => {}
        }
    }
    if msg_type == 0 {
        return None;
    }
    Some(DhcpPacket {
        op,
        xid,
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        chaddr,
        msg_type,
        requested_ip,
        server_id,
        hostname,
        subnet_mask,
        router,
        dns_servers,
        lease_secs,
        domain,
        classless_default_gw,
    })
}

pub fn encode_dhcp_reply(pkt: &DhcpPacket) -> Vec<u8> {
    let mut out = vec![0u8; 240];
    out[0] = 2; // BOOTREPLY
    out[1] = 1; // Ethernet
    out[2] = 6; // MAC length
    out[4..8].copy_from_slice(&pkt.xid.to_be_bytes());
    out[10..12].copy_from_slice(&pkt.flags.to_be_bytes());
    out[12..16].copy_from_slice(&pkt.ciaddr.octets());
    out[16..20].copy_from_slice(&pkt.yiaddr.octets());
    out[20..24].copy_from_slice(&pkt.siaddr.octets());
    out[28..34].copy_from_slice(&pkt.chaddr);
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Option 53: DHCP Message Type
    out.extend_from_slice(&[OPT_MSG_TYPE, 1, pkt.msg_type]);
    // Option 54: Server Identifier
    if let Some(sid) = pkt.server_id {
        out.extend_from_slice(&[OPT_SERVER_ID, 4]);
        out.extend_from_slice(&sid.octets());
    }
    if pkt.msg_type != DHCPNAK {
        if let Some(lease) = pkt.lease_secs {
            out.extend_from_slice(&[OPT_LEASE_TIME, 4]);
            out.extend_from_slice(&lease.to_be_bytes());
        }
        if let Some(mask) = pkt.subnet_mask {
            out.extend_from_slice(&[OPT_SUBNET_MASK, 4]);
            out.extend_from_slice(&mask.octets());
        }
        if let Some(gw) = pkt.router {
            out.extend_from_slice(&[OPT_ROUTER, 4]);
            out.extend_from_slice(&gw.octets());
        }
        if !pkt.dns_servers.is_empty() {
            let count = pkt.dns_servers.len().min(4);
            out.push(OPT_DNS);
            out.push((count * 4) as u8);
            for d in &pkt.dns_servers[..count] {
                out.extend_from_slice(&d.octets());
            }
        }
        if let Some(ref dom) = pkt.domain
            && !dom.is_empty()
            && dom.len() <= 64
        {
            out.push(OPT_DOMAIN_NAME);
            out.push(dom.len() as u8);
            out.extend_from_slice(dom.as_bytes());
        }
        // RFC 3442 Option 121: 0.0.0.0/0 -> gateway (essential for /32 IPPT clients)
        if let Some(gw) = pkt.classless_default_gw {
            out.extend_from_slice(&[OPT_CLASSLESS_STATIC_ROUTE, 5, 0]);
            out.extend_from_slice(&gw.octets());
        }
    }
    out.push(OPT_END);
    if out.len() < 300 {
        out.resize(300, 0);
    }
    out
}

fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        Ipv4Addr::UNSPECIFIED
    } else if prefix >= 32 {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::from(u32::MAX << (32 - u32::from(prefix)))
    }
}

fn pick_pool_ip(
    cfg: &NetworkConfig,
    st: &DhcpServerState,
    mac: &str,
    requested: Option<Ipv4Addr>,
    now: u64,
) -> Option<Ipv4Addr> {
    // 1. Static reservation wins
    if let Some(res) = cfg
        .dhcp
        .reservations
        .iter()
        .find(|r| r.mac.eq_ignore_ascii_case(mac))
        && let Ok(ip) = res.ip.parse::<Ipv4Addr>()
    {
        return Some(ip);
    }
    // 2. Existing non-expired lease for same MAC
    if let Some(existing) = st.leases.get(mac)
        && !existing.ippt
        && existing.expires_at > now
        && let Ok(ip) = existing.ip.parse::<Ipv4Addr>()
    {
        return Some(ip);
    }
    let start = u32::from(cfg.dhcp.start_ip.parse::<Ipv4Addr>().ok()?);
    let end = u32::from(cfg.dhcp.end_ip.parse::<Ipv4Addr>().ok()?);
    let lan_ip = cfg.lan_ip.parse::<Ipv4Addr>().ok();

    let in_use = |cand: Ipv4Addr| -> bool {
        if Some(cand) == lan_ip {
            return true;
        }
        let s = cand.to_string();
        if cfg
            .dhcp
            .reservations
            .iter()
            .any(|r| r.ip == s && !r.mac.eq_ignore_ascii_case(mac))
        {
            return true;
        }
        st.leases
            .values()
            .any(|l| l.ip == s && l.expires_at > now && !l.mac.eq_ignore_ascii_case(mac))
    };

    // 3. Client's requested IP if inside pool and free
    if let Some(req) = requested {
        let r = u32::from(req);
        if r >= start && r <= end && !in_use(req) {
            return Some(req);
        }
    }
    // 4. First free IP in pool
    for raw in start..=end {
        let cand = Ipv4Addr::from(raw);
        if !in_use(cand) {
            return Some(cand);
        }
    }
    None
}

/// Core pure-Rust RFC 2131 state machine (fully unit-testable without sockets).
/// Returns `(Option<reply_packet>, Option<(ippt_ip, ippt_mac_bytes)>)`.
pub fn handle_dhcp_packet(
    req: &DhcpPacket,
    cfg: &NetworkConfig,
    st: &mut DhcpServerState,
    now: u64,
) -> (Option<DhcpPacket>, Option<(Ipv4Addr, [u8; 6])>) {
    let lan_ip = match cfg.lan_ip.parse::<Ipv4Addr>() {
        Ok(ip) => ip,
        Err(_) => return (None, None),
    };
    let mac = format_mac(req.chaddr);

    // Expire stale leases
    st.leases.retain(|_, l| l.expires_at > now);

    // ── Dynamic-MAC /32 IPPT mode ────────────────────────────────────────────
    if cfg.ippt.enabled {
        let Some(wan_ip) = st.live_ippt.wan_ipv4 else {
            // No live WAN IPv4 bearer yet: stay silent so downstream retries quickly.
            return (None, None);
        };
        let target_mac = if cfg.ippt.mac.trim().is_empty() || cfg.ippt.mac.eq_ignore_ascii_case("auto")
        {
            st.learned_ippt_mac.get_or_insert_with(|| mac.clone()).clone()
        } else {
            cfg.ippt.mac.trim().to_ascii_lowercase()
        };
        if mac != target_mac {
            // Only the locked downstream router receives the /32 IPPT lease.
            return (None, None);
        }
        let lease_secs = cfg.ippt.lease_secs.clamp(60, 120);
        let dns = if !st.live_ippt.wan_dns.is_empty() {
            st.live_ippt.wan_dns.clone()
        } else {
            resolve_dns_v4(cfg, lan_ip)
        };
        match req.msg_type {
            DHCPDISCOVER => {
                let offer = DhcpPacket {
                    op: 2,
                    xid: req.xid,
                    flags: req.flags,
                    ciaddr: Ipv4Addr::UNSPECIFIED,
                    yiaddr: wan_ip,
                    siaddr: lan_ip,
                    chaddr: req.chaddr,
                    msg_type: DHCPOFFER,
                    requested_ip: None,
                    server_id: Some(lan_ip),
                    hostname: None,
                    subnet_mask: Some(Ipv4Addr::BROADCAST), // /32
                    router: Some(lan_ip),
                    dns_servers: dns,
                    lease_secs: Some(lease_secs),
                    domain: Some(cfg.dhcp.domain.clone()),
                    classless_default_gw: Some(lan_ip),
                };
                return (Some(offer), None);
            }
            DHCPREQUEST => {
                let asked = req
                    .requested_ip
                    .or_else(|| (!req.ciaddr.is_unspecified()).then_some(req.ciaddr));
                if asked.is_some_and(|a| a != wan_ip) {
                    return (
                        Some(build_nak(req, lan_ip)),
                        None,
                    );
                }
                st.leases.insert(
                    mac.clone(),
                    DhcpLease {
                        mac,
                        ip: wan_ip.to_string(),
                        hostname: req.hostname.clone().unwrap_or_default(),
                        expires_at: now.saturating_add(u64::from(lease_secs)),
                        ippt: true,
                    },
                );
                let ack = DhcpPacket {
                    op: 2,
                    xid: req.xid,
                    flags: req.flags,
                    ciaddr: req.ciaddr,
                    yiaddr: wan_ip,
                    siaddr: lan_ip,
                    chaddr: req.chaddr,
                    msg_type: DHCPACK,
                    requested_ip: None,
                    server_id: Some(lan_ip),
                    hostname: None,
                    subnet_mask: Some(Ipv4Addr::BROADCAST), // /32
                    router: Some(lan_ip),
                    dns_servers: dns,
                    lease_secs: Some(lease_secs),
                    domain: Some(cfg.dhcp.domain.clone()),
                    classless_default_gw: Some(lan_ip),
                };
                return (Some(ack), Some((wan_ip, req.chaddr)));
            }
            DHCPRELEASE => {
                st.leases.remove(&mac);
                return (None, None);
            }
            DHCPINFORM => {
                let ack = DhcpPacket {
                    op: 2,
                    xid: req.xid,
                    flags: req.flags,
                    ciaddr: req.ciaddr,
                    yiaddr: Ipv4Addr::UNSPECIFIED,
                    siaddr: lan_ip,
                    chaddr: req.chaddr,
                    msg_type: DHCPACK,
                    requested_ip: None,
                    server_id: Some(lan_ip),
                    hostname: None,
                    subnet_mask: Some(Ipv4Addr::BROADCAST),
                    router: Some(lan_ip),
                    dns_servers: dns,
                    lease_secs: None,
                    domain: Some(cfg.dhcp.domain.clone()),
                    classless_default_gw: Some(lan_ip),
                };
                return (Some(ack), None);
            }
            _ => return (None, None),
        }
    }

    // ── Standard LAN DHCPv4 pool / reservation mode ──────────────────────────
    if !cfg.dhcp.enabled {
        return (None, None);
    }
    let mask = prefix_to_mask(cfg.lan_prefix);
    let dns = resolve_dns_v4(cfg, lan_ip);
    let lease_secs = cfg.dhcp.lease_secs.max(60);

    match req.msg_type {
        DHCPDISCOVER => {
            let Some(ip) = pick_pool_ip(cfg, st, &mac, req.requested_ip, now) else {
                return (None, None);
            };
            let offer = DhcpPacket {
                op: 2,
                xid: req.xid,
                flags: req.flags,
                ciaddr: Ipv4Addr::UNSPECIFIED,
                yiaddr: ip,
                siaddr: lan_ip,
                chaddr: req.chaddr,
                msg_type: DHCPOFFER,
                requested_ip: None,
                server_id: Some(lan_ip),
                hostname: None,
                subnet_mask: Some(mask),
                router: Some(lan_ip),
                dns_servers: dns,
                lease_secs: Some(lease_secs),
                domain: Some(cfg.dhcp.domain.clone()),
                classless_default_gw: None,
            };
            (Some(offer), None)
        }
        DHCPREQUEST => {
            if let Some(sid) = req.server_id
                && sid != lan_ip
            {
                return (None, None);
            }
            let asked = req
                .requested_ip
                .or_else(|| (!req.ciaddr.is_unspecified()).then_some(req.ciaddr));
            let Some(assigned) = pick_pool_ip(cfg, st, &mac, asked, now) else {
                return (Some(build_nak(req, lan_ip)), None);
            };
            if asked.is_some_and(|a| a != assigned) {
                return (Some(build_nak(req, lan_ip)), None);
            }
            let hostname = cfg
                .dhcp
                .reservations
                .iter()
                .find(|r| r.mac.eq_ignore_ascii_case(&mac) && !r.hostname.is_empty())
                .map(|r| r.hostname.clone())
                .or_else(|| req.hostname.clone())
                .unwrap_or_default();
            st.leases.insert(
                mac.clone(),
                DhcpLease {
                    mac,
                    ip: assigned.to_string(),
                    hostname,
                    expires_at: now.saturating_add(u64::from(lease_secs)),
                    ippt: false,
                },
            );
            let ack = DhcpPacket {
                op: 2,
                xid: req.xid,
                flags: req.flags,
                ciaddr: req.ciaddr,
                yiaddr: assigned,
                siaddr: lan_ip,
                chaddr: req.chaddr,
                msg_type: DHCPACK,
                requested_ip: None,
                server_id: Some(lan_ip),
                hostname: None,
                subnet_mask: Some(mask),
                router: Some(lan_ip),
                dns_servers: dns,
                lease_secs: Some(lease_secs),
                domain: Some(cfg.dhcp.domain.clone()),
                classless_default_gw: None,
            };
            (Some(ack), None)
        }
        DHCPRELEASE | DHCPDECLINE => {
            st.leases.remove(&mac);
            (None, None)
        }
        DHCPINFORM => {
            let ack = DhcpPacket {
                op: 2,
                xid: req.xid,
                flags: req.flags,
                ciaddr: req.ciaddr,
                yiaddr: Ipv4Addr::UNSPECIFIED,
                siaddr: lan_ip,
                chaddr: req.chaddr,
                msg_type: DHCPACK,
                requested_ip: None,
                server_id: Some(lan_ip),
                hostname: None,
                subnet_mask: Some(mask),
                router: Some(lan_ip),
                dns_servers: dns,
                lease_secs: None,
                domain: Some(cfg.dhcp.domain.clone()),
                classless_default_gw: None,
            };
            (Some(ack), None)
        }
        _ => (None, None),
    }
}

fn build_nak(req: &DhcpPacket, lan_ip: Ipv4Addr) -> DhcpPacket {
    DhcpPacket {
        op: 2,
        xid: req.xid,
        flags: req.flags,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        siaddr: Ipv4Addr::UNSPECIFIED,
        chaddr: req.chaddr,
        msg_type: DHCPNAK,
        requested_ip: None,
        server_id: Some(lan_ip),
        hostname: None,
        subnet_mask: None,
        router: None,
        dns_servers: Vec::new(),
        lease_secs: None,
        domain: None,
        classless_default_gw: None,
    }
}

fn resolve_dns_v4(cfg: &NetworkConfig, lan_ip: Ipv4Addr) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = cfg
        .dhcp
        .dns_servers
        .iter()
        .chain(cfg.dns_servers.iter())
        .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
        .collect();
    if out.is_empty() {
        out.push(lan_ip);
    }
    out
}

/// Apply IPPT `/32` host route + ARP neighbour + `proxy_arp` via `netlink.rs`.
fn apply_ippt_netlink_hook(lan_iface: &str, wan_ip: Ipv4Addr, mac: [u8; 6]) {
    if let Ok(links) = netlink::list_links()
        && let Some(link) = links.iter().find(|l| l.name == lan_iface)
    {
        let _ = netlink::set_proxy_arp(lan_iface, true);
        if netlink::validate_passthrough_bridge(lan_iface).is_ok() {
            let _ = netlink::replace_passthrough_host_route_v4(
                lan_iface,
                link.ifindex,
                wan_ip,
                TABLE_MAIN,
            );
        }
        let _ = netlink::replace_neigh_v4(lan_iface, link.ifindex, wan_ip, mac);
    }
}

/// Cleanly stop legacy `dnsmasq` if our embedded DHCPv4 server is enabled and
/// `/etc/init.d/dnsmasq` exists. Never fails if absent.
pub async fn disable_legacy_dnsmasq_if_needed() {
    let init = "/etc/init.d/dnsmasq";
    if !Path::new(&crate::paths::p(init)).exists() {
        return;
    }
    if let Ok(o) = run(init, &["running"], ExecOpts::new(5, 4 * KIB)).await
        && o.ok()
    {
        let _ = run(init, &["stop"], ExecOpts::new(10, 8 * KIB)).await;
        let _ = run(init, &["disable"], ExecOpts::new(10, 8 * KIB)).await;
    }
}

/// Bind UDP `:67` on `lan_iface` and run the embedded pure-Rust DHCPv4 server loop.
pub fn spawn_dhcpv4_server() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(2);
        loop {
            let cfg = load_network_config();
            if !cfg.dhcp.enabled && !cfg.ippt.enabled {
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            disable_legacy_dnsmasq_if_needed().await;
            let Ok(sock) = bind_dhcp_socket(&cfg.lan_iface) else {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            };
            backoff = Duration::from_secs(2);
            let mut buf = [0u8; 1500];
            loop {
                match tokio::time::timeout(Duration::from_secs(10), sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, _src))) => {
                        let Some(req) = parse_dhcp_packet(&buf[..n]) else {
                            continue;
                        };
                        let live_cfg = load_network_config();
                        let (reply, ippt_hook, leases_snap) = {
                            let mut st = dhcp_state().lock().unwrap_or_else(|e| e.into_inner());
                            let (r, hook) = handle_dhcp_packet(&req, &live_cfg, &mut st, now_secs());
                            let leases: Vec<DhcpLease> = st.leases.values().cloned().collect();
                            (r, hook, leases)
                        };
                        persist_leases(&leases_snap);
                        if let Some((wan_ip, mac)) = ippt_hook {
                            let iface = live_cfg.lan_iface.clone();
                            tokio::task::spawn_blocking(move || {
                                apply_ippt_netlink_hook(&iface, wan_ip, mac);
                            });
                        }
                        if let Some(rep) = reply {
                            let wire = encode_dhcp_reply(&rep);
                            let dst = SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_CLIENT_PORT);
                            let _ = sock.send_to(&wire, dst).await;
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {
                        // Re-check if config disabled both DHCP and IPPT
                        let c = load_network_config();
                        if !c.dhcp.enabled && !c.ippt.enabled {
                            break;
                        }
                    }
                }
            }
        }
    })
}

fn bind_dhcp_socket(lan_iface: &str) -> Result<UdpSocket, String> {
    let std_sock = std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DHCP_SERVER_PORT))
        .map_err(|e| format!("bind UDP :{DHCP_SERVER_PORT}: {e}"))?;
    std_sock.set_broadcast(true).map_err(|e| format!("SO_BROADCAST: {e}"))?;
    std_sock.set_nonblocking(true).map_err(|e| format!("nonblocking: {e}"))?;
    let if_c = std::ffi::CString::new(lan_iface).map_err(|_| "invalid lan_iface")?;
    let rc = unsafe {
        libc::setsockopt(
            std_sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            if_c.as_ptr() as *const libc::c_void,
            (lan_iface.len() + 1) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!("SO_BINDTODEVICE({lan_iface}): {}", std::io::Error::last_os_error()));
    }
    UdpSocket::from_std(std_sock).map_err(|e| format!("tokio UdpSocket: {e}"))
}

// ── HTTP API (`/api/v1/dataplane/lan/*`) ─────────────────────────────────────

pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/dataplane/lan", get(get_lan).put(put_lan))
        .route("/api/v1/dataplane/lan/static-routes", post(upsert_static_route))
        .route(
            "/api/v1/dataplane/lan/static-routes/{id}",
            delete(delete_static_route),
        )
        .route("/api/v1/dataplane/lan/reservations", post(upsert_reservation))
        .route(
            "/api/v1/dataplane/lan/reservations/{id}",
            delete(delete_reservation),
        )
        .route("/api/v1/dataplane/lan/leases/promote", post(promote_lease))
        .route("/api/v1/dataplane/lan/ippt/reset-mac", post(post_reset_ippt_mac))
}

pub async fn get_lan() -> Response {
    let cfg = load_network_config();
    let (leases, learned, wan_ip) = {
        let st = dhcp_state().lock().unwrap_or_else(|e| e.into_inner());
        let now = now_secs();
        let active: Vec<DhcpLease> = st
            .leases
            .values()
            .filter(|l| l.expires_at > now)
            .cloned()
            .collect();
        (active, st.learned_ippt_mac.clone(), st.live_ippt.wan_ipv4.map(|ip| ip.to_string()))
    };
    ok(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "leases": leases,
        "ipptStatus": {
            "enabled": cfg.ippt.enabled,
            "configuredMac": cfg.ippt.mac,
            "learnedMac": learned,
            "wanIpv4": wan_ip,
        },
    }))
}

pub async fn put_lan(State(ctx): State<HttpCtx>, Json(cfg): Json<NetworkConfig>) -> Response {
    if let Err(e) = validate_network_config(&cfg) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let notes = match tokio::task::spawn_blocking({
        let c = cfg.clone();
        move || reconcile_lan_netlink(&c)
    })
    .await
    {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return server(e),
        Err(e) => return server(format!("lan reconcile task failed: {e}")),
    };
    if let Err(e) = save_network_config(&cfg) {
        return server(e);
    }
    audit(
        &ctx,
        format!(
            "lan: updated iface={} ip={}/{} dhcp={} ippt={} routes={}",
            cfg.lan_iface,
            cfg.lan_ip,
            cfg.lan_prefix,
            cfg.dhcp.enabled,
            cfg.ippt.enabled,
            cfg.static_routes.len()
        ),
    );
    ok(serde_json::json!({ "status": "ok", "config": cfg, "notes": notes }))
}

pub async fn upsert_static_route(
    State(ctx): State<HttpCtx>,
    Json(route): Json<StaticRoute>,
) -> Response {
    if let Err(e) = validate_static_route(&route) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let mut cfg = load_network_config();
    if let Some(slot) = cfg.static_routes.iter_mut().find(|r| r.id == route.id) {
        *slot = route.clone();
    } else {
        cfg.static_routes.push(route.clone());
    }
    if let Err(e) = validate_network_config(&cfg) {
        return bad(e);
    }
    if let Err(e) = reconcile_lan_netlink(&cfg) {
        return server(e);
    }
    if let Err(e) = save_network_config(&cfg) {
        return server(e);
    }
    audit(&ctx, format!("lan: upsert static-route {} ({})", route.id, route.target));
    ok(serde_json::json!({ "status": "ok", "route": route }))
}

pub async fn delete_static_route(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let _g = mutate_lock().await;
    let mut cfg = load_network_config();
    let Some(pos) = cfg.static_routes.iter().position(|r| r.id == id) else {
        return bad(format!("unknown static route {id:?}"));
    };
    let removed = cfg.static_routes.remove(pos);
    let _ = remove_static_route_kernel(&removed);
    if let Err(e) = save_network_config(&cfg) {
        return server(e);
    }
    audit(&ctx, format!("lan: delete static-route {id} ({})", removed.target));
    ok(serde_json::json!({ "status": "ok", "deleted": id }))
}

pub async fn upsert_reservation(
    State(ctx): State<HttpCtx>,
    Json(mut res): Json<DhcpReservation>,
) -> Response {
    res.mac = res.mac.trim().to_ascii_lowercase();
    if let Err(e) = validate_reservation(&res) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let mut cfg = load_network_config();
    if let Some(slot) = cfg.dhcp.reservations.iter_mut().find(|r| r.id == res.id) {
        *slot = res.clone();
    } else {
        cfg.dhcp.reservations.push(res.clone());
    }
    if let Err(e) = validate_network_config(&cfg) {
        return bad(e);
    }
    if let Err(e) = save_network_config(&cfg) {
        return server(e);
    }
    audit(&ctx, format!("lan: upsert dhcp reservation {} -> {}", res.mac, res.ip));
    ok(serde_json::json!({ "status": "ok", "reservation": res }))
}

pub async fn delete_reservation(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let _g = mutate_lock().await;
    let mut cfg = load_network_config();
    let before = cfg.dhcp.reservations.len();
    cfg.dhcp.reservations.retain(|r| r.id != id);
    if cfg.dhcp.reservations.len() == before {
        return bad(format!("unknown reservation {id:?}"));
    }
    if let Err(e) = save_network_config(&cfg) {
        return server(e);
    }
    audit(&ctx, format!("lan: delete dhcp reservation {id}"));
    ok(serde_json::json!({ "status": "ok", "deleted": id }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromoteLeaseReq {
    pub mac: String,
    #[serde(default)]
    pub hostname: Option<String>,
}

pub async fn promote_lease(
    State(ctx): State<HttpCtx>,
    Json(req): Json<PromoteLeaseReq>,
) -> Response {
    let mac = req.mac.trim().to_ascii_lowercase();
    if !is_mac(&mac) {
        return bad("invalid MAC address");
    }
    let lease = {
        let st = dhcp_state().lock().unwrap_or_else(|e| e.into_inner());
        st.leases.get(&mac).cloned()
    };
    let Some(lease) = lease else {
        return bad(format!("no active lease for {mac}"));
    };
    let res = DhcpReservation {
        id: format!("res-{}", mac.replace(':', "")),
        mac: mac.clone(),
        ip: lease.ip.clone(),
        hostname: req
            .hostname
            .filter(|h| !h.trim().is_empty())
            .unwrap_or(lease.hostname),
    };
    if let Err(e) = validate_reservation(&res) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let mut cfg = load_network_config();
    cfg.dhcp.reservations.retain(|r| !r.mac.eq_ignore_ascii_case(&mac));
    cfg.dhcp.reservations.push(res.clone());
    if let Err(e) = save_network_config(&cfg) {
        return server(e);
    }
    audit(&ctx, format!("lan: promoted lease {mac} ({}) to static reservation", res.ip));
    ok(serde_json::json!({ "status": "ok", "reservation": res }))
}

pub async fn post_reset_ippt_mac(State(ctx): State<HttpCtx>) -> Response {
    let prev = reset_learned_ippt_mac();
    audit(&ctx, format!("lan: reset learned IPPT MAC (was {prev:?})"));
    ok(serde_json::json!({ "status": "ok", "previousMac": prev }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client_pkt(msg_type: u8, mac: [u8; 6], req_ip: Option<Ipv4Addr>) -> DhcpPacket {
        DhcpPacket {
            op: 1,
            xid: 0x1234_5678,
            flags: 0x8000,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: mac,
            msg_type,
            requested_ip: req_ip,
            server_id: None,
            hostname: Some("router-downstream".into()),
            subnet_mask: None,
            router: None,
            dns_servers: Vec::new(),
            lease_secs: None,
            domain: None,
            classless_default_gw: None,
        }
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn rfc2131_discover_offer_request_ack_nak_release_and_reservation() {
        let mut cfg = NetworkConfig::default();
        cfg.lan_ip = "192.168.50.1".into();
        cfg.lan_prefix = 24;
        cfg.dhcp.enabled = true;
        cfg.dhcp.start_ip = "192.168.50.100".into();
        cfg.dhcp.end_ip = "192.168.50.150".into();
        cfg.dhcp.dns_servers = vec!["1.1.1.1".into()];
        cfg.dhcp.reservations.push(DhcpReservation {
            id: "r1".into(),
            mac: "02:aa:bb:cc:dd:01".into(),
            ip: "192.168.50.42".into(),
            hostname: "nas".into(),
        });

        let mut st = DhcpServerState::default();
        let now = 1_750_000_000;

        // 1. Dynamic client DISCOVER -> OFFER -> REQUEST -> ACK
        let mac_dyn = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let (offer, _) = handle_dhcp_packet(&make_client_pkt(DHCPDISCOVER, mac_dyn, None), &cfg, &mut st, now);
        let offer = offer.expect("DHCPOFFER");
        assert_eq!(offer.msg_type, DHCPOFFER);
        assert_eq!(offer.yiaddr, Ipv4Addr::new(192, 168, 50, 100));
        assert_eq!(offer.subnet_mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(offer.dns_servers, vec![Ipv4Addr::new(1, 1, 1, 1)]);

        // Roundtrip wire encode -> decode
        let wire = encode_dhcp_reply(&offer);
        let decoded = parse_dhcp_packet(&wire).expect("parse encoded reply");
        assert_eq!(decoded.msg_type, DHCPOFFER);
        assert_eq!(decoded.yiaddr, offer.yiaddr);
        assert_eq!(decoded.server_id, Some(Ipv4Addr::new(192, 168, 50, 1)));

        let (ack, _) = handle_dhcp_packet(
            &make_client_pkt(DHCPREQUEST, mac_dyn, Some(offer.yiaddr)),
            &cfg,
            &mut st,
            now,
        );
        let ack = ack.expect("DHCPACK");
        assert_eq!(ack.msg_type, DHCPACK);
        assert_eq!(ack.yiaddr, Ipv4Addr::new(192, 168, 50, 100));
        assert!(st.leases.contains_key("02:11:22:33:44:55"));

        // Wrong requested IP -> DHCPNAK
        let (nak, _) = handle_dhcp_packet(
            &make_client_pkt(DHCPREQUEST, mac_dyn, Some(Ipv4Addr::new(10, 0, 0, 99))),
            &cfg,
            &mut st,
            now,
        );
        assert_eq!(nak.unwrap().msg_type, DHCPNAK);

        // RELEASE frees lease
        let (rep, _) = handle_dhcp_packet(&make_client_pkt(DHCPRELEASE, mac_dyn, None), &cfg, &mut st, now);
        assert!(rep.is_none());
        assert!(!st.leases.contains_key("02:11:22:33:44:55"));

        // 2. Reserved MAC gets exact reserved IP + hostname
        let mac_res = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let (res_ack, _) = handle_dhcp_packet(
            &make_client_pkt(DHCPREQUEST, mac_res, Some(Ipv4Addr::new(192, 168, 50, 42))),
            &cfg,
            &mut st,
            now,
        );
        assert_eq!(res_ack.unwrap().yiaddr, Ipv4Addr::new(192, 168, 50, 42));
        assert_eq!(st.leases["02:aa:bb:cc:dd:01"].hostname, "nas");
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn dynamic_mac_ippt_32_lease_auto_learns_locks_and_resets() {
        let mut cfg = NetworkConfig::default();
        cfg.lan_ip = "192.168.50.1".into();
        cfg.ippt.enabled = true;
        cfg.ippt.mac = "auto".into();
        cfg.ippt.lease_secs = 90;

        let mut st = DhcpServerState::default();
        st.live_ippt = IpptLiveContext {
            wan_ipv4: Some(Ipv4Addr::new(198, 51, 100, 77)),
            wan_dns: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)],
        };
        let now = 1_750_000_000;

        let mac_a = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
        let mac_b = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x02];

        // First client auto-learns and locks MAC A
        let (offer, _) = handle_dhcp_packet(&make_client_pkt(DHCPDISCOVER, mac_a, None), &cfg, &mut st, now);
        let offer = offer.expect("IPPT OFFER");
        assert_eq!(offer.yiaddr, Ipv4Addr::new(198, 51, 100, 77));
        assert_eq!(offer.subnet_mask, Some(Ipv4Addr::BROADCAST));
        assert_eq!(offer.lease_secs, Some(90));
        assert_eq!(offer.classless_default_gw, Some(Ipv4Addr::new(192, 168, 50, 1)));
        assert_eq!(st.learned_ippt_mac.as_deref(), Some("02:de:ad:be:ef:01"));

        // Wire roundtrip preserves Option 121 classless static route
        let wire = encode_dhcp_reply(&offer);
        let parsed = parse_dhcp_packet(&wire).unwrap();
        assert_eq!(parsed.classless_default_gw, Some(Ipv4Addr::new(192, 168, 50, 1)));

        // REQUEST triggers IPPT netlink hook
        let (ack, hook) = handle_dhcp_packet(
            &make_client_pkt(DHCPREQUEST, mac_a, Some(Ipv4Addr::new(198, 51, 100, 77))),
            &cfg,
            &mut st,
            now,
        );
        assert_eq!(ack.unwrap().msg_type, DHCPACK);
        assert_eq!(hook, Some((Ipv4Addr::new(198, 51, 100, 77), mac_a)));

        // Second client is ignored while locked onto MAC A
        let (ignored, _) = handle_dhcp_packet(&make_client_pkt(DHCPDISCOVER, mac_b, None), &cfg, &mut st, now);
        assert!(ignored.is_none());

        // Reset learned MAC -> MAC B can now auto-learn
        st.learned_ippt_mac = None;
        let (offer_b, _) = handle_dhcp_packet(&make_client_pkt(DHCPDISCOVER, mac_b, None), &cfg, &mut st, now);
        assert!(offer_b.is_some());
        assert_eq!(st.learned_ippt_mac.as_deref(), Some("02:de:ad:be:ef:02"));
    }

    #[test]
    fn kernel_snapshot_preserves_lan_ip_static_routes_and_resolv_conf() {
        let links = vec![
            NetlinkLink {
                ifindex: 2,
                name: "eth0".into(),
                up: true,
                lower_up: true,
                mtu: 1500,
                kind: None,
                rmnet_mux_id: None,
                master_index: Some(3),
            },
            NetlinkLink {
                ifindex: 3,
                name: "br-lan".into(),
                up: true,
                lower_up: true,
                mtu: 1500,
                kind: Some("bridge".into()),
                rmnet_mux_id: None,
                master_index: None,
            },
        ];
        let addrs = vec![NetlinkAddr {
            ifindex: 3,
            family: libc::AF_INET as u8,
            address: "192.168.100.1".into(),
            prefix_len: 22,
            scope: 0,
        }];
        let routes = vec![
            NetlinkRoute {
                family: libc::AF_INET as u8,
                dst: "0.0.0.0/0".into(),
                dst_len: 0,
                gateway: Some("10.0.0.1".into()),
                oif: Some(9),
                table: TABLE_MAIN,
                priority: Some(10),
            },
            NetlinkRoute {
                family: libc::AF_INET as u8,
                dst: "192.168.120.0/24".into(),
                dst_len: 24,
                gateway: Some("192.168.100.2".into()),
                oif: Some(3),
                table: TABLE_MAIN,
                priority: Some(5),
            },
        ];
        let snap = build_snapshot_from_kernel(
            &links,
            &addrs,
            &routes,
            "# generated\nnameserver 1.1.1.1\nnameserver 9.9.9.9\n",
        );
        assert_eq!(snap.lan_iface, "br-lan");
        assert_eq!(snap.lan_ip, "192.168.100.1");
        assert_eq!(snap.lan_prefix, 22);
        assert_eq!(snap.dns_servers, vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(snap.static_routes.len(), 1);
        assert_eq!(snap.static_routes[0].target, "192.168.120.0/24");
        assert_eq!(snap.static_routes[0].gateway.as_deref(), Some("192.168.100.2"));
        assert_eq!(snap.static_routes[0].interface.as_deref(), Some("br-lan"));
    }
}
