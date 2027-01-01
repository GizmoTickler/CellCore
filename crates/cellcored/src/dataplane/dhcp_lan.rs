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
    os::fd::{AsRawFd, FromRawFd},
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    response::Response,
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use tokio::{net::UdpSocket, sync::Notify};

use super::dnsmasq_takeover;

use crate::{
    admin::{
        audit, bad,
        exec::{ExecOpts, KIB, run},
        mutate_lock, ok, server,
        validate::{ipv4_in_subnet, is_host_label, is_ip_or_cidr, is_label, is_mac, parse_ipv4},
    },
    auth::now_secs,
    http::HttpCtx,
    netlink::{self, NetlinkAddr, NetlinkLink, NetlinkRoute, TABLE_MAIN},
};

pub const NETWORK_CONFIG_PATH: &str = "/etc/cellcore/network.json";
pub const DHCP_LEASES_PATH: &str = "/tmp/cellcore/dhcp_leases.json";
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const DHCP_SERVER_PORT: u16 = 67;
pub(super) const DHCP_CLIENT_PORT: u16 = 68;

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
    /// The owner switched our server off: leave LAN DHCP to `dnsmasq`.
    pub keep_dnsmasq: bool,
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
            keep_dnsmasq: false,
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
    /// The session is down and `wan_ipv4` is the address it had.
    pub held: bool,
    /// Since when only IPv6 has been there.
    #[serde(skip)]
    pub(super) ipv6_only_since: Option<Instant>,
}

/// A carrier that gives no IPv4 any more leaves it to IPv4 translation, for which the
/// passthrough device needs a LAN address.
const HOLD_NEXT_TO_IPV6: Duration = Duration::from_secs(120);

impl IpptLiveContext {
    /// The passthrough device keeps its address through an outage: its lease holds the way to the
    /// gateway too, and with the same address again after the outage, its traffic flows at once. A
    /// device that was given another one asks only when half its lease is over, up to a minute later.
    fn next(&self, wan_ipv4: Option<Ipv4Addr>, wan_dns: Vec<Ipv4Addr>, passthrough: bool, ipv6_up: bool, now: Instant) -> Self {
        if wan_ipv4.is_some() || self.wan_ipv4.is_none() || !passthrough {
            return Self { wan_ipv4, wan_dns, ..Default::default() };
        }
        let ipv6_only_since = ipv6_up.then(|| self.ipv6_only_since.unwrap_or(now));
        if ipv6_only_since.is_some_and(|t| now.duration_since(t) >= HOLD_NEXT_TO_IPV6) {
            return Self { wan_dns, ..Default::default() };
        }
        let wan_dns = if wan_dns.is_empty() { self.wan_dns.clone() } else { wan_dns };
        Self { wan_ipv4: self.wan_ipv4, wan_dns, held: true, ipv6_only_since }
    }
}

#[derive(Debug, Default)]
pub struct DhcpServerState {
    pub leases: HashMap<String, DhcpLease>,
    pub learned_ippt_mac: Option<String>,
    pub live_ippt: IpptLiveContext,
    /// The carrier's DNS servers, kept while the session is down.
    pub carrier_dns: Vec<Ipv4Addr>,
    /// Addresses found in use by someone else, and until when to avoid them.
    pub avoid: HashMap<Ipv4Addr, u64>,
    clock: Option<(u64, Instant)>,
}

impl DhcpServerState {
    /// The modem starts with a wrong clock and jumps, often by days, once it
    /// has a network. Leases move with it instead of all expiring at once.
    pub(super) fn follow_clock(&mut self, wall: u64, mono: Instant) {
        if let Some((w0, m0)) = self.clock {
            let expected = w0.saturating_add(mono.duration_since(m0).as_secs());
            if wall.abs_diff(expected) > 30 {
                let shift = |t: &mut u64| {
                    *t = if wall >= expected { t.saturating_add(wall - expected) } else { t.saturating_sub(expected - wall) };
                };
                self.leases.values_mut().for_each(|l| shift(&mut l.expires_at));
                self.avoid.values_mut().for_each(shift);
            }
        }
        self.clock = Some((wall, mono));
    }
}

/// Where the DNS servers we hand out come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsSource {
    Configured,
    Carrier,
    None,
}

/// Leases with the carrier's DNS servers are short: another cell or SIM can
/// bring other servers, and devices only hear about them when they renew.
const CARRIER_DNS_LEASE_SECS: u32 = 3_600;
/// No DNS server known yet: have the device ask again soon.
const NO_DNS_LEASE_SECS: u32 = 120;
/// How long an address somebody else uses is not handed out.
pub(super) const AVOID_SECS: u64 = 600;

static WAKE: Notify = Notify::const_new();
static STOPPING: AtomicBool = AtomicBool::new(false);
static SERVING: AtomicBool = AtomicBool::new(false);
static ACKS: AtomicU64 = AtomicU64::new(0);
static NAKS: AtomicU64 = AtomicU64::new(0);
static CONFLICTS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy)]
pub struct DhcpMetrics {
    pub serving: bool,
    pub leases: usize,
    pub acks: u64,
    pub naks: u64,
    pub conflicts: u64,
}

pub fn metrics() -> DhcpMetrics {
    let now = now_secs();
    DhcpMetrics {
        serving: SERVING.load(Ordering::Relaxed),
        leases: lock_state().leases.values().filter(|l| l.expires_at > now).count(),
        acks: ACKS.load(Ordering::Relaxed),
        naks: NAKS.load(Ordering::Relaxed),
        conflicts: CONFLICTS.load(Ordering::Relaxed),
    }
}

/// The state, with leases on today's clock.
fn lock_state() -> std::sync::MutexGuard<'static, DhcpServerState> {
    let mut st = dhcp_state().lock().unwrap_or_else(|e| e.into_inner());
    st.follow_clock(now_secs(), Instant::now());
    st
}

/// Names of devices with a lease, by address and MAC.
pub fn lease_names() -> Vec<(String, String, String)> {
    lock_state()
        .leases
        .values()
        .filter(|l| !l.hostname.is_empty())
        .map(|l| (l.ip.clone(), l.mac.clone(), l.hostname.clone()))
        .collect()
}

/// Continue with leases another server gave out until just now.
fn adopt_leases(leases: Vec<DhcpLease>) {
    if leases.is_empty() {
        return;
    }
    eprintln!("cellcored: dhcp: continuing with {} leases given out by dnsmasq", leases.len());
    let mut st = lock_state();
    for l in leases {
        st.leases.retain(|_, o| o.ip != l.ip);
        st.leases.insert(l.mac.clone(), l);
    }
    let all: Vec<DhcpLease> = st.leases.values().cloned().collect();
    drop(st);
    persist_leases(&all);
}

/// Device names come from the device: keep what a host name can contain.
pub(super) fn clean_hostname(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).take(63).collect()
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
    if !wan_dns.is_empty() {
        st.carrier_dns.clone_from(&wan_dns);
    }
    st.live_ippt = st.live_ippt.next(wan_ipv4, wan_dns, super::passthrough(), super::is_wds_v6_connected(), Instant::now());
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
                let (s, e) = default_pool_for_lan_v4(ip, a.prefix_len);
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

pub(super) fn default_pool_for_lan_v4(lan_ip: Ipv4Addr, prefix: u8) -> (Ipv4Addr, Ipv4Addr) {
    let p = prefix.clamp(8, 30);
    let mask = u32::MAX << (32 - u32::from(p));
    let lan_u = u32::from(lan_ip);
    let net = lan_u & mask;
    let bcast = net | !mask;
    let host_min = net + 1;
    let host_max = bcast.saturating_sub(1);

    if net + 200 <= host_max {
        let mut first = net + 100;
        let last = net + 200;
        if first == lan_u {
            first = (first + 1).min(last);
        }
        (Ipv4Addr::from(first), Ipv4Addr::from(last))
    } else if host_min < host_max {
        let first = if lan_u == host_min { host_min + 1 } else { host_min };
        let last = if lan_u == host_max { host_max - 1 } else { host_max };
        if first <= last {
            (Ipv4Addr::from(first), Ipv4Addr::from(last))
        } else {
            (Ipv4Addr::from(host_min), Ipv4Addr::from(host_max))
        }
    } else {
        (Ipv4Addr::from(host_min), Ipv4Addr::from(host_max))
    }
}

/// Derive a safe in-subnet DHCPv4 `(start_ip, end_ip)` range from `lan_ip`/`lan_prefix`.
pub fn default_pool_for_lan(lan_ip: &str, lan_prefix: u8) -> (String, String) {
    match parse_ipv4(lan_ip.trim()) {
        Some(ip) => {
            let (s, e) = default_pool_for_lan_v4(ip, lan_prefix);
            (s.to_string(), e.to_string())
        }
        None => ("192.168.1.100".into(), "192.168.1.200".into()),
    }
}

fn is_wan_or_mhi_iface(iface: &str) -> bool {
    let low = iface.trim().to_ascii_lowercase();
    low.starts_with("wan") || low.starts_with("mhi")
}

/// True when `target` is an IPv6 `/32` CIDR whose lower 96 host bits are non-zero
/// (a broken UCI-imported bare IPv6 host route that had `/32` appended instead of `/128`).
fn is_bogus_ipv6_slash32_host(target: &str) -> bool {
    let Some((addr, plen)) = target.trim().split_once('/') else {
        return false;
    };
    if plen != "32" {
        return false;
    }
    let Ok(v6) = addr.parse::<Ipv6Addr>() else {
        return false;
    };
    let host_mask: u128 = (1u128 << 96) - 1;
    (u128::from(v6) & host_mask) != 0
}

/// Idempotent startup sanitizer for `/etc/cellcore/network.json`.
///
/// Repairs legacy UCI import artifacts without disturbing user static routes,
/// LAN IP/prefix, DHCP reservations, or `dhcp.enabled = false`. Returns `true`
/// if any field was modified.
pub fn sanitize_network_config(cfg: &mut NetworkConfig) -> bool {
    let mut changed = false;

    let before_len = cfg.static_routes.len();
    cfg.static_routes.retain(|r| {
        let iface = r.interface.as_deref().map(str::trim).unwrap_or("");
        let has_gw = r.gateway.as_deref().map(str::trim).is_some_and(|g| !g.is_empty());
        let wan_mhi = !iface.is_empty() && is_wan_or_mhi_iface(iface);
        if wan_mhi && !has_gw {
            return false;
        }
        if r.id.starts_with("uci-rt-") && (wan_mhi || is_bogus_ipv6_slash32_host(&r.target)) {
            return false;
        }
        true
    });
    if cfg.static_routes.len() != before_len {
        changed = true;
    }

    for r in &mut cfg.static_routes {
        if r.interface
            .as_deref()
            .map(str::trim)
            .is_some_and(|i| i.eq_ignore_ascii_case("lan"))
        {
            r.interface = Some(cfg.lan_iface.clone());
            changed = true;
        }
    }

    if !cfg.dhcp.enabled
        && let Some(lan_ip) = parse_ipv4(cfg.lan_ip.trim())
        && (8..=30).contains(&cfg.lan_prefix)
    {
        let start_ok = parse_ipv4(cfg.dhcp.start_ip.trim())
            .is_some_and(|s| ipv4_in_subnet(s, lan_ip, cfg.lan_prefix));
        let end_ok = parse_ipv4(cfg.dhcp.end_ip.trim())
            .is_some_and(|e| ipv4_in_subnet(e, lan_ip, cfg.lan_prefix));
        if !start_ok || !end_ok {
            let (s, e) = default_pool_for_lan(&cfg.lan_ip, cfg.lan_prefix);
            if cfg.dhcp.start_ip != s || cfg.dhcp.end_ip != e {
                cfg.dhcp.start_ip = s;
                cfg.dhcp.end_ip = e;
                changed = true;
            }
        }
    }

    changed
}

/// Ensure `/etc/cellcore/network.json` exists; if missing, snapshot current kernel
/// LAN IP/prefix, non-link-local static routes, and `/etc/resolv.conf` DNS.
pub fn ensure_network_snapshot() -> NetworkConfig {
    let path = crate::paths::p(NETWORK_CONFIG_PATH);
    if Path::new(&path).exists()
        && let Ok(raw) = fs::read_to_string(&path)
        && let Ok(mut cfg) = serde_json::from_str::<NetworkConfig>(&raw)
    {
        if sanitize_network_config(&mut cfg) {
            let _ = save_network_config(&cfg);
        }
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
    let Ok(raw) = fs::read_to_string(&path) else {
        return NetworkConfig::default();
    };
    let Ok(mut cfg) = serde_json::from_str::<NetworkConfig>(&raw) else {
        return NetworkConfig::default();
    };
    if sanitize_network_config(&mut cfg) {
        let _ = save_network_config(&cfg);
    }
    cfg
}

pub fn save_network_config(cfg: &NetworkConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("serialize network.json: {e}"))?;
    let path = crate::paths::p(NETWORK_CONFIG_PATH);
    crate::state::atomic_write(Path::new(&path), &bytes, 0o600)?;
    WAKE.notify_one();
    Ok(())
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
        if !ipv4_in_subnet(start, lan_ip, cfg.lan_prefix) {
            return Err(format!(
                "dhcp.startIp {start} is outside LAN subnet {lan_ip}/{}",
                cfg.lan_prefix
            ));
        }
        if !ipv4_in_subnet(end, lan_ip, cfg.lan_prefix) {
            return Err(format!(
                "dhcp.endIp {end} is outside LAN subnet {lan_ip}/{}",
                cfg.lan_prefix
            ));
        }
        let mask = u32::MAX << (32 - u32::from(cfg.lan_prefix));
        let net = u32::from(lan_ip) & mask;
        let bcast = net | !mask;
        if u32::from(start) == net || u32::from(start) == bcast {
            return Err(format!("dhcp.startIp {start} cannot be network or broadcast address"));
        }
        if u32::from(end) == net || u32::from(end) == bcast {
            return Err(format!("dhcp.endIp {end} cannot be network or broadcast address"));
        }
        if start == lan_ip && end == lan_ip {
            return Err("dhcp pool cannot contain only lanIp".into());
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
        let iface_trimmed = r
            .interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let oif = iface_trimmed.and_then(|n| ifidx_by_name.get(n).copied());
        let gw_trimmed = r
            .gateway
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if iface_trimmed.is_some() && oif.is_none() && gw_trimmed.is_none() {
            notes.push(format!(
                "warning: skipped static route {} ({}) — interface {:?} not found",
                r.id,
                r.target,
                iface_trimmed.unwrap_or("")
            ));
            continue;
        }
        let already = existing_routes.iter().any(|er| {
            er.dst == r.target.trim() && er.gateway.as_deref() == gw_trimmed
        });
        if already {
            continue;
        }
        if let Some((dst, plen)) = parse_cidr_v4(&r.target) {
            let gw = gw_trimmed.and_then(|s| s.parse::<Ipv4Addr>().ok());
            match netlink::replace_static_route_v4(dst, plen, gw, oif, TABLE_MAIN, r.metric) {
                Ok(()) => notes.push(format!("installed static v4 route {}", r.target)),
                Err(e) => notes.push(format!(
                    "warning: static v4 route {} ({}) failed: {e}",
                    r.id, r.target
                )),
            }
        } else if let Some((dst, plen)) = parse_cidr_v6(&r.target) {
            let gw = gw_trimmed.and_then(|s| s.parse::<Ipv6Addr>().ok());
            match netlink::replace_static_route_v6(dst, plen, gw, oif, TABLE_MAIN, r.metric) {
                Ok(()) => notes.push(format!("installed static v6 route {}", r.target)),
                Err(e) => notes.push(format!(
                    "warning: static v6 route {} ({}) failed: {e}",
                    r.id, r.target
                )),
            }
        } else {
            notes.push(format!(
                "warning: skipped static route {} — unparseable target {:?}",
                r.id, r.target
            ));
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

/// The routes in use that `next` no longer has, or has in another form.
fn stale_routes<'a>(prev: &'a NetworkConfig, next: &NetworkConfig) -> Vec<&'a StaticRoute> {
    prev.static_routes.iter().filter(|r| r.enabled && !next.static_routes.contains(r)).collect()
}

/// Take those back: the reconciler only adds, because it must not touch routes it did not set.
fn remove_stale_routes(prev: &NetworkConfig, next: &NetworkConfig) {
    for old in stale_routes(prev, next) {
        let _ = remove_static_route_kernel(old);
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
    /// The gateway's own LAN, sent beside the default route: a device with only the carrier's
    /// /32 would have no route of its own to it.
    pub classless_lan: Option<(Ipv4Addr, u8)>,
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
    let mut classless_lan = None;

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
                let s = clean_hostname(&String::from_utf8_lossy(val));
                if !s.is_empty() {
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
                if let Some((&prefix @ 1..=32, rest)) = val[5..].split_first() {
                    let n = usize::from(prefix).div_ceil(8);
                    if rest.len() >= n {
                        let mut net = [0u8; 4];
                        net[..n].copy_from_slice(&rest[..n]);
                        classless_lan = Some((Ipv4Addr::from(net), prefix));
                    }
                }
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
        classless_lan,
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
            let mut routes = vec![0];
            routes.extend_from_slice(&gw.octets());
            if let Some((net, prefix @ 1..=32)) = pkt.classless_lan {
                routes.push(prefix);
                routes.extend_from_slice(&net.octets()[..usize::from(prefix).div_ceil(8)]);
                routes.extend_from_slice(&gw.octets());
            }
            out.extend_from_slice(&[OPT_CLASSLESS_STATIC_ROUTE, routes.len() as u8]);
            out.extend_from_slice(&routes);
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
    let taken: HashSet<u32> = cfg
        .dhcp
        .reservations
        .iter()
        .filter(|r| !r.mac.eq_ignore_ascii_case(mac))
        .map(|r| r.ip.as_str())
        .chain(
            st.leases
                .values()
                .filter(|l| l.expires_at > now && !l.mac.eq_ignore_ascii_case(mac))
                .map(|l| l.ip.as_str()),
        )
        .chain([cfg.lan_ip.as_str()])
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .map(u32::from)
        .collect();
    let avoided = |raw: u32| st.avoid.get(&Ipv4Addr::from(raw)).is_some_and(|&until| until > now);

    // 3. Client's requested IP if inside pool and free
    if let Some(r) = requested.map(u32::from)
        && (start..=end).contains(&r)
        && !taken.contains(&r)
        && !avoided(r)
    {
        return Some(Ipv4Addr::from(r));
    }
    // 4. First free IP in pool; one we avoid only when nothing else is left
    (start..=end)
        .find(|r| !taken.contains(r) && !avoided(*r))
        .or_else(|| (start..=end).find(|r| !taken.contains(r)))
        .map(Ipv4Addr::from)
}

/// The address a DISCOVER would be offered without anyone vouching for it: no
/// reservation, no lease. Worth asking the network whether it is really free.
pub(super) fn unproven_offer(req: &DhcpPacket, cfg: &NetworkConfig, st: &DhcpServerState, now: u64) -> Option<Ipv4Addr> {
    if req.msg_type != DHCPDISCOVER || !cfg.dhcp.enabled || cfg.ippt.enabled {
        return None;
    }
    let mac = format_mac(req.chaddr);
    let known = st.leases.get(&mac).is_some_and(|l| !l.ippt && l.expires_at > now)
        || cfg.dhcp.reservations.iter().any(|r| r.mac.eq_ignore_ascii_case(&mac));
    if known { None } else { pick_pool_ip(cfg, st, &mac, req.requested_ip, now) }
}

/// Who answers for `ip` on `iface` according to the kernel's ARP table.
fn arp_owner(proc_net_arp: &str, iface: &str, ip: Ipv4Addr) -> Option<String> {
    let want = ip.to_string();
    proc_net_arp.lines().skip(1).find_map(|l| {
        let c: Vec<&str> = l.split_whitespace().collect();
        (c.len() >= 6 && c[0] == want && c[5] == iface && c[2] != "0x0" && c[3] != "00:00:00:00:00:00")
            .then(|| c[3].to_ascii_lowercase())
    })
}

/// True when a device other than `mac` answers for `ip`. Sending it anything
/// makes the kernel ask for its hardware address.
pub(super) async fn used_by_another(sock: &UdpSocket, iface: &str, ip: Ipv4Addr, mac: &str) -> bool {
    const DISCARD_PORT: u16 = 9;
    let owner = || arp_owner(&fs::read_to_string(crate::paths::p("/proc/net/arp")).unwrap_or_default(), iface, ip);
    let _ = sock.send_to(&[0], SocketAddrV4::new(ip, DISCARD_PORT)).await;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Some(o) = owner() {
            return o != mac;
        }
    }
    false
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
    if cfg.ippt.enabled && st.live_ippt.wan_ipv4.is_none() {
        // No carrier address to pass on. A LAN address for a minute instead keeps the gateway
        // reachable from behind the device, which is when it is needed most.
        let own = cfg.ippt.mac.trim();
        let only = if own.is_empty() || own.eq_ignore_ascii_case("auto") {
            st.learned_ippt_mac.clone()
        } else {
            Some(own.to_ascii_lowercase())
        };
        if only.is_some_and(|m| m != mac) {
            return (None, None);
        }
    }
    if cfg.ippt.enabled
        && let Some(wan_ip) = st.live_ippt.wan_ipv4
    {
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
        let own_lan = (!lan_ip.is_link_local() && (1..=32).contains(&cfg.lan_prefix))
            .then(|| (super::multipdn::mask_ipv4_network(lan_ip, cfg.lan_prefix), cfg.lan_prefix));
        let dns = if !st.live_ippt.wan_dns.is_empty() {
            st.live_ippt.wan_dns.clone()
        } else {
            resolve_dns_v4(cfg, lan_ip, &st.carrier_dns).0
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
                    classless_lan: own_lan,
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
                    classless_lan: own_lan,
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
                    classless_lan: own_lan,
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
    let (dns, source) = resolve_dns_v4(cfg, lan_ip, &st.carrier_dns);
    let lease_secs = cfg.dhcp.lease_secs.max(60).min(match source {
        _ if cfg.ippt.enabled => 60,
        DnsSource::Configured => u32::MAX,
        DnsSource::Carrier => CARRIER_DNS_LEASE_SECS,
        DnsSource::None => NO_DNS_LEASE_SECS,
    });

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
                classless_lan: None,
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
                classless_lan: None,
            };
            (Some(ack), None)
        }
        DHCPRELEASE => {
            st.leases.remove(&mac);
            (None, None)
        }
        DHCPDECLINE => {
            // The device found somebody else using it.
            st.leases.remove(&mac);
            if let Some(ip) = req.requested_ip {
                st.avoid.retain(|_, until| *until > now);
                if st.avoid.len() < 256 {
                    st.avoid.insert(ip, now + AVOID_SECS);
                }
            }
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
                classless_lan: None,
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
        classless_lan: None,
    }
}

/// The IPv6 DNS servers from the settings, for the router announcements. `None`: no DNS servers are
/// set at all, so the carrier's apply. An empty list: only IPv4 ones are set, and announcing the
/// carrier's beside them would let devices go around them.
pub fn configured_dns_v6() -> Option<Vec<Ipv6Addr>> {
    let cfg = load_network_config();
    let all: Vec<IpAddr> = cfg.dhcp.dns_servers.iter().chain(&cfg.dns_servers).filter_map(|s| s.trim().parse().ok()).collect();
    if all.is_empty() {
        return None;
    }
    let mut v6 = Vec::new();
    for ip in all {
        if let IpAddr::V6(ip) = ip
            && !v6.contains(&ip)
        {
            v6.push(ip);
        }
    }
    Some(v6)
}

/// The DNS servers devices are told to use. Never the gateway itself: with our
/// DHCP server on, nothing answers DNS there.
fn resolve_dns_v4(cfg: &NetworkConfig, lan_ip: Ipv4Addr, carrier: &[Ipv4Addr]) -> (Vec<Ipv4Addr>, DnsSource) {
    let usable = |ip: &Ipv4Addr| *ip != lan_ip && !ip.is_unspecified() && !ip.is_loopback();
    let mut seen = HashSet::new();
    let configured: Vec<Ipv4Addr> = cfg
        .dhcp
        .dns_servers
        .iter()
        .chain(cfg.dns_servers.iter())
        .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
        .filter(usable)
        .filter(|ip| seen.insert(*ip))
        .collect();
    if !configured.is_empty() {
        return (configured, DnsSource::Configured);
    }
    let carrier: Vec<Ipv4Addr> = carrier.iter().copied().filter(usable).collect();
    let source = if carrier.is_empty() { DnsSource::None } else { DnsSource::Carrier };
    (carrier, source)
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

/// Parse `/proc/net/udp` (or `/proc/net/udp6`) and return socket inodes bound to `port`.
fn parse_proc_udp_port_inodes(proc_net_udp: &str, port: u16) -> HashSet<u64> {
    let want_hex = format!("{port:04X}");
    let mut inodes = HashSet::new();
    for line in proc_net_udp.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if let Some((_, p_hex)) = cols[1].split_once(':')
            && p_hex.eq_ignore_ascii_case(&want_hex)
            && let Ok(inode) = cols[9].parse::<u64>()
            && inode != 0
        {
            inodes.insert(inode);
        }
    }
    inodes
}

/// Find running `dnsmasq` PIDs (including QCMAP-spawned instances) holding UDP `:67`.
fn find_dnsmasq_dhcp_pids(proc_root: &Path) -> Vec<(i32, Vec<String>)> {
    let udp_raw = fs::read_to_string(proc_root.join("net/udp")).unwrap_or_default();
    let dhcp_inodes = parse_proc_udp_port_inodes(&udp_raw, DHCP_SERVER_PORT);

    let Ok(entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else { continue };
        let Ok(pid) = pid_str.parse::<i32>() else { continue };
        if pid <= 1 {
            continue;
        }
        let pdir = entry.path();
        let comm = fs::read_to_string(pdir.join("comm")).unwrap_or_default();
        let cmdline_bytes = fs::read(pdir.join("cmdline")).unwrap_or_default();
        let args: Vec<String> = cmdline_bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let is_dnsmasq = comm.trim() == "dnsmasq"
            || args
                .first()
                .is_some_and(|a| a == "dnsmasq" || a.ends_with("/dnsmasq"));
        if !is_dnsmasq {
            continue;
        }

        let mut holds_dhcp_socket = false;
        if !dhcp_inodes.is_empty()
            && let Ok(fds) = fs::read_dir(pdir.join("fd"))
        {
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path())
                    && let Some(s) = target.to_str()
                    && let Some(rest) = s.strip_prefix("socket:[")
                    && let Some(ino_s) = rest.strip_suffix(']')
                    && let Ok(ino) = ino_s.parse::<u64>()
                    && dhcp_inodes.contains(&ino)
                {
                    holds_dhcp_socket = true;
                    break;
                }
            }
        }
        let cli_indicates_dhcp = args.iter().any(|a| {
            a.starts_with("--dhcp-range")
                || a == "-F"
                || a.starts_with("--dhcp-hostsfile")
                || a.starts_with("--dhcp-leasefile")
        });
        if holds_dhcp_socket || (dhcp_inodes.is_empty() && cli_indicates_dhcp) {
            found.push((pid, args));
        }
    }
    found
}

/// Build DNS-only arguments for restarting a QCMAP-spawned `dnsmasq` without DHCP (`:67`).
/// Returns `None` if the original process was DHCP-only (`--port=0` / `-p 0`).
fn build_dns_only_args(orig_args: &[String], lan_iface: &str) -> Option<Vec<String>> {
    let mut skip_next = false;
    let mut dns_disabled = false;
    let mut kept: Vec<String> = Vec::new();
    for (idx, arg) in orig_args.iter().enumerate() {
        if idx == 0 {
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--port=0" || arg == "-p0" {
            dns_disabled = true;
            continue;
        }
        if (arg == "-p" || arg == "--port")
            && orig_args.get(idx + 1).is_some_and(|v| v == "0")
        {
            dns_disabled = true;
            skip_next = true;
            continue;
        }
        // Strip DHCP and config-file arguments so dnsmasq never re-binds UDP :67.
        if arg.starts_with("--dhcp-")
            || arg == "--bootp-dynamic"
            || arg == "--enable-ra"
            || arg.starts_with("--conf-file")
            || arg.starts_with("--conf-dir")
            || arg.starts_with("--no-dhcp-interface")
        {
            if !arg.contains('=')
                && matches!(
                    arg.as_str(),
                    "--dhcp-range"
                        | "--dhcp-option"
                        | "--dhcp-host"
                        | "--dhcp-leasefile"
                        | "--dhcp-hostsfile"
                        | "--dhcp-script"
                        | "--conf-file"
                        | "--conf-dir"
                        | "--no-dhcp-interface"
                )
            {
                skip_next = true;
            }
            continue;
        }
        if matches!(arg.as_str(), "-F" | "-O" | "-G" | "-l" | "-C" | "-7" | "-2") {
            skip_next = true;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--keep-in-foreground" | "-k" | "--no-daemon" | "-d"
        ) {
            continue;
        }
        // Keep upstream DNS / interface listener flags.
        if arg.starts_with("--server=")
            || arg.starts_with("--resolv-file=")
            || arg.starts_with("--listen-address=")
            || arg.starts_with("--interface=")
            || arg == "--bind-interfaces"
            || arg == "--bind-dynamic"
            || arg == "--no-resolv"
        {
            kept.push(arg.clone());
        } else if matches!(arg.as_str(), "-r" | "-S" | "-a" | "-i" | "--server" | "--resolv-file" | "--listen-address" | "--interface") {
            kept.push(arg.clone());
            if let Some(val) = orig_args.get(idx + 1) {
                kept.push(val.clone());
                skip_next = true;
            }
        }
    }
    if dns_disabled {
        return None;
    }
    kept.push("--conf-file=/dev/null".into());
    if !lan_iface.trim().is_empty() {
        kept.push(format!("--no-dhcp-interface={}", lan_iface.trim()));
    }
    Some(kept)
}

/// Cleanly stop legacy OpenWrt `dnsmasq` or QCMAP-spawned `dnsmasq` DHCP listeners
/// ONLY when our embedded DHCPv4 server or IPPT engine is explicitly enabled.
/// Strict no-op when `!cfg.dhcp.enabled && !cfg.ippt.enabled`.
pub async fn disable_legacy_dnsmasq_if_needed() {
    let cfg = load_network_config();
    if !cfg.dhcp.enabled && !cfg.ippt.enabled {
        return;
    }

    let theirs = dnsmasq_takeover::current_leases(now_secs(), cfg.dhcp.lease_secs.max(60));
    if dnsmasq_takeover::stop_system_dnsmasq().await && cfg.dhcp.enabled {
        adopt_leases(theirs);
    }

    // Detect any remaining QCMAP-spawned dnsmasq bound to UDP :67 on lan_iface.
    let proc_root_str = crate::paths::p("/proc");
    let proc_root = Path::new(&proc_root_str);
    let qcmap_pids = find_dnsmasq_dhcp_pids(proc_root);
    if qcmap_pids.is_empty() {
        return;
    }

    let mut restart_dns_args: Option<Vec<String>> = None;
    for (pid, args) in &qcmap_pids {
        if restart_dns_args.is_none() {
            restart_dns_args = build_dns_only_args(args, &cfg.lan_iface);
        }
        unsafe {
            libc::kill(*pid, libc::SIGTERM);
        }
    }
    // Wait briefly for UDP :67 to release; escalate to SIGKILL only if still alive.
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if find_dnsmasq_dhcp_pids(proc_root).is_empty() {
            break;
        }
    }
    for (pid, _) in find_dnsmasq_dhcp_pids(proc_root) {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }

    // Preserve DNS-only service on :53 if the stopped QCMAP dnsmasq was serving DNS.
    let dnsmasq_bin = "/usr/sbin/dnsmasq";
    if let Some(dns_args) = restart_dns_args
        && Path::new(&crate::paths::p(dnsmasq_bin)).exists()
    {
        let arg_refs: Vec<&str> = dns_args.iter().map(String::as_str).collect();
        let _ = run(dnsmasq_bin, &arg_refs, ExecOpts::new(5, 4 * KIB)).await;
    }
}

/// Synchronize `network.json`'s `ippt` configuration into `dataplane.json`
/// (`ippt` + `ippt_mac`) and immediately re-apply `firewall_nft` when enabled
/// so `wan-masquerade` disables and `cellcore:ippt-forward` activates right away.
pub(crate) async fn sync_ippt_to_dataplane_and_firewall(ippt: &IpptLanConfig) -> Vec<String> {
    let mut notes = Vec::new();
    let trimmed = ippt.mac.trim();
    let want_mac = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    };

    let _cfg_guard = super::CONFIG_PUBLISH_LOCK.lock().await;
    let mut dp = super::load_config();
    if dp.ippt != ippt.enabled || dp.ippt_mac != want_mac {
        dp.ippt = ippt.enabled;
        dp.ippt_mac = want_mac;
        let dp_save = dp.clone();
        match crate::paths::spawn_blocking(move || super::save_config(&dp_save)).await {
            Ok(Ok(())) => {
                let h = super::hub();
                *h.config.write().await = dp.clone();
                super::update_reconnect_context_for_config(&dp);
                h.wake.notify_one();
                notes.push(format!("synchronized dataplane.json ippt={}", ippt.enabled));
            }
            Ok(Err(e)) => notes.push(format!("warning: sync dataplane.json failed: {e}")),
            Err(e) => notes.push(format!("warning: sync dataplane.json task failed: {e}")),
        }
    }

    let fw = super::firewall_nft::load_firewall_config();
    if fw.enabled {
        let mut rt = super::firewall_nft::current_runtime_context();
        rt.ippt_active = ippt.enabled;
        match super::firewall_nft::apply_firewall_atomic(&fw, rt).await {
            Ok(()) => notes.push(format!("re-applied firewall for ippt={}", ippt.enabled)),
            Err(e) => notes.push(format!("warning: firewall ippt sync failed: {e}")),
        }
    }
    notes
}

/// Bind UDP `:67` on `lan_iface` and run the embedded pure-Rust DHCPv4 server loop.
pub fn spawn_dhcpv4_server() -> tokio::task::JoinHandle<()> {
    tokio::spawn(serve_forever())
}

async fn serve_forever() {
    let mut backoff = Duration::from_secs(2);
    loop {
        let cfg = load_network_config();
        if STOPPING.load(Ordering::Acquire) {
            return;
        }
        if !cfg.dhcp.enabled && !cfg.ippt.enabled {
            if dnsmasq_takeover::restore_system_dnsmasq().await {
                eprintln!("cellcored: dhcp: switched off; started dnsmasq again");
            } else if !cfg.dhcp.keep_dnsmasq
                && super::NATIVE_MODE_ACTIVE.load(Ordering::Acquire)
                && crate::paths::spawn_blocking(move || dnsmasq_takeover::try_take_over(&cfg))
                    .await
                    .unwrap_or(false)
            {
                continue;
            }
            let _ = tokio::time::timeout(Duration::from_secs(15), WAKE.notified()).await;
            continue;
        }
        disable_legacy_dnsmasq_if_needed().await;
        let Ok(sock) = bind_dhcp_socket(&cfg.lan_iface) else {
            let _ = tokio::time::timeout(backoff, WAKE.notified()).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
            continue;
        };
        backoff = Duration::from_secs(2);
        SERVING.store(true, Ordering::Release);
        let _off = ServingGuard;
        let mut buf = [0u8; 1500];
        loop {
            let received = tokio::select! {
                r = tokio::time::timeout(Duration::from_secs(10), sock.recv_from(&mut buf)) => r,
                () = WAKE.notified() => {
                    let c = load_network_config();
                    if STOPPING.load(Ordering::Acquire)
                        || (!c.dhcp.enabled && !c.ippt.enabled)
                        || c.lan_iface != cfg.lan_iface
                    {
                        break;
                    }
                    continue;
                }
            };
            match received {
                Ok(Ok((n, _src))) => {
                    let Some(req) = parse_dhcp_packet(&buf[..n]).filter(|r| r.op == 1) else {
                        continue;
                    };
                    let live_cfg = load_network_config();
                    let mac = format_mac(req.chaddr);
                    for _ in 0..3 {
                        let candidate = unproven_offer(&req, &live_cfg, &lock_state(), now_secs());
                        let Some(ip) = candidate else { break };
                        if !used_by_another(&sock, &live_cfg.lan_iface, ip, &mac).await {
                            break;
                        }
                        CONFLICTS.fetch_add(1, Ordering::Relaxed);
                        eprintln!("cellcored: dhcp: {ip} is already used by another device; offering a different address");
                        lock_state().avoid.insert(ip, now_secs() + AVOID_SECS);
                    }
                    let (reply, ippt_hook, changed) = {
                        let mut st = lock_state();
                        let before = st.leases.clone();
                        let (r, hook) = handle_dhcp_packet(&req, &live_cfg, &mut st, now_secs());
                        let changed = (st.leases != before).then(|| st.leases.values().cloned().collect::<Vec<_>>());
                        (r, hook, changed)
                    };
                    if let Some(leases) = changed {
                        persist_leases(&leases);
                    }
                    if let Some((wan_ip, mac)) = ippt_hook {
                        let iface = live_cfg.lan_iface.clone();
                        tokio::task::spawn_blocking(move || {
                            apply_ippt_netlink_hook(&iface, wan_ip, mac);
                        });
                    }
                    if let Some(rep) = reply {
                        match rep.msg_type {
                            DHCPACK => ACKS.fetch_add(1, Ordering::Relaxed),
                            DHCPNAK => NAKS.fetch_add(1, Ordering::Relaxed),
                            _ => 0,
                        };
                        let wire = encode_dhcp_reply(&rep);
                        let dst = SocketAddrV4::new(reply_address(&rep), DHCP_CLIENT_PORT);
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
}

struct ServingGuard;

impl Drop for ServingGuard {
    fn drop(&mut self) {
        SERVING.store(false, Ordering::Release);
    }
}

/// A device renewing its lease listens on the address it has, where a
/// broadcast may never reach it. Everyone else has no address yet.
pub(super) fn reply_address(rep: &DhcpPacket) -> Ipv4Addr {
    if rep.msg_type != DHCPNAK && !rep.ciaddr.is_unspecified() {
        rep.ciaddr
    } else {
        Ipv4Addr::BROADCAST
    }
}

/// Stop serving for good and give the LAN back to `dnsmasq`.
pub(super) async fn stop_and_restore_dnsmasq() -> bool {
    STOPPING.store(true, Ordering::Release);
    WAKE.notify_one();
    for _ in 0..20 {
        if !SERVING.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    dnsmasq_takeover::restore_system_dnsmasq().await
}

/// For the restore command, which runs next to the daemon: while the daemon
/// still serves the LAN, giving it back is up to the daemon.
pub(super) async fn restore_dnsmasq_if_unserved() -> bool {
    let free = std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DHCP_SERVER_PORT)).is_ok();
    free && dnsmasq_takeover::restore_system_dnsmasq().await
}

/// Who serves the LAN, for the console.
fn server_status(cfg: &NetworkConfig, st: &DhcpServerState) -> serde_json::Value {
    let lan_ip = cfg.lan_ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
    let (dns, source) = resolve_dns_v4(cfg, lan_ip, &st.carrier_dns);
    let ours = cfg.dhcp.enabled || cfg.ippt.enabled;
    serde_json::json!({
        "serving": SERVING.load(Ordering::Relaxed),
        "dnsServers": if ours { dns } else { Vec::new() },
        "dnsSource": if ours { source } else { DnsSource::None },
        "dnsmasqInstalled": dnsmasq_takeover::is_installed(),
        "dnsmasqReplaced": dnsmasq_takeover::is_replaced(),
        "dnsmasqKeptBecause": if ours { Vec::new() } else { dnsmasq_takeover::blockers() },
        "conflicts": CONFLICTS.load(Ordering::Relaxed),
    })
}

/// Tied to its interface before the port is taken, so several of them can serve side by side.
pub(super) fn bind_dhcp_socket(lan_iface: &str) -> Result<UdpSocket, String> {
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if raw < 0 {
        return Err(format!("UDP socket: {}", std::io::Error::last_os_error()));
    }
    let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(raw) };
    std_sock.set_broadcast(true).map_err(|e| format!("SO_BROADCAST: {e}"))?;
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
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = DHCP_SERVER_PORT.to_be();
    let rc = unsafe {
        libc::bind(raw, (&raw const addr).cast(), std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
    };
    if rc != 0 {
        return Err(format!("bind UDP :{DHCP_SERVER_PORT} on {lan_iface}: {}", std::io::Error::last_os_error()));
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
    let (leases, learned, (wan_ip, held), server_info) = {
        let st = lock_state();
        let now = now_secs();
        let active: Vec<DhcpLease> = st
            .leases
            .values()
            .filter(|l| l.expires_at > now)
            .cloned()
            .collect();
        (active, st.learned_ippt_mac.clone(), (st.live_ippt.wan_ipv4, st.live_ippt.held), server_status(&cfg, &st))
    };
    ok(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "leases": leases,
        "server": server_info,
        "ipptStatus": {
            "enabled": cfg.ippt.enabled,
            "configuredMac": cfg.ippt.mac,
            "learnedMac": learned,
            "wanIpv4": wan_ip,
            "wanIpv4Held": held,
        },
    }))
}

pub async fn put_lan(State(ctx): State<HttpCtx>, Json(body): Json<serde_json::Value>) -> Response {
    let mut cfg: NetworkConfig = match crate::admin::whole_config::<NetworkConfig, _>(&body, &[]) {
        Ok(c) => c,
        Err(e) => return bad(e),
    };
    if let Err(e) = validate_network_config(&cfg) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let prev = load_network_config();
    if cfg.lan_iface != prev.lan_iface {
        let name = cfg.lan_iface.clone();
        let found = crate::paths::spawn_blocking(move || netlink::list_links().map(|l| l.iter().any(|l| l.name == name))).await;
        if !matches!(found, Ok(Ok(true))) {
            return bad(format!("There is no network interface called {}", cfg.lan_iface));
        }
    }
    // Switching it off means `dnsmasq` stays, also after the next restart.
    cfg.dhcp.keep_dnsmasq = !cfg.dhcp.enabled && (prev.dhcp.enabled || prev.dhcp.keep_dnsmasq || cfg.dhcp.keep_dnsmasq);
    let mut notes = match crate::paths::spawn_blocking({
        let (old, c) = (prev.clone(), cfg.clone());
        move || {
            remove_stale_routes(&old, &c);
            reconcile_lan_netlink(&c)
        }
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
    if let Ok(ip) = cfg.lan_ip.trim().parse::<Ipv4Addr>() {
        crate::http::listen_on_lan(ip);
    }
    if cfg.dns_servers != prev.dns_servers {
        // The packet settings form shows this copy.
        let list = cfg.dns_servers.clone();
        let snap = {
            let mut s = ctx.app.settings.write().await;
            s.custom_dns = (!list.is_empty()).then_some(list);
            s.clone()
        };
        if let Err(e) = crate::state::save_json_atomic_async(crate::handlers::SETTINGS_JSON_PATH, snap, 0o600).await {
            notes.push(format!("warning: the DNS servers were not saved to the settings: {e}"));
        }
    }
    let ippt_changed = cfg.ippt.enabled != prev.ippt.enabled
        || !cfg.ippt.mac.trim().eq_ignore_ascii_case(prev.ippt.mac.trim());
    if ippt_changed {
        notes.extend(sync_ippt_to_dataplane_and_firewall(&cfg.ippt).await);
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
    let prev = load_network_config();
    let mut cfg = prev.clone();
    if let Some(slot) = cfg.static_routes.iter_mut().find(|r| r.id == route.id) {
        *slot = route.clone();
    } else {
        cfg.static_routes.push(route.clone());
    }
    if let Err(e) = validate_network_config(&cfg) {
        return bad(e);
    }
    if let Err(e) = save_network_config(&cfg) {
        return server(e);
    }
    remove_stale_routes(&prev, &cfg);
    let notes = match reconcile_lan_netlink(&cfg) {
        Ok(n) => n,
        Err(e) => return server(e),
    };
    audit(&ctx, format!("lan: upsert static-route {} ({})", route.id, route.target));
    ok(serde_json::json!({ "status": "ok", "route": route, "notes": notes }))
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

/// Not part of `validate_network_config`: a stored reservation that fails this must not keep
/// the whole LAN setup from loading.
fn check_reservation_address(res: &DhcpReservation, cfg: &NetworkConfig) -> Result<(), String> {
    let ip = parse_ipv4(res.ip.trim()).ok_or_else(|| format!("invalid address {:?}", res.ip))?;
    let lan_ip = parse_ipv4(cfg.lan_ip.trim()).ok_or("the LAN has no address")?;
    if !ipv4_in_subnet(ip, lan_ip, cfg.lan_prefix) {
        return Err(format!("{ip} is outside the local network {lan_ip}/{}", cfg.lan_prefix));
    }
    if ip == lan_ip {
        return Err(format!("{ip} is this gateway's own address"));
    }
    if let Some(other) = cfg.dhcp.reservations.iter().find(|r| r.id != res.id && parse_ipv4(r.ip.trim()) == Some(ip)) {
        return Err(format!("{ip} is already reserved for {}", other.mac));
    }
    Ok(())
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
    if let Err(e) = check_reservation_address(&res, &cfg) {
        return bad(e);
    }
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
            classless_lan: None,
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

    fn pool_cfg() -> NetworkConfig {
        let mut cfg = NetworkConfig { lan_ip: "192.168.50.1".into(), lan_prefix: 24, ..Default::default() };
        cfg.dhcp.enabled = true;
        cfg.dhcp.start_ip = "192.168.50.100".into();
        cfg.dhcp.end_ip = "192.168.50.102".into();
        cfg
    }

    #[test]
    fn devices_are_never_sent_to_a_gateway_that_answers_no_dns() {
        let mut cfg = pool_cfg();
        let mut st = DhcpServerState::default();
        let ask = make_client_pkt(DHCPDISCOVER, [2, 0, 0, 0, 0, 1], None);
        let offer = |cfg: &NetworkConfig, st: &mut DhcpServerState| handle_dhcp_packet(&ask, cfg, st, 1_000).0.unwrap();
        // Nothing known yet: no DNS server, and ask again soon.
        let o = offer(&cfg, &mut st);
        assert_eq!((o.dns_servers.len(), o.lease_secs), (0, Some(NO_DNS_LEASE_SECS)));
        st.carrier_dns = vec![Ipv4Addr::new(192, 0, 0, 30)];
        let o = offer(&cfg, &mut st);
        assert_eq!((o.dns_servers, o.lease_secs), (st.carrier_dns.clone(), Some(CARRIER_DNS_LEASE_SECS)));
        // Our own address is no DNS server; a configured one wins and lasts.
        cfg.dhcp.dns_servers = vec!["192.168.50.1".into(), "9.9.9.9".into()];
        cfg.dns_servers = vec!["9.9.9.9".into()];
        let o = offer(&cfg, &mut st);
        assert_eq!((o.dns_servers, o.lease_secs), (vec![Ipv4Addr::new(9, 9, 9, 9)], Some(43_200)));
    }

    #[test]
    fn renewals_are_answered_where_the_device_listens() {
        let cfg = pool_cfg();
        let mut st = DhcpServerState::default();
        let mac = [2, 0, 0, 0, 0, 1];
        let ip = Ipv4Addr::new(192, 168, 50, 100);
        let (first, _) = handle_dhcp_packet(&make_client_pkt(DHCPREQUEST, mac, Some(ip)), &cfg, &mut st, 1_000);
        assert_eq!(reply_address(&first.unwrap()), Ipv4Addr::BROADCAST);
        let mut renew = make_client_pkt(DHCPREQUEST, mac, None);
        renew.ciaddr = ip;
        let (ack, _) = handle_dhcp_packet(&renew, &cfg, &mut st, 1_100);
        let ack = ack.unwrap();
        assert_eq!((ack.msg_type, reply_address(&ack)), (DHCPACK, ip));
        // Refused: it has to start over, so everybody hears it.
        renew.ciaddr = Ipv4Addr::new(10, 0, 0, 9);
        let (nak, _) = handle_dhcp_packet(&renew, &cfg, &mut st, 1_200);
        let nak = nak.unwrap();
        assert_eq!((nak.msg_type, reply_address(&nak)), (DHCPNAK, Ipv4Addr::BROADCAST));
    }

    #[test]
    fn an_address_in_use_is_avoided_until_nothing_else_is_left() {
        let cfg = pool_cfg();
        let mut st = DhcpServerState::default();
        let a = [2, 0, 0, 0, 0, 1];
        let first = Ipv4Addr::new(192, 168, 50, 100);
        let offer = |st: &mut DhcpServerState, now| {
            handle_dhcp_packet(&make_client_pkt(DHCPDISCOVER, a, Some(first)), &cfg, st, now).0.unwrap().yiaddr
        };
        assert_eq!(unproven_offer(&make_client_pkt(DHCPDISCOVER, a, None), &cfg, &st, 1_000), Some(first));
        assert_eq!(offer(&mut st, 1_000), first);
        handle_dhcp_packet(&make_client_pkt(DHCPDECLINE, a, Some(first)), &cfg, &mut st, 1_000);
        assert_eq!(offer(&mut st, 1_001), Ipv4Addr::new(192, 168, 50, 101));
        assert_eq!(offer(&mut st, 1_000 + AVOID_SECS), first);
        for ip in 101..=102 {
            st.avoid.insert(Ipv4Addr::new(192, 168, 50, ip), 9_000);
        }
        st.avoid.insert(first, 9_000);
        assert_eq!(offer(&mut st, 2_000), first, "better than no address");
        // A device with a lease is not probed again.
        handle_dhcp_packet(&make_client_pkt(DHCPREQUEST, a, Some(first)), &cfg, &mut st, 2_000);
        assert_eq!(unproven_offer(&make_client_pkt(DHCPDISCOVER, a, None), &cfg, &st, 2_001), None);

        let arp = "IP address HW type Flags HW address Mask Device\n192.168.50.100 0x1 0x2 02:00:00:00:00:AA * br-lan\n192.168.50.101 0x1 0x0 00:00:00:00:00:00 * br-lan\n192.168.50.102 0x1 0x2 02:00:00:00:00:bb * eth9\n";
        assert_eq!(arp_owner(arp, "br-lan", first).as_deref(), Some("02:00:00:00:00:aa"));
        assert_eq!(arp_owner(arp, "br-lan", Ipv4Addr::new(192, 168, 50, 101)), None);
        assert_eq!(arp_owner(arp, "br-lan", Ipv4Addr::new(192, 168, 50, 102)), None);
    }

    #[test]
    fn leases_follow_the_clock_when_it_is_set() {
        let cfg = pool_cfg();
        let mut st = DhcpServerState { carrier_dns: vec![Ipv4Addr::new(9, 9, 9, 9)], ..Default::default() };
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        st.follow_clock(1_000, t0);
        let ip = Ipv4Addr::new(192, 168, 50, 100);
        handle_dhcp_packet(&make_client_pkt(DHCPREQUEST, [2, 0, 0, 0, 0, 1], Some(ip)), &cfg, &mut st, 1_000);
        st.follow_clock(1_010, at(10));
        assert_eq!(st.leases["02:00:00:00:00:01"].expires_at, 1_000 + 3_600);
        // Ten days forward, then back.
        st.follow_clock(865_020, at(20));
        assert_eq!(st.leases["02:00:00:00:00:01"].expires_at, 865_000 + 3_600);
        st.follow_clock(1_030, at(30));
        assert_eq!(st.leases["02:00:00:00:00:01"].expires_at, 1_000 + 3_600);
    }

    #[test]
    fn device_names_are_cleaned() {
        assert_eq!(clean_hostname("my <b>phone</b>\u{7}"), "mybphoneb");
        assert_eq!(clean_hostname(&"a".repeat(200)).len(), 63);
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
            ..Default::default()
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
        // ... and the way to the gateway's own LAN.
        assert_eq!(parsed.classless_lan, Some((Ipv4Addr::new(192, 168, 50, 0), 24)));
        assert!(wire.windows(15).any(|w| w == [121, 13, 0, 192, 168, 50, 1, 24, 192, 168, 50, 192, 168, 50, 1]));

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

        // The link goes down: the device keeps the address, and has it when the link is back.
        let carrier = Ipv4Addr::new(198, 51, 100, 77);
        let (t0, dns) = (Instant::now(), st.live_ippt.wan_dns.clone());
        let live = st.live_ippt.clone();
        st.live_ippt = live.next(None, vec![], true, false, t0);
        assert!(st.live_ippt.held && st.live_ippt.wan_dns == dns);
        assert_eq!(handle_dhcp_packet(&make_client_pkt(DHCPREQUEST, mac_b, Some(carrier)), &cfg, &mut st, now).0.unwrap().msg_type, DHCPACK);
        let day = st.live_ippt.next(None, vec![], true, false, t0 + Duration::from_secs(86_400));
        assert_eq!(day.wan_ipv4, Some(carrier));
        // The next session's address counts, whatever it is.
        let other = Ipv4Addr::new(198, 51, 100, 78);
        assert_eq!((day.next(Some(other), vec![], true, true, t0).wan_ipv4, day.next(Some(other), vec![], true, true, t0).held), (Some(other), false));
        // Only IPv6 comes back: two minutes for IPv4, then the way is free for translation.
        let v6 = day.next(None, vec![], true, true, t0);
        assert_eq!(v6.next(None, vec![], true, true, t0 + Duration::from_secs(119)).wan_ipv4, Some(carrier));
        assert_eq!(v6.next(None, vec![], true, true, t0 + Duration::from_secs(120)).wan_ipv4, None);
        // Passthrough switched off: nothing is kept for the next time.
        assert_eq!(day.next(None, vec![], false, false, t0).wan_ipv4, None);

        // No address known yet, after a start for example: a renewal is refused, and the device
        // gets a LAN address for a minute, so the gateway stays reachable from behind it. Nobody
        // else gets one.
        cfg.lan_prefix = 24;
        cfg.dhcp.enabled = true;
        cfg.dhcp.start_ip = "192.168.50.10".into();
        cfg.dhcp.end_ip = "192.168.50.20".into();
        st.live_ippt.wan_ipv4 = None;
        let ask = |st: &mut DhcpServerState, cfg: &NetworkConfig, kind, mac, ip| handle_dhcp_packet(&make_client_pkt(kind, mac, ip), cfg, st, now).0;
        assert_eq!(ask(&mut st, &cfg, DHCPREQUEST, mac_b, Some(carrier)).unwrap().msg_type, DHCPNAK);
        let lan = ask(&mut st, &cfg, DHCPDISCOVER, mac_b, None).expect("a LAN address");
        assert_eq!((lan.yiaddr.octets()[..3].to_vec(), lan.lease_secs), (vec![192, 168, 50], Some(60)));
        assert_eq!(ask(&mut st, &cfg, DHCPREQUEST, mac_b, Some(lan.yiaddr)).unwrap().msg_type, DHCPACK);
        assert!(ask(&mut st, &cfg, DHCPDISCOVER, mac_a, None).is_none());
        // And back again.
        st.live_ippt.wan_ipv4 = Some(carrier);
        assert_eq!(ask(&mut st, &cfg, DHCPREQUEST, mac_b, Some(lan.yiaddr)).unwrap().msg_type, DHCPNAK);
        assert_eq!(ask(&mut st, &cfg, DHCPDISCOVER, mac_b, None).unwrap().yiaddr, carrier);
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
                ..Default::default()
            },
            NetlinkRoute {
                family: libc::AF_INET as u8,
                dst: "192.168.120.0/24".into(),
                dst_len: 24,
                gateway: Some("192.168.100.2".into()),
                oif: Some(3),
                table: TABLE_MAIN,
                priority: Some(5),
                ..Default::default()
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

    #[test]
    fn default_pool_derives_in_subnet_ranges_across_prefixes() {
        assert_eq!(
            default_pool_for_lan("192.168.100.1", 22),
            ("192.168.100.100".into(), "192.168.100.200".into())
        );
        assert_eq!(
            default_pool_for_lan("10.50.10.1", 24),
            ("10.50.10.100".into(), "10.50.10.200".into())
        );
        let (s28, e28) = default_pool_for_lan("192.168.100.1", 28);
        assert_eq!(s28, "192.168.100.2");
        assert_eq!(e28, "192.168.100.14");
        let (s30, e30) = default_pool_for_lan("192.168.100.1", 30);
        assert_eq!(s30, "192.168.100.2");
        assert_eq!(e30, "192.168.100.2");
        assert_eq!(
            default_pool_for_lan("not-an-ip", 24),
            ("192.168.1.100".into(), "192.168.1.200".into())
        );
    }

    #[test]
    fn a_changed_or_disabled_route_is_taken_back() {
        let route = |id: &str, target: &str, enabled| StaticRoute {
            id: id.into(),
            name: String::new(),
            target: target.into(),
            gateway: Some("192.168.1.2".into()),
            interface: None,
            metric: None,
            enabled,
        };
        let with = |routes: Vec<StaticRoute>| NetworkConfig { static_routes: routes, ..NetworkConfig::default() };
        let prev = with(vec![
            route("same", "10.1.0.0/16", true),
            route("moved", "10.2.0.0/16", true),
            route("off", "10.3.0.0/16", true),
            route("never-on", "10.4.0.0/16", false),
            route("deleted", "10.5.0.0/16", true),
        ]);
        let next = with(vec![
            route("same", "10.1.0.0/16", true),
            route("moved", "10.20.0.0/16", true),
            route("off", "10.3.0.0/16", false),
        ]);
        let ids: Vec<&str> = stale_routes(&prev, &next).iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["moved", "off", "deleted"]);
    }

    #[test]
    fn a_reservation_needs_a_free_address_in_the_local_network() {
        let res = |id: &str, ip: &str| DhcpReservation {
            id: id.into(),
            mac: "02:00:00:00:00:01".into(),
            ip: ip.into(),
            hostname: String::new(),
        };
        let mut cfg = NetworkConfig { lan_ip: "192.168.1.1".into(), lan_prefix: 24, ..NetworkConfig::default() };
        cfg.dhcp.reservations = vec![res("a", "192.168.1.50")];
        assert!(check_reservation_address(&res("b", "192.168.1.51"), &cfg).is_ok());
        // changing a reservation without moving it
        assert!(check_reservation_address(&res("a", "192.168.1.50"), &cfg).is_ok());
        assert!(check_reservation_address(&res("b", "192.168.1.50"), &cfg).unwrap_err().contains("already reserved"));
        assert!(check_reservation_address(&res("b", "192.168.2.9"), &cfg).unwrap_err().contains("outside"));
        assert!(check_reservation_address(&res("b", "192.168.1.1"), &cfg).unwrap_err().contains("own address"));
    }

    #[test]
    fn sanitize_network_config_is_idempotent_and_preserves_lan_routes_and_reservations() {
        let mut cfg = NetworkConfig {
            lan_iface: "br-lan".into(),
            lan_ip: "192.168.100.1".into(),
            lan_prefix: 22,
            dns_servers: vec!["1.1.1.1".into()],
            static_routes: vec![
                StaticRoute {
                    id: "uci-rt-1".into(),
                    name: "Mgmt net 1".into(),
                    target: "10.20.0.0/16".into(),
                    gateway: Some("192.168.100.2".into()),
                    interface: Some("lan".into()),
                    metric: Some(10),
                    enabled: true,
                },
                StaticRoute {
                    id: "uci-rt-2".into(),
                    name: "Mgmt net 2".into(),
                    target: "172.16.10.0/24".into(),
                    gateway: Some("192.168.100.2".into()),
                    interface: Some("lan".into()),
                    metric: None,
                    enabled: true,
                },
                StaticRoute {
                    id: "uci-rt-3".into(),
                    name: "QCMAP wan dummy".into(),
                    target: "0.0.0.0/0".into(),
                    gateway: None,
                    interface: Some("wan".into()),
                    metric: None,
                    enabled: true,
                },
                StaticRoute {
                    id: "uci-rt-4".into(),
                    name: "QCMAP wan_v6 dummy".into(),
                    target: "::/0".into(),
                    gateway: Some("fe80::1".into()),
                    interface: Some("wan_v6".into()),
                    metric: None,
                    enabled: true,
                },
                StaticRoute {
                    id: "uci-rt-5".into(),
                    name: "MHI dummy".into(),
                    target: "10.0.0.0/8".into(),
                    gateway: None,
                    interface: Some("mhi0".into()),
                    metric: None,
                    enabled: true,
                },
                StaticRoute {
                    id: "uci-rt-6".into(),
                    name: "Broken bare v6 host".into(),
                    target: "2001:db8::5/32".into(),
                    gateway: Some("fe80::2".into()),
                    interface: Some("lan".into()),
                    metric: None,
                    enabled: true,
                },
                StaticRoute {
                    id: "uci-rt-7".into(),
                    name: "Valid v6 prefix".into(),
                    target: "2001:db8::/32".into(),
                    gateway: Some("fe80::2".into()),
                    interface: Some("lan".into()),
                    metric: None,
                    enabled: true,
                },
            ],
            dhcp: DhcpConfig {
                enabled: false,
                start_ip: "192.168.1.100".into(),
                end_ip: "192.168.1.200".into(),
                lease_secs: 43_200,
                dns_servers: Vec::new(),
                domain: "lan".into(),
                reservations: vec![DhcpReservation {
                    id: "uci-res-0".into(),
                    mac: "02:aa:bb:cc:dd:ee".into(),
                    ip: "192.168.100.10".into(),
                    hostname: "host01".into(),
                }],
                keep_dnsmasq: false,
            },
            ippt: IpptLanConfig::default(),
        };

        assert!(sanitize_network_config(&mut cfg));
        assert!(!sanitize_network_config(&mut cfg), "second pass must be a no-op");

        assert_eq!(cfg.lan_ip, "192.168.100.1");
        assert_eq!(cfg.lan_prefix, 22);
        assert!(!cfg.dhcp.enabled);
        assert_eq!(cfg.dhcp.start_ip, "192.168.100.100");
        assert_eq!(cfg.dhcp.end_ip, "192.168.100.200");
        assert_eq!(cfg.dhcp.reservations.len(), 1);
        assert_eq!(cfg.dhcp.reservations[0].hostname, "host01");

        let ids: Vec<&str> = cfg.static_routes.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["uci-rt-1", "uci-rt-2", "uci-rt-7"]);
        for r in &cfg.static_routes {
            assert_eq!(r.interface.as_deref(), Some("br-lan"));
        }
        assert!(validate_network_config(&cfg).is_ok());
    }

    #[tokio::test]
    async fn load_network_config_sanitizes_stale_file_once_on_disk() {
        let sbx = crate::paths::TestSandbox::new("dhcp-lan-sanitize-load");
        let stale = serde_json::json!({
            "lanIface": "br-lan",
            "lanIp": "192.168.100.1",
            "lanPrefix": 22,
            "dnsServers": [],
            "staticRoutes": [
                { "id": "uci-rt-0", "name": "Mgmt", "target": "10.20.0.0/16", "gateway": "192.168.100.2", "interface": "lan", "enabled": true },
                { "id": "uci-rt-1", "name": "Dummy", "target": "0.0.0.0/0", "gateway": null, "interface": "waneth0", "enabled": true }
            ],
            "dhcp": {
                "enabled": false,
                "startIp": "192.168.1.100",
                "endIp": "192.168.1.200",
                "leaseSecs": 43200,
                "dnsServers": [],
                "domain": "lan",
                "reservations": [
                    { "id": "uci-res-0", "mac": "02:aa:bb:cc:dd:ee", "ip": "192.168.100.5", "hostname": "switch01" }
                ]
            },
            "ippt": { "enabled": false, "mac": "auto", "leaseSecs": 90 }
        });
        sbx.write(NETWORK_CONFIG_PATH, serde_json::to_string_pretty(&stale).unwrap());

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let loaded = load_network_config();
                assert_eq!(loaded.static_routes.len(), 1);
                assert_eq!(loaded.static_routes[0].interface.as_deref(), Some("br-lan"));
                assert_eq!(loaded.dhcp.start_ip, "192.168.100.100");
                assert_eq!(loaded.dhcp.end_ip, "192.168.100.200");
                assert_eq!(loaded.dhcp.reservations.len(), 1);

                // Re-read raw JSON on disk to confirm sanitized version was persisted.
                let disk_raw = fs::read_to_string(crate::paths::p(NETWORK_CONFIG_PATH)).unwrap();
                let mut disk_cfg: NetworkConfig = serde_json::from_str(&disk_raw).unwrap();
                assert!(!sanitize_network_config(&mut disk_cfg));
            })
            .await;
    }

    #[test]
    fn validate_network_config_enforces_dhcp_pool_in_subnet() {
        let mut cfg = NetworkConfig {
            lan_iface: "br-lan".into(),
            lan_ip: "192.168.100.1".into(),
            lan_prefix: 22,
            ..Default::default()
        };
        cfg.dhcp.enabled = true;
        // Stale 192.168.1.x pool is outside 192.168.100.0/22 -> rejected
        cfg.dhcp.start_ip = "192.168.1.100".into();
        cfg.dhcp.end_ip = "192.168.1.200".into();
        assert!(validate_network_config(&cfg).is_err());

        // Network address rejected
        cfg.dhcp.start_ip = "192.168.100.0".into();
        cfg.dhcp.end_ip = "192.168.100.50".into();
        assert!(validate_network_config(&cfg).is_err());

        // Broadcast address rejected
        cfg.dhcp.start_ip = "192.168.103.200".into();
        cfg.dhcp.end_ip = "192.168.103.255".into();
        assert!(validate_network_config(&cfg).is_err());

        // Valid /22 pool accepted
        cfg.dhcp.start_ip = "192.168.100.100".into();
        cfg.dhcp.end_ip = "192.168.103.250".into();
        assert!(validate_network_config(&cfg).is_ok());
    }

    #[test]
    fn proc_udp_port67_parser_and_dns_only_args_builder() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 11111 2 00000000 0
   1: 00000000:0043 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 22222 2 00000000 0
";
        let inodes = parse_proc_udp_port_inodes(sample, 67);
        assert_eq!(inodes.len(), 1);
        assert!(inodes.contains(&22222));

        let qcmap_args = vec![
            "/usr/sbin/dnsmasq".into(),
            "--interface=br-lan".into(),
            "--dhcp-range=192.168.100.100,192.168.100.200,12h".into(),
            "--dhcp-leasefile=/tmp/dhcp.leases".into(),
            "-C".into(),
            "/var/run/dnsmasq.conf".into(),
            "--resolv-file=/tmp/resolv.conf.auto".into(),
        ];
        let dns_only = build_dns_only_args(&qcmap_args, "br-lan").expect("DNS-only args");
        assert!(dns_only.contains(&"--interface=br-lan".to_string()));
        assert!(dns_only.contains(&"--resolv-file=/tmp/resolv.conf.auto".to_string()));
        assert!(dns_only.contains(&"--conf-file=/dev/null".to_string()));
        assert!(dns_only.contains(&"--no-dhcp-interface=br-lan".to_string()));
        assert!(!dns_only.iter().any(|a| a.contains("dhcp-range") || a.contains("dhcp-leasefile")));

        let dhcp_only_args = vec!["/usr/sbin/dnsmasq".into(), "--port=0".into(), "--dhcp-range=10.0.0.10,10.0.0.20".into()];
        assert!(build_dns_only_args(&dhcp_only_args, "br-lan").is_none());
    }

    #[tokio::test]
    async fn sync_ippt_updates_dataplane_json_for_auto_and_explicit_mac() {
        let _hub_guard = super::super::HUB_TEST_LOCK.lock().await;
        let prev_cfg = super::super::hub().config.read().await.clone();
        *super::super::hub().config.write().await = super::super::DataplaneConfig::default();
        let sbx = crate::paths::TestSandbox::new("dhcp-lan-ippt-sync");
        // Disable firewall in sandbox so test focuses cleanly on dataplane.json sync
        sbx.write(
            super::super::firewall_nft::FIREWALL_CONFIG_PATH,
            r#"{"enabled":false}"#,
        );
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let ippt_auto = IpptLanConfig {
                    enabled: true,
                    mac: "auto".into(),
                    lease_secs: 90,
                };
                let _ = sync_ippt_to_dataplane_and_firewall(&ippt_auto).await;
                let dp = super::super::load_config();
                assert!(dp.ippt);
                assert_eq!(dp.ippt_mac, None);

                let ippt_mac = IpptLanConfig {
                    enabled: true,
                    mac: "02:AA:BB:CC:DD:EE".into(),
                    lease_secs: 90,
                };
                let _ = sync_ippt_to_dataplane_and_firewall(&ippt_mac).await;
                let dp2 = super::super::load_config();
                assert!(dp2.ippt);
                assert_eq!(dp2.ippt_mac.as_deref(), Some("02:aa:bb:cc:dd:ee"));
            })
            .await;
        *super::super::hub().config.write().await = prev_cfg;
    }

    /// The whole server against a real kernel and real sockets. Needs its own
    /// network namespace; run with `scripts/tests/test-lan-ra.sh`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs a private network namespace"]
    async fn a_linux_host_gets_and_keeps_an_address() {
        assert_eq!(std::env::var("CELLCORE_NETNS_TEST").as_deref(), Ok("1"));
        // Asks for an address, renews it on a socket bound to that address (as
        // systemd-networkd does), and prints what it was given.
        const CLIENT: &str = r#"
import socket, struct, subprocess
link = subprocess.check_output(['ip', '-o', 'link', 'show', 'dev0'], text=True)
mac = bytes.fromhex(link.split('link/ether ')[1].split()[0].replace(':', ''))
def sock(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'dev0')
    s.settimeout(3)
    s.bind((addr, 68))
    return s
def ask(s, kind, dst, ciaddr='0.0.0.0', opts=b''):
    p = struct.pack('!BBBBIHH4s4s4s4s16s192x', 1, 1, 6, 0, 7, 0, 0, socket.inet_aton(ciaddr), bytes(4), bytes(4), bytes(4), mac)
    s.sendto(p + bytes([99, 130, 83, 99, 53, 1, kind]) + opts + b'\xff', (dst, 67))
    r = s.recv(1500)
    o, i = {}, 240
    while r[i] != 255:
        if r[i] == 0: i += 1; continue
        o[r[i]] = r[i + 2:i + 2 + r[i + 1]]; i += 2 + r[i + 1]
    return o[53][0], socket.inet_ntoa(r[16:20]), o
s = sock('')
k, ip, o = ask(s, 1, '255.255.255.255')
assert k == 2, k
k, ip, o = ask(s, 3, '255.255.255.255', opts=bytes([50, 4]) + socket.inet_aton(ip) + bytes([54, 4]) + o[54])
assert k == 5, k
s.close()
subprocess.check_call(['ip', 'addr', 'replace', ip + '/24', 'dev', 'dev0'])
k, again, o2 = ask(sock(ip), 3, '192.168.50.1', ciaddr=ip)
assert (k, again) == (5, ip), (k, again)
print(ip, socket.inet_ntoa(o[6]), struct.unpack('!I', o[51])[0], socket.inet_ntoa(o[3]))
"#;
        let sbx = crate::paths::TestSandbox::new("dp_dhcp_netns");
        let sh = |cmd: &str| {
            let o = std::process::Command::new("sh").args(["-c", cmd]).output().unwrap();
            assert!(o.status.success(), "{cmd}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        sbx.write("/client.py", CLIENT);
        let client = sbx.root.join("client.py");
        std::os::unix::fs::symlink("/proc", sbx.root.join("proc")).unwrap();
        let spawn_ns = || std::process::Command::new("unshare").args(["-n", "sleep", "120"]).spawn().unwrap();
        let (mut a, mut b) = (spawn_ns(), spawn_ns());
        std::thread::sleep(Duration::from_millis(500));
        sh("ip link set lo up; ip link add br-lan type bridge && ip link set br-lan up && ip addr add 192.168.50.1/24 dev br-lan");
        // Without an address, only a raw socket gets past the reverse path filter.
        for (n, pid) in [a.id(), b.id()].into_iter().enumerate() {
            sh(&format!(
                "ip link add p{n} type veth peer name dev0 netns {pid} && ip link set p{n} master br-lan up && nsenter -t {pid} -n sh -c 'for f in all dev0; do echo 0 > /proc/sys/net/ipv4/conf/$f/rp_filter; done; ip link set lo up; ip link set dev0 up'"
            ));
        }
        // Somebody set the first address of the pool by hand.
        sh(&format!("nsenter -t {} -n ip addr add 192.168.50.100/24 dev dev0", b.id()));
        std::thread::sleep(Duration::from_secs(1));

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                save_network_config(&pool_cfg()).unwrap();
                update_live_ippt_wan(None, vec![Ipv4Addr::new(192, 0, 0, 30)]);
                let env = sbx.env();
                let task = tokio::spawn(crate::paths::TEST_ENV.scope(env, serve_forever()));
                for _ in 0..40 {
                    if metrics().serving { break; }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let run_client = || {
                    let cmd = format!("nsenter -t {} -n python3 -I {}", a.id(), client.display());
                    tokio::task::spawn_blocking(move || {
                        let o = std::process::Command::new("sh").args(["-c", &cmd]).output().unwrap();
                        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
                    })
                };
                let (ok, out, err) = run_client().await.unwrap();
                assert!(ok, "{err}");
                assert_eq!(out.trim(), "192.168.50.101 192.0.0.30 3600 192.168.50.1");
                let m = metrics();
                assert_eq!((m.leases, m.acks, m.conflicts), (1, 2, 1), "{m:?}");
                // Same device, same address.
                assert!(run_client().await.unwrap().1.starts_with("192.168.50.101 "));
                // Told to stop, it frees the port at once.
                stop_and_restore_dnsmasq().await;
                assert!(!metrics().serving);
                assert!(std::net::UdpSocket::bind("0.0.0.0:67").is_ok());
                let _ = task.await;
            })
            .await;
        for c in [&mut a, &mut b] {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
