//! Self-contained atomic `table inet cellcore` nftables firewall.
//!
//! Replaces OpenWrt `fw4` / `/etc/config/firewall` on both OpenWrt and Yocto
//! Linux modems with a single declarative `/etc/cellcore/firewall.json` store
//! validated via `nft -c -f -` before atomic `nft -f -` commit.

use std::{
    collections::HashSet,
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::{Mutex, OnceLock},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    response::Response,
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use tokio::task::AbortHandle;

use crate::{
    admin::{
        audit, bad,
        exec::{ExecOpts, KIB, run},
        mutate_lock, ok, server,
        validate::{is_ip_or_cidr, is_label, is_port_spec, parse_ipv4},
    },
    auth::now_secs,
    http::HttpCtx,
};

pub const FIREWALL_CONFIG_PATH: &str = "/etc/cellcore/firewall.json";
const DEFAULT_REVERT_SECS: u64 = 60;
const WAN_IFACES_NFT: &str = "{ \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" }";
const WAN_MGMT_GUARD_IFACES_NFT: &str = "{ \"rmnet*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" }";
const LAN_IFACES_NFT: &str =
    "{ \"br-lan\", \"br-lan*\", \"eth0\", \"eth0.*\", \"eth1\", \"eth1.*\", \"eth2\", \"eth2.*\", \"rndis0\", \"ecm0\" }";
const TUNNEL_IFACES_NFT: &str = "{ \"tailscale0\", \"wg*\", \"warp*\" }";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortForward {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `"tcp"`, `"udp"`, or `"both"`.
    pub proto: String,
    #[serde(default)]
    pub src_cidr: Option<String>,
    /// Single port (`"443"`) or inclusive range (`"8000-8100"`).
    pub external_port: String,
    pub internal_ip: String,
    /// Optional target port (defaults to `external_port` when omitted or empty).
    #[serde(default)]
    pub internal_port: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `"wan_in"`, `"wan_forward"` (IPv6 to a LAN device), `"lan_forward"`, or `"wan_out"`.
    pub direction: String,
    /// `"tcp"`, `"udp"`, `"both"`, `"icmp"`, `"icmpv6"`, or `"any"`.
    #[serde(default = "default_any")]
    pub proto: String,
    #[serde(default)]
    pub src_cidr: Option<String>,
    #[serde(default)]
    pub dst_cidr: Option<String>,
    #[serde(default)]
    pub dst_port: Option<String>,
    /// `"accept"`, `"drop"`, or `"reject"`.
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallConfig {
    pub enabled: bool,
    pub wan_default_drop: bool,
    pub lan_safe_guard: bool,
    pub ssh_allow_lan: bool,
    pub ssh_port: u16,
    pub tcp_mss_clamp: bool,
    pub nat_masquerade: bool,
    /// RFC 7278 stateful IPv6 `/64` LAN prefix sharing forward rules (zero NAT66).
    #[serde(default = "default_true")]
    pub ipv6_prefix_sharing: bool,
    pub dmz_ip: Option<String>,
    /// `"ipa"`, `"software"`, or `"none"`. Software `flowtable f` is ONLY emitted
    /// when `hw_offload_mode == "software"` AND IPA hardware offload is NOT active.
    pub hw_offload_mode: String,
    pub port_forwards: Vec<PortForward>,
    pub rules: Vec<FirewallRule>,
}

fn default_true() -> bool {
    true
}

fn default_any() -> String {
    "any".into()
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            wan_default_drop: true,
            lan_safe_guard: true,
            ssh_allow_lan: true,
            ssh_port: 22,
            tcp_mss_clamp: true,
            nat_masquerade: true,
            ipv6_prefix_sharing: true,
            dmz_ip: None,
            hw_offload_mode: "ipa".into(),
            port_forwards: Vec::new(),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApplyRuntimeContext {
    pub ippt_active: bool,
    pub ipa_offload_active: bool,
    pub wan_mtu: Option<u16>,
    /// Live CLAT local IPv6 address whose inbound packets are handled exclusively
    /// via `AF_PACKET` and MUST be dropped before host IPv6 input/forward so the
    /// Linux kernel never emits TCP RST / ICMPv6 Port Unreachable.
    pub active_clat_v6: Option<Ipv6Addr>,
    /// Active generic WireGuard tunnel interfaces (`wg0`..`wg3`) with `masquerade: true`.
    pub wg_masquerade_ifaces: Vec<String>,
    /// Tunnels that may carry LAN traffic, with their packet size.
    pub tunnel_mtus: Vec<(String, u16)>,
    /// LAN traffic leaves through WARP.
    pub warp_for_lan: bool,
    /// LAN traffic leaves through a Tailscale exit node.
    pub tailscale_exit_node: bool,
    /// VLAN slices, each with a way in or out of its own.
    pub slices: Vec<crate::dataplane::multipdn::SliceLinks>,
}

static ACTIVE_CLAT_V6: OnceLock<Mutex<Option<Ipv6Addr>>> = OnceLock::new();
static ACTIVE_WG_MASQUERADE: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

fn active_clat_v6_slot() -> &'static Mutex<Option<Ipv6Addr>> {
    ACTIVE_CLAT_V6.get_or_init(|| Mutex::new(None))
}

fn active_wg_masquerade_slot() -> &'static Mutex<Vec<String>> {
    ACTIVE_WG_MASQUERADE.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn set_active_clat_v6(v6: Option<Ipv6Addr>) {
    if let Ok(mut g) = active_clat_v6_slot().lock() {
        *g = v6;
    }
}

pub fn get_active_clat_v6() -> Option<Ipv6Addr> {
    active_clat_v6_slot().lock().ok().and_then(|g| *g)
}

pub fn set_wg_masquerade_ifaces(mut ifaces: Vec<String>) {
    ifaces.sort();
    ifaces.dedup();
    if let Ok(mut g) = active_wg_masquerade_slot().lock() {
        *g = ifaces;
    }
}

pub fn get_wg_masquerade_ifaces() -> Vec<String> {
    active_wg_masquerade_slot()
        .lock()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingRevertStatus {
    pub pending: bool,
    pub expires_at: Option<u64>,
    pub remaining_secs: u64,
}

struct PendingRevert {
    previous: FirewallConfig,
    expires_at: u64,
    abort: AbortHandle,
}

static PENDING_REVERT: OnceLock<Mutex<Option<PendingRevert>>> = OnceLock::new();

fn pending_slot() -> &'static Mutex<Option<PendingRevert>> {
    PENDING_REVERT.get_or_init(|| Mutex::new(None))
}

/// The policy to go back to, on disk while a change is on trial: a restart in the middle of a
/// trial means nobody kept it.
const TRIAL_PATH: &str = "/etc/cellcore/firewall-trial.json";

fn save_trial(previous: &FirewallConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(previous).map_err(|e| e.to_string())?;
    crate::state::atomic_write(Path::new(&crate::paths::p(TRIAL_PATH)), &bytes, 0o600)
        .map_err(|e| format!("the way back could not be saved, so nothing was changed: {e}"))
}

fn forget_trial() {
    let _ = fs::remove_file(crate::paths::p(TRIAL_PATH));
}

/// At start, before the firewall is applied: undo a change that was still on trial.
pub fn undo_interrupted_trial() -> bool {
    let Some(prev) = fs::read_to_string(crate::paths::p(TRIAL_PATH))
        .ok()
        .and_then(|raw| serde_json::from_str::<FirewallConfig>(&raw).ok())
    else {
        forget_trial();
        return false;
    };
    let done = save_firewall_config(&prev).is_ok();
    if done {
        forget_trial();
    }
    done
}

/// Change the stored forwards or rules. While a policy is on trial they are changed in the way
/// back as well: they are saved for good and must outlive the trial.
async fn edit_entries(edit: impl Fn(&mut FirewallConfig)) -> Result<(), Box<Response>> {
    let mut cfg = load_firewall_config();
    edit(&mut cfg);
    validate_firewall_config(&cfg).map_err(|e| Box::new(bad(e)))?;
    apply_firewall_atomic(&cfg, current_runtime_context()).await.map_err(|e| Box::new(server(e)))?;
    save_firewall_config(&cfg).map_err(|e| Box::new(server(e)))?;
    let mut g = pending_slot().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = g.as_mut() {
        edit(&mut p.previous);
        save_trial(&p.previous).map_err(|e| Box::new(server(e)))?;
    }
    Ok(())
}

pub fn pending_revert_status() -> PendingRevertStatus {
    let g = pending_slot().lock().unwrap_or_else(|e| e.into_inner());
    let now = now_secs();
    match g.as_ref() {
        Some(p) if p.expires_at > now => PendingRevertStatus {
            pending: true,
            expires_at: Some(p.expires_at),
            remaining_secs: p.expires_at.saturating_sub(now),
        },
        _ => PendingRevertStatus {
            pending: false,
            expires_at: None,
            remaining_secs: 0,
        },
    }
}

fn normalize_rule_proto(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "" | "all" | "any" => "any".into(),
        "tcp" => "tcp".into(),
        "udp" => "udp".into(),
        "both" | "tcp udp" | "udp tcp" | "tcp+udp" | "tcp/udp" | "tcpudp" => "both".into(),
        "icmp" => "icmp".into(),
        "icmpv6" | "ipv6-icmp" | "icmp6" => "icmpv6".into(),
        _ => lower,
    }
}

fn normalize_pf_proto(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "tcp" => "tcp".into(),
        "udp" => "udp".into(),
        "both" | "tcp udp" | "udp tcp" | "tcp+udp" | "tcp/udp" | "tcpudp" => "both".into(),
        _ => lower,
    }
}

fn sanitize_firewall_config(cfg: &mut FirewallConfig) {
    for r in &mut cfg.rules {
        r.proto = normalize_rule_proto(&r.proto);
        if r.dst_port.as_deref().is_some_and(|p| p.trim().is_empty()) {
            r.dst_port = None;
        }
    }
    for pf in &mut cfg.port_forwards {
        pf.proto = normalize_pf_proto(&pf.proto);
    }
}

pub fn load_firewall_config() -> FirewallConfig {
    let path = crate::paths::p(FIREWALL_CONFIG_PATH);
    let mut cfg = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<FirewallConfig>(&raw).ok())
        .unwrap_or_default();
    sanitize_firewall_config(&mut cfg);
    cfg
}

pub fn save_firewall_config(cfg: &FirewallConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("serialize firewall.json: {e}"))?;
    let path = crate::paths::p(FIREWALL_CONFIG_PATH);
    crate::state::atomic_write(Path::new(&path), &bytes, 0o600)
}

fn validate_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 48
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("invalid identifier {id:?}"));
    }
    Ok(())
}

pub fn validate_port_forward(pf: &PortForward) -> Result<(), String> {
    validate_id(&pf.id)?;
    if !is_label(&pf.name) {
        return Err(format!("invalid port forward name {:?}", pf.name));
    }
    if !matches!(pf.proto.as_str(), "tcp" | "udp" | "both") {
        return Err(format!("invalid port forward proto {:?}", pf.proto));
    }
    if let Some(ref cidr) = pf.src_cidr
        && !cidr.trim().is_empty()
        && !crate::admin::validate::is_ipv4_cidr(cidr.trim())
    {
        return Err(format!("invalid srcCidr {cidr:?}"));
    }
    if !is_port_spec(pf.external_port.trim()) {
        return Err(format!("invalid externalPort {:?}", pf.external_port));
    }
    let ip = parse_ipv4(pf.internal_ip.trim())
        .ok_or_else(|| format!("invalid internalIp {:?}", pf.internal_ip))?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast() || ip.is_multicast() {
        return Err(format!("disallowed internalIp {ip}"));
    }
    if let Some(ref ip_port) = pf.internal_port
        && !ip_port.trim().is_empty()
        && !is_port_spec(ip_port.trim())
    {
        return Err(format!("invalid internalPort {ip_port:?}"));
    }
    Ok(())
}

pub fn validate_firewall_rule(r: &FirewallRule) -> Result<(), String> {
    validate_id(&r.id)?;
    if !is_label(&r.name) {
        return Err(format!("invalid rule name {:?}", r.name));
    }
    if !matches!(r.direction.as_str(), "wan_in" | "wan_forward" | "lan_forward" | "wan_out") {
        return Err(format!("invalid rule direction {:?}", r.direction));
    }
    if !matches!(r.proto.as_str(), "tcp" | "udp" | "both" | "icmp" | "icmpv6" | "any") {
        return Err(format!("invalid rule proto {:?}", r.proto));
    }
    if let Some(ref s) = r.src_cidr
        && !s.trim().is_empty()
        && !is_ip_or_cidr(s.trim())
    {
        return Err(format!("invalid srcCidr {s:?}"));
    }
    if let Some(ref d) = r.dst_cidr
        && !d.trim().is_empty()
        && !is_ip_or_cidr(d.trim())
    {
        return Err(format!("invalid dstCidr {d:?}"));
    }
    if r.direction == "wan_forward" {
        let set = |a: &Option<String>| a.as_deref().map(str::trim).filter(|a| !a.is_empty()).map(str::to_string);
        if [set(&r.src_cidr), set(&r.dst_cidr)].iter().flatten().any(|a| !a.contains(':')) || r.proto == "icmp" {
            return Err("From the internet to a LAN device is for IPv6; use a port forward for IPv4".into());
        }
        if r.action == "accept" && set(&r.dst_cidr).is_none() {
            return Err("Name the LAN device: without a destination every device would be open to the internet".into());
        }
    }
    if let Some(ref p) = r.dst_port
        && !p.trim().is_empty()
    {
        if !matches!(r.proto.as_str(), "tcp" | "udp" | "both") {
            return Err("dstPort requires proto tcp, udp, or both".into());
        }
        if !is_port_spec(p.trim()) {
            return Err(format!("invalid dstPort {p:?}"));
        }
    }
    if !matches!(r.action.as_str(), "accept" | "drop" | "reject") {
        return Err(format!("invalid rule action {:?}", r.action));
    }
    Ok(())
}

pub fn validate_firewall_config(cfg: &FirewallConfig) -> Result<(), String> {
    if cfg.ssh_port == 0 {
        return Err("sshPort must be 1..=65535".into());
    }
    if !matches!(cfg.hw_offload_mode.as_str(), "ipa" | "software" | "none") {
        return Err(format!(
            "invalid hwOffloadMode {:?} (expected ipa, software, or none)",
            cfg.hw_offload_mode
        ));
    }
    if let Some(ref dmz) = cfg.dmz_ip
        && !dmz.trim().is_empty()
    {
        let ip = parse_ipv4(dmz.trim()).ok_or_else(|| format!("invalid dmzIp {dmz:?}"))?;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast() || ip.is_multicast() {
            return Err(format!("disallowed dmzIp {ip}"));
        }
    }
    if cfg.port_forwards.len() > 64 {
        return Err("at most 64 port forwards allowed".into());
    }
    if cfg.rules.len() > 128 {
        return Err("at most 128 firewall rules allowed".into());
    }
    let mut pf_ids = HashSet::new();
    for pf in &cfg.port_forwards {
        validate_port_forward(pf)?;
        if !pf_ids.insert(pf.id.as_str()) {
            return Err(format!("duplicate port forward id {:?}", pf.id));
        }
    }
    let mut r_ids = HashSet::new();
    for r in &cfg.rules {
        validate_firewall_rule(r)?;
        if !r_ids.insert(r.id.as_str()) {
            return Err(format!("duplicate firewall rule id {:?}", r.id));
        }
    }
    Ok(())
}

fn nft_cidr_match(field: &str, cidr: &str) -> String {
    let c = cidr.trim();
    if c.contains(':') {
        format!("ip6 {field} {c}")
    } else {
        format!("ip {field} {c}")
    }
}

/// The device part of an address written without its network, like `::1a2b:3c4d:5e6f:7081`. The
/// carrier gives a new network now and then; this part stays with the device.
fn device_part(addr: &str) -> Option<Ipv6Addr> {
    let ip = addr.trim().parse::<Ipv6Addr>().ok()?;
    let s = ip.segments();
    (s[..4] == [0; 4] && s[4..] != [0; 4]).then_some(ip)
}

fn nft_protos(proto: &str) -> &'static [&'static str] {
    match proto {
        "tcp" => &["tcp"],
        "udp" => &["udp"],
        "both" => &["tcp", "udp"],
        "icmp" => &["icmp"],
        "icmpv6" => &["icmpv6"],
        _ => &[""],
    }
}

fn format_rule_lines(r: &FirewallRule, iface_clause: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let verdict = match r.action.as_str() {
        "accept" => "accept",
        "reject" => "reject",
        _ => "drop",
    };
    let mut base = Vec::new();
    if !iface_clause.is_empty() {
        base.push(iface_clause.to_string());
    }
    if let Some(ref s) = r.src_cidr
        && !s.trim().is_empty()
    {
        base.push(nft_cidr_match("saddr", s));
    }
    if let Some(ref d) = r.dst_cidr
        && !d.trim().is_empty()
    {
        base.push(match device_part(d).filter(|_| r.direction == "wan_forward") {
            Some(ip) => format!("ip6 daddr & ::ffff:ffff:ffff:ffff == {ip}"),
            None => nft_cidr_match("daddr", d),
        });
    }
    for p in nft_protos(&r.proto) {
        let mut parts = base.clone();
        if !p.is_empty() {
            if matches!(*p, "tcp" | "udp") {
                if let Some(ref port) = r.dst_port
                    && !port.trim().is_empty()
                {
                    parts.push(format!("{p} dport {}", port.trim()));
                } else {
                    parts.push(format!("meta l4proto {p}"));
                }
            } else {
                parts.push(format!("meta l4proto {p}"));
            }
        }
        parts.push(verdict.to_string());
        parts.push(format!("comment \"cellcore:rule:{}\"", r.id));
        lines.push(format!("        {}", parts.join(" ")));
    }
    lines
}

/// Compute downward-only `(ipv4_mss, ipv6_mss)` ceilings from live cellular WAN MTU.
///
/// When the cellular WAN is down or QCMAP reports a full `1500` MTU, defaults to
/// effective MTU `1472` (`mss4 = 1432`, `mss6 = 1412`). When a smaller live bearer
/// MTU `< 1500` is present, clamps to `1280..=1499` and derives
/// `mss4 = (mtu - 40).min(1452)` and `mss6 = (mtu - 60).min(1432)`.
pub(crate) fn compute_mss_ceilings(wan_mtu: Option<u16>) -> (u16, u16) {
    match wan_mtu {
        Some(m) if m < 1500 => {
            let mtu = m.clamp(1280, 1499);
            ((mtu - 40).min(1452), (mtu - 60).min(1432))
        }
        _ => (1432, 1412),
    }
}

fn wan_mgmt_guard_ports(ssh_port: u16) -> String {
    let mut ports = vec![ssh_port];
    for p in [80u16, 443u16] {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports
        .into_iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Render the complete, atomic `table inet cellcore` nftables script.
///
/// Guarantees:
/// - Always starts with `table inet cellcore` + `flush table inet cellcore` for atomic swap.
/// - Always allows loopback + LAN management (`:80`, `:443`, `:67/:68`, `:53`, ICMP/ICMPv6,
///   and SSH port when `ssh_allow_lan` is true) so operator connectivity is never broken.
/// - Never emits software `flowtable f` when `ipa_offload_active` is true or
///   `hw_offload_mode != "software"`.
/// - Skips NAT masquerade when `ippt_active` is true.
pub fn render_nft_ruleset(cfg: &FirewallConfig, rt: ApplyRuntimeContext) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("table inet cellcore\n");
    out.push_str("flush table inet cellcore\n");
    out.push_str("table inet cellcore {\n");

    let use_sw_flowtable = cfg.hw_offload_mode == "software" && !rt.ipa_offload_active;
    if use_sw_flowtable {
        out.push_str("    flowtable f {\n");
        out.push_str("        hook ingress priority 0;\n");
        out.push_str("        devices = { \"br-lan\", \"eth0\", \"rmnet_data0\" };\n");
        out.push_str("    }\n\n");
    }

    // ── input chain ──────────────────────────────────────────────────────────
    let input_policy = if cfg.enabled && cfg.wan_default_drop {
        "drop"
    } else {
        "accept"
    };
    out.push_str("    chain input {\n");
    out.push_str(&format!(
        "        type filter hook input priority 0; policy {input_policy};\n"
    ));
    out.push_str("        iifname \"lo\" accept\n");
    if let Some(clat_v6) = rt.active_clat_v6 {
        out.push_str(&format!(
            "        ip6 daddr {clat_v6} drop comment \"cellcore:clat-kernel-suppress\"\n"
        ));
    }
    out.push_str("        ct state invalid drop\n");
    out.push_str("        ct state { established, related } accept\n");

    // Always-safe LAN management guard
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} meta l4proto {{ icmp, icmpv6 }} accept comment \"cellcore:lan-icmp\"\n"
    ));
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} udp dport {{ 53, 67, 68, 123 }} accept comment \"cellcore:lan-dns-dhcp\"\n"
    ));
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} tcp dport {{ 53, 80, 443 }} accept comment \"cellcore:lan-mgmt\"\n"
    ));
    if cfg.ssh_allow_lan {
        out.push_str(&format!(
            "        iifname {LAN_IFACES_NFT} tcp dport {} accept comment \"cellcore:lan-ssh\"\n",
            cfg.ssh_port
        ));
    } else {
        // Before the general LAN rule, or that one lets SSH in all the same.
        out.push_str(&format!(
            "        iifname {LAN_IFACES_NFT} tcp dport {} drop comment \"cellcore:lan-ssh-off\"\n",
            cfg.ssh_port
        ));
    }
    if cfg.lan_safe_guard {
        out.push_str(&format!(
            "        iifname {LAN_IFACES_NFT} accept comment \"cellcore:lan-default\"\n"
        ));
    }

    // Tunnel overlay interfaces (Tailscale / WireGuard / WARP)
    out.push_str(&format!(
        "        iifname {TUNNEL_IFACES_NFT} accept comment \"cellcore:tunnel-in\"\n"
    ));

    // Essential WAN control-plane ICMP / ICMPv6 ND + RA + DHCPv6 client (546)
    out.push_str(&format!(
        "        iifname {WAN_IFACES_NFT} icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} accept\n"
    ));
    out.push_str(&format!(
        "        iifname {WAN_IFACES_NFT} icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept\n"
    ));
    out.push_str(&format!(
        "        iifname {WAN_IFACES_NFT} meta nfproto ipv6 udp sport 547 udp dport 546 accept\n"
    ));

    // Unconditional hardened WAN management port guard (always before user wan_in rules)
    let mgmt_ports = wan_mgmt_guard_ports(cfg.ssh_port);
    out.push_str(&format!(
        "        iifname {WAN_MGMT_GUARD_IFACES_NFT} tcp dport {{ {mgmt_ports} }} drop comment \"cellcore:wan-mgmt-lock\"\n"
    ));

    // User declarative wan_in rules
    for r in cfg.rules.iter().filter(|r| r.enabled && r.direction == "wan_in") {
        for line in format_rule_lines(r, &format!("iifname {WAN_IFACES_NFT}")) {
            out.push_str(&line);
            out.push('\n');
        }
    }

    if cfg.enabled && cfg.wan_default_drop {
        out.push_str(&format!(
            "        iifname {WAN_IFACES_NFT} drop comment \"cellcore:wan-default-drop\"\n"
        ));
    }
    out.push_str("    }\n\n");

    // ── forward chain ────────────────────────────────────────────────────────
    let fwd_policy = if cfg.enabled && cfg.wan_default_drop {
        "drop"
    } else {
        "accept"
    };
    out.push_str("    chain forward {\n");
    out.push_str(&format!(
        "        type filter hook forward priority 0; policy {fwd_policy};\n"
    ));
    // Not between LAN devices: with a static route to another router on the LAN the replies take
    // the direct way back, so this gateway sees one half of each connection and calls it invalid.
    for side in ["iifname", "oifname"] {
        out.push_str(&format!("        {side} != {LAN_IFACES_NFT} ct state invalid drop\n"));
    }
    if let Some(clat_v6) = rt.active_clat_v6 {
        out.push_str(&format!(
            "        ip6 daddr {clat_v6} drop comment \"cellcore:clat-kernel-suppress\"\n"
        ));
    }
    if use_sw_flowtable {
        out.push_str("        ip protocol { tcp, udp } flow add @f\n");
    }
    if cfg.tcp_mss_clamp {
        let (mss4, mss6) = compute_mss_ceilings(rt.wan_mtu);
        out.push_str(&format!(
            "        oifname {WAN_IFACES_NFT} meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > {mss4} tcp option maxseg size set {mss4} comment \"cellcore:mss-clamp-v4-out\"\n"
        ));
        out.push_str(&format!(
            "        iifname {WAN_IFACES_NFT} meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > {mss4} tcp option maxseg size set {mss4} comment \"cellcore:mss-clamp-v4-in\"\n"
        ));
        out.push_str(&format!(
            "        oifname {WAN_IFACES_NFT} meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > {mss6} tcp option maxseg size set {mss6} comment \"cellcore:mss-clamp-v6-out\"\n"
        ));
        out.push_str(&format!(
            "        iifname {WAN_IFACES_NFT} meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > {mss6} tcp option maxseg size set {mss6} comment \"cellcore:mss-clamp-v6-in\"\n"
        ));
        for (iface, mtu) in &rt.tunnel_mtus {
            for (family, mss) in [("ipv4", mtu.saturating_sub(40)), ("ipv6", mtu.saturating_sub(60))] {
                for dir in ["oifname", "iifname"] {
                    out.push_str(&format!(
                        "        {dir} \"{iface}\" meta nfproto {family} tcp flags syn / syn,rst tcp option maxseg size > {mss} tcp option maxseg size set {mss} comment \"cellcore:mss-clamp-tunnel\"\n"
                    ));
                }
            }
        }
    }
    out.push_str("        ct state { established, related } accept\n");

    // Allow DNAT'd port forwards & DMZ through forward chain
    out.push_str("        ct status dnat accept comment \"cellcore:allow-dnat\"\n");

    // User rules that let the internet reach a LAN device over IPv6 (IPv4 has port forwards)
    for r in cfg.rules.iter().filter(|r| r.enabled && r.direction == "wan_forward") {
        for line in format_rule_lines(r, &format!("iifname {WAN_IFACES_NFT} oifname {LAN_IFACES_NFT} meta nfproto ipv6")) {
            out.push_str(&line);
            out.push('\n');
        }
    }

    // User declarative lan_forward rules
    for r in cfg
        .rules
        .iter()
        .filter(|r| r.enabled && r.direction == "lan_forward")
    {
        for line in format_rule_lines(r, &format!("iifname {LAN_IFACES_NFT}")) {
            out.push_str(&line);
            out.push('\n');
        }
    }

    // A slice's devices use its own session and nothing else, whatever the main connection does.
    if fwd_policy == "drop" {
        for s in &rt.slices {
            let (vlan, wan) = (&s.vlan, &s.rmnet);
            out.push_str(&format!("        iifname \"{vlan}\" oifname \"{wan}\" accept comment \"cellcore:slice-out\"\n"));
            if s.passthrough {
                out.push_str(&format!("        iifname \"{wan}\" oifname \"{vlan}\" accept comment \"cellcore:slice-passthrough\"\n"));
            }
            for side in ["iifname", "oifname"] {
                out.push_str(&format!("        {side} {{ \"{vlan}\", \"{wan}\" }} drop comment \"cellcore:slice-only\"\n"));
            }
        }
    }

    if !cfg.ipv6_prefix_sharing && !rt.ippt_active {
        out.push_str(&format!(
            "        iifname {LAN_IFACES_NFT} oifname {WAN_IFACES_NFT} meta nfproto ipv6 drop comment \"cellcore:lan-v6-off\"\n"
        ));
    }

    // Static routes to another router on the LAN
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} oifname {LAN_IFACES_NFT} accept comment \"cellcore:lan-to-lan\"\n"
    ));
    // Default LAN -> WAN and LAN <-> Tunnel forwarding
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} oifname {WAN_IFACES_NFT} accept comment \"cellcore:lan-to-wan\"\n"
    ));
    // RFC 7278 stateful IPv6 `/64` prefix sharing (zero NAT66)
    if cfg.ipv6_prefix_sharing && !rt.ippt_active {
        out.push_str(&format!(
            "        iifname \"br-lan\" oifname {WAN_IFACES_NFT} meta nfproto ipv6 accept comment \"cellcore:rfc7278-v6-lan-to-wan\"\n"
        ));
        out.push_str(&format!(
            "        iifname {WAN_IFACES_NFT} oifname \"br-lan\" meta nfproto ipv6 ct state {{ established, related }} accept comment \"cellcore:rfc7278-v6-wan-to-lan\"\n"
        ));
    }
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} oifname {TUNNEL_IFACES_NFT} accept comment \"cellcore:lan-to-tunnel\"\n"
    ));
    out.push_str(&format!(
        "        iifname {TUNNEL_IFACES_NFT} oifname {LAN_IFACES_NFT} accept comment \"cellcore:tunnel-to-lan\"\n"
    ));
    // Tailscale exit node, WireGuard peers that send everything through this gateway.
    out.push_str(&format!(
        "        iifname {TUNNEL_IFACES_NFT} oifname {WAN_IFACES_NFT} accept comment \"cellcore:tunnel-to-wan\"\n"
    ));
    // In IPPT mode, allow inbound WAN -> LAN forwarded traffic to the passthrough host
    if rt.ippt_active {
        out.push_str(&format!(
            "        iifname {WAN_IFACES_NFT} oifname {LAN_IFACES_NFT} accept comment \"cellcore:ippt-forward\"\n"
        ));
    }
    out.push_str("    }\n\n");

    // The modem's own offload program follows connection tracking. It takes the translator's
    // address for a LAN device and moves the replies of every established connection into
    // hardware, past the translator: ping works, no web page loads. Untracked, it never sees them.
    if let Some(clat_v6) = rt.active_clat_v6 {
        for (hook, side) in [("prerouting", "daddr"), ("output", "saddr")] {
            out.push_str(&format!(
                "    chain clat_{hook} {{\n        type filter hook {hook} priority raw; policy accept;\n        ip6 {side} {clat_v6} notrack comment \"cellcore:clat-untracked\"\n    }}\n\n"
            ));
        }
    }

    // ── output chain ─────────────────────────────────────────────────────────
    out.push_str("    chain output {\n");
    out.push_str("        type filter hook output priority 0; policy accept;\n");
    for r in cfg.rules.iter().filter(|r| r.enabled && r.direction == "wan_out") {
        for line in format_rule_lines(r, &format!("oifname {WAN_IFACES_NFT}")) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out.push_str("    }\n\n");

    // ── prerouting NAT (port forwards + optional DMZ) ────────────────────────
    out.push_str("    chain prerouting {\n");
    out.push_str("        type nat hook prerouting priority dstnat; policy accept;\n");
    for s in rt.slices.iter().filter(|s| s.passthrough) {
        out.push_str(&format!("        iifname \"{}\" return comment \"cellcore:slice-passthrough\"\n", s.rmnet));
    }
    if cfg.enabled && !rt.ippt_active {
        let mut pf_tcp_ports = Vec::new();
        let mut pf_udp_ports = Vec::new();
        for pf in cfg.port_forwards.iter().filter(|p| p.enabled) {
            let ext = pf.external_port.trim();
            let target = match pf.internal_port.as_deref().map(str::trim) {
                Some(p) if !p.is_empty() => format!("{}:{p}", pf.internal_ip.trim()),
                _ => format!("{}:{ext}", pf.internal_ip.trim()),
            };
            let src = pf
                .src_cidr
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!("ip saddr {s} "))
                .unwrap_or_default();
            for p in nft_protos(&pf.proto) {
                if *p == "tcp" {
                    pf_tcp_ports.push(ext.to_string());
                } else if *p == "udp" {
                    pf_udp_ports.push(ext.to_string());
                }
                out.push_str(&format!(
                    "        iifname {WAN_IFACES_NFT} {src}{p} dport {ext} dnat ip to {target} comment \"cellcore:pf:{}\"\n",
                    pf.id
                ));
            }
        }
        if let Some(ref dmz) = cfg.dmz_ip
            && !dmz.trim().is_empty()
        {
            let dmz_ip = dmz.trim();
            // The DMZ host is on the LAN, which a slice does not reach.
            for s in rt.slices.iter().filter(|s| !s.passthrough) {
                out.push_str(&format!("        iifname \"{}\" return comment \"cellcore:slice-no-dmz\"\n", s.rmnet));
            }
            // Exclude explicitly port-forwarded ports from DMZ catch-all
            if !pf_tcp_ports.is_empty() {
                out.push_str(&format!(
                    "        iifname {WAN_IFACES_NFT} tcp dport {{ {} }} return comment \"cellcore:dmz-skip-tcp-pf\"\n",
                    pf_tcp_ports.join(", ")
                ));
            }
            if !pf_udp_ports.is_empty() {
                out.push_str(&format!(
                    "        iifname {WAN_IFACES_NFT} udp dport {{ {} }} return comment \"cellcore:dmz-skip-udp-pf\"\n",
                    pf_udp_ports.join(", ")
                ));
            }
            out.push_str(&format!(
                "        iifname {WAN_IFACES_NFT} dnat ip to {dmz_ip} comment \"cellcore:dmz\"\n"
            ));
        }
    }
    out.push_str("    }\n\n");

    // ── postrouting NAT (IPv4-only masquerade, skipped in IPPT mode) ─────────
    out.push_str("    chain postrouting {\n");
    out.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
    for s in rt.slices.iter().filter(|_| cfg.enabled) {
        let verdict = if s.passthrough { "return" } else { "meta nfproto ipv4 masquerade" };
        out.push_str(&format!("        oifname \"{}\" {verdict} comment \"cellcore:slice-nat\"\n", s.rmnet));
    }
    if cfg.enabled && cfg.nat_masquerade && !rt.ippt_active {
        out.push_str(&format!(
            "        oifname {WAN_IFACES_NFT} meta nfproto ipv4 masquerade comment \"cellcore:wan-masquerade\"\n"
        ));
    }
    // Cloudflare takes packets from the tunnel's own address only.
    if cfg.enabled && rt.warp_for_lan {
        out.push_str("        oifname \"warp*\" masquerade comment \"cellcore:warp-masquerade\"\n");
    }
    // An exit node drops what does not come from a tailnet address.
    if cfg.enabled && rt.tailscale_exit_node {
        out.push_str("        oifname \"tailscale*\" masquerade comment \"cellcore:tailscale-masquerade\"\n");
    }
    let wg_masq: Vec<&str> = rt
        .wg_masquerade_ifaces
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| {
            s.starts_with("wg")
                && s.len() <= 15
                && s.chars().all(|c| c.is_ascii_alphanumeric())
        })
        .collect();
    if cfg.enabled && !wg_masq.is_empty() {
        let set = wg_masq
            .iter()
            .map(|i| format!("\"{i}\""))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "        oifname {{ {set} }} meta nfproto ipv4 masquerade comment \"cellcore:wg-masquerade\"\n"
        ));
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

fn is_cellular_wan_ifname(name: &str) -> bool {
    name.starts_with("rmnet_data")
        || name.starts_with("wwan")
        || name.starts_with("ccmni")
        || name.starts_with("usb_rmnet")
}

fn iface_is_up_with_carrier(dir: &Path) -> bool {
    let operstate = fs::read_to_string(dir.join("operstate"))
        .ok()
        .map(|s| s.trim().to_ascii_lowercase());
    if operstate.as_deref() == Some("down") {
        return false;
    }
    if let Ok(flags_raw) = fs::read_to_string(dir.join("flags")) {
        let hex = flags_raw
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        if let Ok(flags) = u32::from_str_radix(hex, 16)
            && (flags & 0x1) == 0
        {
            return false;
        }
    }
    if let Ok(carrier) = fs::read_to_string(dir.join("carrier")) {
        return carrier.trim() == "1";
    }
    operstate.as_deref() == Some("up")
}

/// Read the live MTU of an active (UP + carrier) cellular WAN interface from `/sys/class/net`.
pub(crate) fn detect_live_wan_mtu() -> Option<u16> {
    let net_dir = crate::paths::p("/sys/class/net");
    let entries = fs::read_dir(&net_dir).ok()?;
    let mut best: Option<u16> = None;
    for ent in entries.flatten() {
        let name = ent.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_cellular_wan_ifname(name_str) {
            continue;
        }
        let dir = ent.path();
        if !iface_is_up_with_carrier(&dir) {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(dir.join("mtu"))
            && let Ok(mtu) = raw.trim().parse::<u16>()
            && mtu >= 576
        {
            best = Some(best.map_or(mtu, |b| b.min(mtu)));
        }
    }
    best
}

/// Detect live runtime context (unified IPPT active, IPA hardware offload active,
/// live WAN MTU, active CLAT v6 address, and active masqueraded WireGuard interfaces).
pub fn current_runtime_context() -> ApplyRuntimeContext {
    let dp = crate::dataplane::load_config();
    let net_cfg = crate::dataplane::dhcp_lan::load_network_config();
    let ipa_active = crate::dataplane::ipa_clientsm_or_eth_pipe_active();
    ApplyRuntimeContext {
        ippt_active: dp.ippt || net_cfg.ippt.enabled,
        ipa_offload_active: ipa_active,
        wan_mtu: detect_live_wan_mtu(),
        active_clat_v6: get_active_clat_v6(),
        wg_masquerade_ifaces: get_wg_masquerade_ifaces(),
        tunnel_mtus: crate::vpn::tunnel_mtus(),
        tailscale_exit_node: crate::vpn::tailscale_exit_node_in_use(),
        warp_for_lan: crate::vpn::load_state().policy == crate::vpn::policy::Mode::Lan,
        slices: crate::dataplane::multipdn::configured_links(),
    }
}

/// Re-apply the persisted declarative firewall ruleset using the latest live runtime context.
pub async fn reapply_live_firewall() -> Result<(), String> {
    let cfg = load_firewall_config();
    let rt = current_runtime_context();
    apply_firewall_atomic(&cfg, rt).await
}

/// Validate via `nft -c -f -`, apply atomically via `nft -f -`, and delete legacy
/// `table inet fw4` / `cellcore_boot_guard` / `qm_native_nat` plus stop/disable
/// `/etc/init.d/firewall` when `cfg.enabled` is true.
pub async fn apply_firewall_atomic(
    cfg: &FirewallConfig,
    rt: ApplyRuntimeContext,
) -> Result<(), String> {
    validate_firewall_config(cfg)?;
    let script = render_nft_ruleset(cfg, rt);
    let check = run(
        "nft",
        &["-c", "-f", "-"],
        ExecOpts::new(10, 64 * KIB).stdin(script.as_bytes().to_vec()),
    )
    .await?;
    if !check.ok() {
        return Err(format!(
            "nft dry-run validation failed: {}",
            check.err_summary("nft")
        ));
    }
    // OpenWrt's `/etc/init.d/firewall stop` executes `fw4 flush` (`nft flush ruleset`),
    // which would wipe `table inet cellcore` if run *after* `nft -f -`. Stop and disable
    // the legacy init script *after* dry-run validation succeeds and *before* applying
    // `table inet cellcore` so procd drops its reload trigger and our table stays intact.
    if cfg.enabled && Path::new(&crate::paths::p("/etc/init.d/firewall")).exists() {
        let tables_before = run("nft", &["list", "tables"], ExecOpts::new(5, 32 * KIB))
            .await
            .ok()
            .filter(|o| o.ok())
            .map(|o| o.stdout_str())
            .unwrap_or_default();
        let fw4_present = tables_before
            .lines()
            .any(|l| l.trim() == "table inet fw4");
        let init_enabled = run("/etc/init.d/firewall", &["enabled"], ExecOpts::new(5, 8 * KIB))
            .await
            .is_ok_and(|r| r.ok());
        if fw4_present || init_enabled {
            let _ = run("/etc/init.d/firewall", &["stop"], ExecOpts::new(10, 16 * KIB)).await;
            let _ = run("/etc/init.d/firewall", &["disable"], ExecOpts::new(5, 16 * KIB)).await;
        }
    }
    let apply = run(
        "nft",
        &["-f", "-"],
        ExecOpts::new(10, 64 * KIB).stdin(script.as_bytes().to_vec()),
    )
    .await?;
    if !apply.ok() {
        return Err(format!("nft atomic apply failed: {}", apply.err_summary("nft")));
    }
    super::request_legacy_nft_cleanup();
    if cfg.enabled {
        let tables_text = run("nft", &["list", "tables"], ExecOpts::new(5, 32 * KIB))
            .await
            .ok()
            .filter(|o| o.ok())
            .map(|o| o.stdout_str())
            .unwrap_or_default();
        let has_table = |name: &str| {
            let needle = format!("table inet {name}");
            tables_text.lines().any(|l| l.trim() == needle)
        };
        for stale in ["fw4", "cellcore_boot_guard", "qm_native_nat"] {
            if has_table(stale) {
                let _ = run(
                    "nft",
                    &["delete", "table", "inet", stale],
                    ExecOpts::new(5, 16 * KIB),
                )
                .await;
            }
        }
    }
    Ok(())
}

fn schedule_auto_revert(prev: FirewallConfig, window_secs: u64) {
    let expires_at = now_secs().saturating_add(window_secs);
    let handle = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(window_secs)).await;
        let _g = mutate_lock().await;
        let mine = pending_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|p| p.expires_at == expires_at);
        if mine {
            // Not aborted by taking the entry: this task is the one that ends it.
            let _ = tokio::spawn(revert_pending_firewall()).await;
        }
    });
    let mut g = pending_slot().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(old) = g.replace(PendingRevert {
        previous: prev,
        expires_at,
        abort: handle.abort_handle(),
    }) {
        old.abort.abort();
    }
}

pub fn confirm_pending_revert() -> bool {
    let mut g = pending_slot().lock().unwrap_or_else(|e| e.into_inner());
    let Some(old) = g.take() else { return false };
    old.abort.abort();
    forget_trial();
    true
}

/// The policy a running trial goes back to.
fn trial_previous() -> Option<FirewallConfig> {
    pending_slot().lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|p| p.previous.clone())
}

pub async fn revert_pending_firewall() -> Result<bool, String> {
    let pending = pending_slot().lock().unwrap_or_else(|e| e.into_inner()).take();
    let Some(PendingRevert { previous, abort, .. }) = pending else {
        return Ok(false);
    };
    // Saved before the timer stops, which may be the caller of this function.
    save_firewall_config(&previous)?;
    forget_trial();
    let applied = apply_firewall_atomic(&previous, current_runtime_context()).await;
    // With the firewall off, the data session brings its own address translation.
    super::request_native_firewall_heal();
    mirror_dmz_to_dataplane(previous.dmz_ip.clone()).await;
    abort.abort();
    applied?;
    Ok(true)
}

/// The DMZ host is one setting that two pages show: "Data connection" keeps a copy.
pub(crate) async fn mirror_dmz_to_dataplane(dmz: Option<String>) {
    let dmz = dmz.map(|d| d.trim().to_string()).filter(|d| !d.is_empty());
    let mut dp = super::load_config();
    if dp.dmz_ip == dmz {
        return;
    }
    dp.dmz_ip = dmz;
    let to_save = dp.clone();
    if let Ok(Ok(())) = crate::paths::spawn_blocking(move || super::save_config(&to_save)).await {
        let h = super::hub();
        *h.config.write().await = dp;
        h.wake.notify_one();
    }
}

/// A DMZ host changed under "Data connection": the firewall is what applies it.
pub(super) async fn set_dmz(dmz: Option<String>) -> Result<(), String> {
    let _g = mutate_lock().await;
    let mut cfg = load_firewall_config();
    if cfg.dmz_ip == dmz {
        return Ok(());
    }
    cfg.dmz_ip = dmz.clone();
    validate_firewall_config(&cfg)?;
    if Path::new(&crate::paths::p(super::nat::NFT_BIN)).exists() {
        apply_firewall_atomic(&cfg, current_runtime_context()).await?;
    }
    save_firewall_config(&cfg)?;
    if let Some(p) = pending_slot().lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        p.previous.dmz_ip = dmz;
        save_trial(&p.previous)?;
    }
    Ok(())
}

/// Once at start: older versions kept a DMZ host set under "Data connection" there only.
pub fn adopt_dataplane_dmz() {
    let mut cfg = load_firewall_config();
    if cfg.dmz_ip.is_none()
        && let Some(dmz) = super::load_config().dmz_ip.filter(|d| !d.trim().is_empty())
    {
        cfg.dmz_ip = Some(dmz);
        let _ = save_firewall_config(&cfg);
    }
}

// ── HTTP routes (`/api/v1/dataplane/firewall/*`) ─────────────────────────────

pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/dataplane/firewall", get(get_firewall).put(put_firewall))
        .route("/api/v1/dataplane/firewall/port-forwards", post(upsert_port_forward))
        .route(
            "/api/v1/dataplane/firewall/port-forwards/{id}",
            delete(delete_port_forward),
        )
        .route("/api/v1/dataplane/firewall/rules", post(upsert_rule))
        .route("/api/v1/dataplane/firewall/rules/{id}", delete(delete_rule))
        .route("/api/v1/dataplane/firewall/confirm", post(post_confirm))
        .route("/api/v1/dataplane/firewall/revert", post(post_revert))
}

/// Can someone on the internet open a connection to this carrier address?
fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    // 192.0.0.0/24 is what carriers without IPv4 hand out (RFC 7335).
    !(crate::acme::is_forbidden_http01_ip(ip.into()) || (a, b, c) == (192, 0, 0))
}

pub async fn get_firewall(State(ctx): State<HttpCtx>) -> Response {
    let cfg = load_firewall_config();
    let rt = current_runtime_context();
    let wan_v4 = ctx.app.modem.read().await.bearers.iter().find_map(|b| b.ipv4.as_deref()?.parse::<Ipv4Addr>().ok());
    ok(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "runtime": {
            "ipptActive": rt.ippt_active,
            "ipaOffloadActive": rt.ipa_offload_active,
            "softwareFlowtableActive": cfg.hw_offload_mode == "software" && !rt.ipa_offload_active,
            "wanIpv4": wan_v4,
            "wanIpv4Public": wan_v4.map(is_public_v4),
        },
        "revert": pending_revert_status(),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutFirewallReq {
    #[serde(flatten)]
    pub config: FirewallConfig,
    #[serde(default)]
    pub safe_apply: bool,
    /// The name radio changes use for the same thing.
    #[serde(default)]
    pub commit_confirm: bool,
    #[serde(default)]
    pub revert_secs: Option<u64>,
}

pub async fn put_firewall(
    State(ctx): State<HttpCtx>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let extra = ["safeApply", "commitConfirm", "revertSecs"];
    let req: PutFirewallReq = match crate::admin::whole_config::<FirewallConfig, _>(&body, &extra) {
        Ok(r) => r,
        Err(e) => return bad(e),
    };
    if let Err(e) = validate_firewall_config(&req.config) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let on_trial = req.safe_apply || req.commit_confirm;
    // A second change during a trial goes back to where the first one started.
    let prev = trial_previous().unwrap_or_else(load_firewall_config);
    if on_trial && let Err(e) = save_trial(&prev) {
        return server(e);
    }
    if let Err(e) = apply_firewall_atomic(&req.config, current_runtime_context()).await {
        if on_trial && trial_previous().is_none() {
            forget_trial();
        }
        return server(e);
    }
    if let Err(e) = save_firewall_config(&req.config) {
        return server(e);
    }
    // With the firewall off, the data session brings its own address translation.
    super::request_native_firewall_heal();
    if on_trial {
        let secs = req.revert_secs.unwrap_or(DEFAULT_REVERT_SECS).clamp(15, 300);
        schedule_auto_revert(prev, secs);
    } else {
        // Saved for good, whatever was on trial before.
        confirm_pending_revert();
    }
    mirror_dmz_to_dataplane(req.config.dmz_ip.clone()).await;
    audit(
        &ctx,
        format!(
            "firewall: applied (enabled={}, pf={}, rules={}, offload={})",
            req.config.enabled,
            req.config.port_forwards.len(),
            req.config.rules.len(),
            req.config.hw_offload_mode
        ),
    );
    ok(serde_json::json!({
        "status": "ok",
        "config": req.config,
        "revert": pending_revert_status(),
    }))
}

pub async fn upsert_port_forward(
    State(ctx): State<HttpCtx>,
    Json(pf): Json<PortForward>,
) -> Response {
    if let Err(e) = validate_port_forward(&pf) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    if let Err(resp) = edit_entries(|cfg| match cfg.port_forwards.iter_mut().find(|x| x.id == pf.id) {
        Some(slot) => *slot = pf.clone(),
        None => cfg.port_forwards.push(pf.clone()),
    })
    .await
    {
        return *resp;
    }
    audit(&ctx, format!("firewall: upsert port-forward {}", pf.id));
    ok(serde_json::json!({ "status": "ok", "portForward": pf }))
}

pub async fn delete_port_forward(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let _g = mutate_lock().await;
    if !load_firewall_config().port_forwards.iter().any(|x| x.id == id) {
        return bad(format!("unknown port forward {id:?}"));
    }
    if let Err(resp) = edit_entries(|cfg| cfg.port_forwards.retain(|x| x.id != id)).await {
        return *resp;
    }
    audit(&ctx, format!("firewall: delete port-forward {id}"));
    ok(serde_json::json!({ "status": "ok", "deleted": id }))
}

pub async fn upsert_rule(
    State(ctx): State<HttpCtx>,
    Json(rule): Json<FirewallRule>,
) -> Response {
    if let Err(e) = validate_firewall_rule(&rule) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    if let Err(resp) = edit_entries(|cfg| match cfg.rules.iter_mut().find(|x| x.id == rule.id) {
        Some(slot) => *slot = rule.clone(),
        None => cfg.rules.push(rule.clone()),
    })
    .await
    {
        return *resp;
    }
    audit(&ctx, format!("firewall: upsert rule {}", rule.id));
    ok(serde_json::json!({ "status": "ok", "rule": rule }))
}

pub async fn delete_rule(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let _g = mutate_lock().await;
    if !load_firewall_config().rules.iter().any(|x| x.id == id) {
        return bad(format!("unknown firewall rule {id:?}"));
    }
    if let Err(resp) = edit_entries(|cfg| cfg.rules.retain(|x| x.id != id)).await {
        return *resp;
    }
    audit(&ctx, format!("firewall: delete rule {id}"));
    ok(serde_json::json!({ "status": "ok", "deleted": id }))
}

pub async fn post_confirm(State(ctx): State<HttpCtx>) -> Response {
    let confirmed = confirm_pending_revert();
    if confirmed {
        audit(&ctx, "firewall: confirmed pending changes");
    }
    ok(serde_json::json!({ "status": "ok", "confirmed": confirmed }))
}

pub async fn post_revert(State(ctx): State<HttpCtx>) -> Response {
    let _g = mutate_lock().await;
    match revert_pending_firewall().await {
        Ok(reverted) => {
            if reverted {
                audit(&ctx, "firewall: reverted pending changes");
            }
            ok(serde_json::json!({ "status": "ok", "reverted": reverted }))
        }
        Err(e) => server(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_switch_changes_the_rules() {
        let render = |edit: &dyn Fn(&mut FirewallConfig)| {
            let mut cfg = FirewallConfig::default();
            edit(&mut cfg);
            render_nft_ruleset(&cfg, ApplyRuntimeContext::default())
        };
        let default = render(&|_| {});
        let at = |text: &str, what: &str| text.find(what).unwrap_or_else(|| panic!("{what} missing in\n{text}"));

        // SSH off for the LAN: dropped, and before the rule that lets the LAN in.
        assert!(!default.contains("lan-ssh-off"));
        let ssh_off = render(&|c| {
            c.ssh_allow_lan = false;
            c.ssh_port = 2222;
        });
        assert!(ssh_off.contains("tcp dport 2222 drop comment \"cellcore:lan-ssh-off\""));
        assert!(at(&ssh_off, "lan-ssh-off") < at(&ssh_off, "lan-default"));
        assert!(at(&ssh_off, "lan-mgmt") < at(&ssh_off, "lan-default"), "the console stays reachable");

        // No IPv6 for the LAN: dropped before the rule that forwards the LAN.
        assert!(!default.contains("lan-v6-off"));
        let v6_off = render(&|c| c.ipv6_prefix_sharing = false);
        assert!(at(&v6_off, "lan-v6-off") < at(&v6_off, "lan-to-wan"));

        assert!(default.contains("tunnel-to-wan"), "a way out for exit-node traffic");
        assert!(!default.contains("mss-clamp-tunnel") && !default.contains("warp-masquerade"));
        assert!(!default.contains("tailscale-masquerade"));
        let exit = ApplyRuntimeContext { tailscale_exit_node: true, ..Default::default() };
        assert!(render_nft_ruleset(&FirewallConfig::default(), exit).contains("tailscale-masquerade"));
        let rt = ApplyRuntimeContext {
            tunnel_mtus: vec![("wg0".into(), 1420), ("warp".into(), 1280)],
            warp_for_lan: true,
            ..Default::default()
        };
        let tunnels = render_nft_ruleset(&FirewallConfig::default(), rt.clone());
        for (iface, v4, v6) in [("wg0", 1380, 1360), ("warp", 1240, 1220)] {
            for (family, mss) in [("ipv4", v4), ("ipv6", v6)] {
                let want = format!("oifname \"{iface}\" meta nfproto {family} tcp flags syn / syn,rst tcp option maxseg size > {mss} tcp option maxseg size set {mss}");
                assert!(tunnels.contains(&want), "{want}");
            }
        }
        assert!(tunnels.contains("oifname \"warp*\" masquerade"));
        let no_clamp = FirewallConfig { tcp_mss_clamp: false, ..Default::default() };
        assert!(!render_nft_ruleset(&no_clamp, rt).contains("mss-clamp"));
    }

    #[test]
    fn a_restart_during_a_trial_undoes_it() {
        let sbx = crate::paths::TestSandbox::new("firewall-trial");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert!(!undo_interrupted_trial(), "nothing on trial");
            let before = FirewallConfig { ssh_port: 2022, ..Default::default() };
            let on_trial = FirewallConfig { wan_default_drop: false, ..before.clone() };
            save_trial(&before).unwrap();
            save_firewall_config(&on_trial).unwrap();
            assert!(undo_interrupted_trial());
            assert_eq!(load_firewall_config(), before);
            assert!(!undo_interrupted_trial(), "once");
        });
    }

    #[test]
    fn a_dmz_kept_by_an_older_version_moves_to_the_firewall() {
        let sbx = crate::paths::TestSandbox::new("firewall-dmz");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let dp = super::super::DataplaneConfig { dmz_ip: Some("192.168.1.9".into()), ..Default::default() };
            super::super::save_config(&dp).unwrap();
            adopt_dataplane_dmz();
            assert_eq!(load_firewall_config().dmz_ip.as_deref(), Some("192.168.1.9"));
            // The firewall's own choice is not overwritten.
            save_firewall_config(&FirewallConfig { dmz_ip: Some("192.168.1.5".into()), ..Default::default() }).unwrap();
            adopt_dataplane_dmz();
            assert_eq!(load_firewall_config().dmz_ip.as_deref(), Some("192.168.1.5"));
        });
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn renders_atomic_wan_drop_lan_guard_mss_nat_and_skips_flowtable_under_ipa() {
        let mut cfg = FirewallConfig::default();
        cfg.hw_offload_mode = "software".into();
        cfg.dmz_ip = Some("192.168.1.50".into());
        cfg.port_forwards.push(PortForward {
            id: "https-srv".into(),
            name: "Web".into(),
            enabled: true,
            proto: "tcp".into(),
            src_cidr: Some("203.0.113.0/24".into()),
            external_port: "8443".into(),
            internal_ip: "192.168.1.20".into(),
            internal_port: Some("443".into()),
        });
        cfg.rules.push(FirewallRule {
            id: "block-telnet".into(),
            name: "Block Telnet".into(),
            enabled: true,
            direction: "wan_out".into(),
            proto: "tcp".into(),
            src_cidr: None,
            dst_cidr: None,
            dst_port: Some("23".into()),
            action: "drop".into(),
        });
        assert!(validate_firewall_config(&cfg).is_ok());

        // IPA active -> software flowtable MUST NOT be emitted!
        let nft_ipa = render_nft_ruleset(
            &cfg,
            ApplyRuntimeContext {
                ippt_active: false,
                ipa_offload_active: true,
                wan_mtu: None,
                ..Default::default()
            },
        );
        assert!(nft_ipa.contains("table inet cellcore\nflush table inet cellcore\n"));
        assert!(!nft_ipa.contains("flowtable f"), "flowtable must be suppressed when IPA is active");
        assert!(nft_ipa.contains("tcp dport { 53, 80, 443 } accept"));
        assert!(nft_ipa.contains("tcp dport 22 accept"));
        assert!(nft_ipa.contains("udp dport { 53, 67, 68, 123 } accept"));
        assert!(nft_ipa.contains("\"eth0\", \"eth0.*\", \"eth1\", \"eth1.*\", \"eth2\", \"eth2.*\", \"rndis0\", \"ecm0\""));
        assert!(nft_ipa.contains("iifname { \"tailscale0\", \"wg*\", \"warp*\" } accept comment \"cellcore:tunnel-in\""));
        assert!(nft_ipa.contains("oifname { \"tailscale0\", \"wg*\", \"warp*\" } accept comment \"cellcore:lan-to-tunnel\""));
        assert!(nft_ipa.contains("iifname { \"tailscale0\", \"wg*\", \"warp*\" } oifname"));
        assert!(nft_ipa.contains("comment \"cellcore:tunnel-to-lan\""));
        assert!(nft_ipa.contains(
            "iifname { \"rmnet*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" } tcp dport { 22, 80, 443 } drop comment \"cellcore:wan-mgmt-lock\""
        ));
        assert!(!nft_ipa.contains("set rt mtu"), "must never inflate MSS with set rt mtu");
        assert!(nft_ipa.contains(
            "oifname { \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" } meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1432 tcp option maxseg size set 1432"
        ));
        assert!(nft_ipa.contains(
            "iifname { \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" } meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1412 tcp option maxseg size set 1412"
        ));
        assert!(nft_ipa.contains(
            "oifname { \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" } meta nfproto ipv4 masquerade comment \"cellcore:wan-masquerade\""
        ));
        assert!(nft_ipa.contains(
            "iifname \"br-lan\" oifname { \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" } meta nfproto ipv6 accept comment \"cellcore:rfc7278-v6-lan-to-wan\""
        ));
        assert!(nft_ipa.contains(
            "iifname { \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" } oifname \"br-lan\" meta nfproto ipv6 ct state { established, related } accept comment \"cellcore:rfc7278-v6-wan-to-lan\""
        ));
        assert!(!nft_ipa.contains("meta nfproto ipv6 masquerade"), "must never emit NAT66");
        assert!(nft_ipa.contains("ip saddr 203.0.113.0/24 tcp dport 8443 dnat ip to 192.168.1.20:443"));
        assert!(nft_ipa.contains("tcp dport { 8443 } return comment \"cellcore:dmz-skip-tcp-pf\""));
        assert!(nft_ipa.contains("dnat ip to 192.168.1.50 comment \"cellcore:dmz\""));
        assert!(nft_ipa.contains("tcp dport 23 drop comment \"cellcore:rule:block-telnet\""));

        // Software offload with IPA inactive -> flowtable f IS emitted
        let nft_sw = render_nft_ruleset(
            &cfg,
            ApplyRuntimeContext {
                ippt_active: false,
                ipa_offload_active: false,
                wan_mtu: Some(1428),
                ..Default::default()
            },
        );
        assert!(nft_sw.contains("flowtable f {"));
        assert!(nft_sw.contains("flow add @f"));
        assert!(nft_sw.contains("tcp option maxseg size > 1388 tcp option maxseg size set 1388"));
        assert!(nft_sw.contains("tcp option maxseg size > 1368 tcp option maxseg size set 1368"));

        // IPPT active -> NAT masquerade & port-forwards/DMZ skipped, ippt-forward added
        let nft_ippt = render_nft_ruleset(
            &cfg,
            ApplyRuntimeContext {
                ippt_active: true,
                ipa_offload_active: true,
                wan_mtu: Some(1492),
                ..Default::default()
            },
        );
        assert!(!nft_ippt.contains("masquerade"));
        assert!(!nft_ippt.contains("dnat ip to"));
        assert!(nft_ippt.contains("cellcore:ippt-forward"));
        assert!(nft_ippt.contains("tcp option maxseg size > 1452 tcp option maxseg size set 1452"));
        assert!(nft_ippt.contains("tcp option maxseg size > 1432 tcp option maxseg size set 1432"));

        // Slices follow their own setting, also next to a main connection in the other mode.
        let slice = |vlan: &str, rmnet: &str, passthrough| crate::dataplane::multipdn::SliceLinks {
            vlan: vlan.into(),
            rmnet: rmnet.into(),
            passthrough,
        };
        for ippt_active in [false, true] {
            let nft = render_nft_ruleset(
                &cfg,
                ApplyRuntimeContext {
                    ippt_active,
                    slices: vec![slice("eth0.100", "rmnet_data2", false), slice("eth0.200", "rmnet_data3", true)],
                    ..Default::default()
                },
            );
            let at = |needle: &str| nft.find(needle).unwrap_or_else(|| panic!("{needle} missing in\n{nft}"));
            at("oifname \"rmnet_data2\" meta nfproto ipv4 masquerade");
            at("iifname \"rmnet_data3\" oifname \"eth0.200\" accept");
            assert!(!nft.contains("iifname \"rmnet_data2\" oifname \"eth0.100\" accept"));
            let only = at("oifname { \"eth0.200\", \"rmnet_data3\" } drop");
            assert!(only < at("cellcore:lan-to-lan"), "a slice does not reach the LAN");
            let forward = &nft[at("chain forward")..];
            assert!(!forward.contains("        ct state invalid drop"), "half a LAN connection passes:\n{nft}");
            assert!(forward.contains("iifname != { \"br-lan\"") && forward.contains("oifname != { \"br-lan\""));
            assert!(only < at("cellcore:lan-to-wan"), "before the general rules let them out elsewhere");
            if ippt_active {
                assert!(only < at("cellcore:ippt-forward"));
            } else {
                assert!(at("oifname \"rmnet_data3\" return") < at("cellcore:wan-masquerade"));
                assert!(at("iifname \"rmnet_data3\" return") < at("dnat ip to"));
                assert!(at("cellcore:slice-no-dmz") < at("comment \"cellcore:dmz\""));
            }
        }

        // CLAT kernel-suppress + WireGuard masquerade runtime rules
        let clat_v6: Ipv6Addr = "2001:db8:4300::c1a7".parse().unwrap();
        let nft_rt = render_nft_ruleset(
            &cfg,
            ApplyRuntimeContext {
                active_clat_v6: Some(clat_v6),
                wg_masquerade_ifaces: vec!["wg0".into(), "wg3".into()],
                ..Default::default()
            },
        );
        let suppress = format!("ip6 daddr {clat_v6} drop comment \"cellcore:clat-kernel-suppress\"");
        assert_eq!(
            nft_rt.matches(&suppress).count(),
            2,
            "CLAT kernel suppress must appear in both input and forward chains"
        );
        assert!(nft_rt.contains(&format!("hook prerouting priority raw; policy accept;\n        ip6 daddr {clat_v6} notrack")));
        assert!(nft_rt.contains(&format!("hook output priority raw; policy accept;\n        ip6 saddr {clat_v6} notrack")));
        assert!(!nft_ippt.contains("notrack"));
        assert!(nft_rt.contains(
            "oifname { \"wg0\", \"wg3\" } meta nfproto ipv4 masquerade comment \"cellcore:wg-masquerade\""
        ));
    }

    #[tokio::test]
    async fn apply_firewall_atomic_runs_dry_run_then_apply_deletes_legacy_tables_and_disables_fw4() {
        let sbx = crate::paths::TestSandbox::new("fw-atomic");
        let log = sbx.root.join("nft.log");
        let fw_log = sbx.root.join("fw.log");
        sbx.write_exec(
            "/bin/nft",
            &format!(
                "#!/bin/sh\necho \"$*\" >> {}\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"tables\" ]; then\n  echo \"table inet fw4\"\n  echo \"table inet cellcore_boot_guard\"\n  echo \"table inet qm_native_nat\"\n  echo \"table inet cellcore\"\nfi\nexit 0\n",
                log.display()
            ),
        );
        sbx.write_exec(
            "/etc/init.d/firewall",
            &format!("#!/bin/sh\necho \"$*\" >> {}\nexit 0\n", fw_log.display()),
        );
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let cfg = FirewallConfig::default();
                apply_firewall_atomic(&cfg, ApplyRuntimeContext::default())
                    .await
                    .unwrap();
                save_firewall_config(&cfg).unwrap();
                assert_eq!(load_firewall_config(), cfg);
            })
            .await;
        let calls = fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = calls.lines().collect();
        assert_eq!(lines[0], "-c -f -");
        assert_eq!(lines[1], "list tables");
        assert_eq!(lines[2], "-f -");
        assert_eq!(lines[3], "list tables");
        assert_eq!(lines[4], "delete table inet fw4");
        assert_eq!(lines[5], "delete table inet cellcore_boot_guard");
        assert_eq!(lines[6], "delete table inet qm_native_nat");
        let fw_calls = fs::read_to_string(&fw_log).unwrap();
        assert!(fw_calls.contains("stop\n"), "{fw_calls}");
        assert!(fw_calls.contains("disable\n"), "{fw_calls}");
    }

    #[test]
    fn sanitizes_legacy_uci_protos_supports_icmpv6_and_dedupes_mgmt_guard_ports() {
        let sbx = crate::paths::TestSandbox::new("fw-sanitize");
        sbx.write(
            FIREWALL_CONFIG_PATH,
            r#"{
                "enabled": true,
                "sshPort": 443,
                "portForwards": [
                    {"id":"pf1","name":"DNS","enabled":true,"proto":"tcp udp","externalPort":"53","internalIp":"192.168.1.10"}
                ],
                "rules": [
                    {"id":"r1","name":"ICMPv6","enabled":true,"direction":"wan_in","proto":"ipv6-icmp","action":"accept"},
                    {"id":"r2","name":"All","enabled":true,"direction":"wan_out","proto":"all","action":"accept"},
                    {"id":"r3","name":"Both","enabled":true,"direction":"lan_forward","proto":"tcp udp","dstPort":"8080","action":"accept"}
                ]
            }"#,
        );
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let cfg = load_firewall_config();
            assert_eq!(cfg.port_forwards[0].proto, "both");
            assert_eq!(cfg.rules[0].proto, "icmpv6");
            assert_eq!(cfg.rules[1].proto, "any");
            assert_eq!(cfg.rules[2].proto, "both");
            assert!(validate_firewall_config(&cfg).is_ok());

            let script = render_nft_ruleset(&cfg, ApplyRuntimeContext::default());
            assert!(script.contains("meta l4proto icmpv6 accept comment \"cellcore:rule:r1\""));
            // sshPort=443 deduplicates set elements so nftables never sees duplicate 443!
            assert!(
                script.contains("tcp dport { 443, 80 } drop comment \"cellcore:wan-mgmt-lock\""),
                "{script}"
            );
            // WAN management lock MUST appear BEFORE user wan_in rules.
            let lock_pos = script.find("cellcore:wan-mgmt-lock").unwrap();
            let user_pos = script.find("cellcore:rule:r1").unwrap();
            assert!(lock_pos < user_pos);
        });
    }

    #[test]
    fn a_lan_device_can_be_opened_to_the_internet_over_ipv6() {
        let rule = |dst: Option<&str>, src: Option<&str>, proto: &str, action: &str| FirewallRule {
            id: "r1".into(),
            name: "Web".into(),
            enabled: true,
            direction: "wan_forward".into(),
            proto: proto.into(),
            src_cidr: src.map(str::to_string),
            dst_cidr: dst.map(str::to_string),
            dst_port: (proto == "tcp").then(|| "443".into()),
            action: action.into(),
        };
        let web = rule(Some("::1a2b:3c4d:5e6f:7081"), None, "tcp", "accept");
        validate_firewall_rule(&web).unwrap();
        assert!(validate_firewall_rule(&rule(None, None, "tcp", "accept")).is_err(), "every device open");
        assert!(validate_firewall_rule(&rule(Some("192.168.1.5"), None, "tcp", "accept")).is_err());
        assert!(validate_firewall_rule(&rule(Some("::5"), Some("203.0.113.0/24"), "tcp", "accept")).is_err());
        validate_firewall_rule(&rule(None, Some("2001:db8::/32"), "any", "drop")).unwrap();

        let cfg = FirewallConfig { rules: vec![web], ..Default::default() };
        let script = render_nft_ruleset(&cfg, ApplyRuntimeContext::default());
        let fwd = &script[script.find("chain forward").unwrap()..];
        let line = fwd.lines().find(|l| l.contains("cellcore:rule:r1")).unwrap();
        assert!(line.contains("ip6 daddr & ::ffff:ffff:ffff:ffff == ::1a2b:3c4d:5e6f:7081 tcp dport 443 accept"), "{line}");
        assert!(line.contains("oifname") && line.contains("meta nfproto ipv6"), "{line}");
        // A full address or a network is matched as it is.
        assert_eq!(device_part("2001:db8::1"), None);
        assert_eq!(device_part("::"), None);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn validates_bad_firewall_inputs() {
        let mut cfg = FirewallConfig::default();
        cfg.hw_offload_mode = "bogus".into();
        assert!(validate_firewall_config(&cfg).is_err());

        cfg = FirewallConfig::default();
        cfg.dmz_ip = Some("127.0.0.1".into());
        assert!(validate_firewall_config(&cfg).is_err());

        cfg = FirewallConfig::default();
        cfg.rules.push(FirewallRule {
            id: "r1".into(),
            name: "Bad".into(),
            enabled: true,
            direction: "wan_in".into(),
            proto: "icmp".into(),
            src_cidr: None,
            dst_cidr: None,
            dst_port: Some("80".into()),
            action: "accept".into(),
        });
        assert!(validate_firewall_config(&cfg).is_err());
    }

    #[tokio::test]
    async fn apply_firewall_atomic_stops_legacy_fw4_before_applying_cellcore_table() {
        let sbx = crate::paths::TestSandbox::new("fw-apply-order");
        let log_path = sbx.root.join("cmd.log");
        let nft_script = format!(
            "#!/bin/sh\necho \"nft $*\" >> \"{}\"\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"tables\" ]; then\n  echo \"table inet fw4\"\n  echo \"table inet cellcore\"\nfi\nexit 0\n",
            log_path.display()
        );
        let fw_script = format!(
            "#!/bin/sh\necho \"firewall $*\" >> \"{}\"\nexit 0\n",
            log_path.display()
        );
        sbx.write_exec("bin/nft", &nft_script);
        sbx.write_exec("/etc/init.d/firewall", &fw_script);

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let cfg = FirewallConfig::default();
                apply_firewall_atomic(&cfg, ApplyRuntimeContext::default())
                    .await
                    .expect("apply_firewall_atomic");
            })
            .await;

        let log = fs::read_to_string(&log_path).expect("cmd log");
        let lines: Vec<&str> = log.lines().collect();
        let dry_run = lines.iter().position(|l| *l == "nft -c -f -").expect("dry-run");
        let fw_stop = lines.iter().position(|l| *l == "firewall stop").expect("firewall stop");
        let fw_disable = lines.iter().position(|l| *l == "firewall disable").expect("firewall disable");
        let nft_apply = lines.iter().position(|l| *l == "nft -f -").expect("nft -f -");
        assert!(dry_run < fw_stop, "dry-run must precede firewall stop: {lines:?}");
        assert!(fw_stop < nft_apply, "firewall stop (fw4 flush) must precede nft -f -: {lines:?}");
        assert!(fw_disable < nft_apply, "firewall disable must precede nft -f -: {lines:?}");
    }
}
