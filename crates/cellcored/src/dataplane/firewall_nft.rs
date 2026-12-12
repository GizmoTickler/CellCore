//! Self-contained atomic `table inet cellcore` nftables firewall.
//!
//! Replaces OpenWrt `fw4` / `/etc/config/firewall` on both OpenWrt and Yocto
//! Linux modems with a single declarative `/etc/cellcore/firewall.json` store
//! validated via `nft -c -f -` before atomic `nft -f -` commit.

use std::{
    collections::HashSet,
    fs,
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
const WAN_IFACES_NFT: &str = "{ \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\" }";
const LAN_IFACES_NFT: &str = "{ \"br-lan\", \"br-lan*\", \"eth0\", \"eth1\" }";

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
    /// `"wan_in"`, `"lan_forward"`, or `"wan_out"`.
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
            dmz_ip: None,
            hw_offload_mode: "ipa".into(),
            port_forwards: Vec::new(),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ApplyRuntimeContext {
    pub ippt_active: bool,
    pub ipa_offload_active: bool,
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

pub fn load_firewall_config() -> FirewallConfig {
    let path = crate::paths::p(FIREWALL_CONFIG_PATH);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<FirewallConfig>(&raw).ok())
        .unwrap_or_default()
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
    if !matches!(r.direction.as_str(), "wan_in" | "lan_forward" | "wan_out") {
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
        base.push(nft_cidr_match("daddr", d));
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
    out.push_str("        ct state invalid drop\n");
    out.push_str("        ct state { established, related } accept\n");

    // Always-safe LAN management guard
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} meta l4proto {{ icmp, icmpv6 }} accept comment \"cellcore:lan-icmp\"\n"
    ));
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} udp dport {{ 53, 67, 68 }} accept comment \"cellcore:lan-dns-dhcp\"\n"
    ));
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} tcp dport {{ 53, 80, 443 }} accept comment \"cellcore:lan-mgmt\"\n"
    ));
    if cfg.ssh_allow_lan {
        out.push_str(&format!(
            "        iifname {LAN_IFACES_NFT} tcp dport {} accept comment \"cellcore:lan-ssh\"\n",
            cfg.ssh_port
        ));
    }
    if cfg.lan_safe_guard {
        out.push_str(&format!(
            "        iifname {LAN_IFACES_NFT} accept comment \"cellcore:lan-default\"\n"
        ));
    }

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
    out.push_str("        ct state invalid drop\n");
    if use_sw_flowtable {
        out.push_str("        ip protocol { tcp, udp } flow add @f\n");
    }
    if cfg.tcp_mss_clamp {
        out.push_str(&format!(
            "        oifname {WAN_IFACES_NFT} tcp flags syn tcp option maxseg size set rt mtu comment \"cellcore:mss-clamp-out\"\n"
        ));
        out.push_str(&format!(
            "        iifname {WAN_IFACES_NFT} tcp flags syn tcp option maxseg size set rt mtu comment \"cellcore:mss-clamp-in\"\n"
        ));
    }
    out.push_str("        ct state { established, related } accept\n");

    // Allow DNAT'd port forwards & DMZ through forward chain
    out.push_str("        ct status dnat accept comment \"cellcore:allow-dnat\"\n");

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

    // Default LAN -> WAN forwarding
    out.push_str(&format!(
        "        iifname {LAN_IFACES_NFT} oifname {WAN_IFACES_NFT} accept comment \"cellcore:lan-to-wan\"\n"
    ));
    // In IPPT mode, allow inbound WAN -> LAN forwarded traffic to the passthrough host
    if rt.ippt_active {
        out.push_str(&format!(
            "        iifname {WAN_IFACES_NFT} oifname {LAN_IFACES_NFT} accept comment \"cellcore:ippt-forward\"\n"
        ));
    }
    out.push_str("    }\n\n");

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

    // ── postrouting NAT (masquerade, skipped in IPPT mode) ───────────────────
    out.push_str("    chain postrouting {\n");
    out.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
    if cfg.enabled && cfg.nat_masquerade && !rt.ippt_active {
        out.push_str(&format!(
            "        oifname {WAN_IFACES_NFT} masquerade comment \"cellcore:wan-masquerade\"\n"
        ));
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

/// Detect live runtime context (IPPT active, IPA hardware offload active).
pub fn current_runtime_context() -> ApplyRuntimeContext {
    let dp = crate::dataplane::load_config();
    let ipa_active = crate::dataplane::ipa_clientsm_or_eth_pipe_active();
    ApplyRuntimeContext {
        ippt_active: dp.ippt,
        ipa_offload_active: ipa_active,
    }
}

/// Validate via `nft -c -f -`, apply atomically via `nft -f -`, and flush legacy
/// `table inet fw4` if present once `table inet cellcore` activates cleanly.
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
    let apply = run(
        "nft",
        &["-f", "-"],
        ExecOpts::new(10, 64 * KIB).stdin(script.as_bytes().to_vec()),
    )
    .await?;
    if !apply.ok() {
        return Err(format!("nft atomic apply failed: {}", apply.err_summary("nft")));
    }
    // Flush legacy OpenWrt fw4 table if present now that table inet cellcore is live.
    if let Ok(list) = run("nft", &["list", "tables"], ExecOpts::new(5, 32 * KIB)).await
        && list.ok()
        && list.stdout_str().contains("table inet fw4")
    {
        let _ = run(
            "nft",
            &["flush", "table", "inet", "fw4"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    }
    Ok(())
}

fn schedule_auto_revert(prev: FirewallConfig, window_secs: u64) {
    let expires_at = now_secs().saturating_add(window_secs);
    let prev_clone = prev.clone();
    let handle = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(window_secs)).await;
        let still_pending = {
            let mut g = pending_slot().lock().unwrap_or_else(|e| e.into_inner());
            if g.as_ref().is_some_and(|p| p.expires_at == expires_at) {
                g.take();
                true
            } else {
                false
            }
        };
        if still_pending {
            let _ = save_firewall_config(&prev_clone);
            let _ = apply_firewall_atomic(&prev_clone, current_runtime_context()).await;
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
    if let Some(old) = g.take() {
        old.abort.abort();
        true
    } else {
        false
    }
}

pub async fn revert_pending_firewall() -> Result<bool, String> {
    let prev = {
        let mut g = pending_slot().lock().unwrap_or_else(|e| e.into_inner());
        g.take().map(|p| {
            p.abort.abort();
            p.previous
        })
    };
    let Some(prev_cfg) = prev else {
        return Ok(false);
    };
    save_firewall_config(&prev_cfg)?;
    apply_firewall_atomic(&prev_cfg, current_runtime_context()).await?;
    Ok(true)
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

pub async fn get_firewall() -> Response {
    let cfg = load_firewall_config();
    let rt = current_runtime_context();
    ok(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "runtime": {
            "ipptActive": rt.ippt_active,
            "ipaOffloadActive": rt.ipa_offload_active,
            "softwareFlowtableActive": cfg.hw_offload_mode == "software" && !rt.ipa_offload_active,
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
    #[serde(default)]
    pub revert_secs: Option<u64>,
}

pub async fn put_firewall(
    State(ctx): State<HttpCtx>,
    Json(req): Json<PutFirewallReq>,
) -> Response {
    if let Err(e) = validate_firewall_config(&req.config) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    let prev = load_firewall_config();
    if let Err(e) = apply_firewall_atomic(&req.config, current_runtime_context()).await {
        return server(e);
    }
    if let Err(e) = save_firewall_config(&req.config) {
        return server(e);
    }
    if req.safe_apply {
        let secs = req.revert_secs.unwrap_or(DEFAULT_REVERT_SECS).clamp(15, 300);
        schedule_auto_revert(prev, secs);
    }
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
    let mut cfg = load_firewall_config();
    if let Some(slot) = cfg.port_forwards.iter_mut().find(|x| x.id == pf.id) {
        *slot = pf.clone();
    } else {
        cfg.port_forwards.push(pf.clone());
    }
    if let Err(e) = validate_firewall_config(&cfg) {
        return bad(e);
    }
    if let Err(e) = apply_firewall_atomic(&cfg, current_runtime_context()).await {
        return server(e);
    }
    if let Err(e) = save_firewall_config(&cfg) {
        return server(e);
    }
    audit(&ctx, format!("firewall: upsert port-forward {}", pf.id));
    ok(serde_json::json!({ "status": "ok", "portForward": pf }))
}

pub async fn delete_port_forward(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let _g = mutate_lock().await;
    let mut cfg = load_firewall_config();
    let before = cfg.port_forwards.len();
    cfg.port_forwards.retain(|x| x.id != id);
    if cfg.port_forwards.len() == before {
        return bad(format!("unknown port forward {id:?}"));
    }
    if let Err(e) = apply_firewall_atomic(&cfg, current_runtime_context()).await {
        return server(e);
    }
    if let Err(e) = save_firewall_config(&cfg) {
        return server(e);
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
    let mut cfg = load_firewall_config();
    if let Some(slot) = cfg.rules.iter_mut().find(|x| x.id == rule.id) {
        *slot = rule.clone();
    } else {
        cfg.rules.push(rule.clone());
    }
    if let Err(e) = validate_firewall_config(&cfg) {
        return bad(e);
    }
    if let Err(e) = apply_firewall_atomic(&cfg, current_runtime_context()).await {
        return server(e);
    }
    if let Err(e) = save_firewall_config(&cfg) {
        return server(e);
    }
    audit(&ctx, format!("firewall: upsert rule {}", rule.id));
    ok(serde_json::json!({ "status": "ok", "rule": rule }))
}

pub async fn delete_rule(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let _g = mutate_lock().await;
    let mut cfg = load_firewall_config();
    let before = cfg.rules.len();
    cfg.rules.retain(|x| x.id != id);
    if cfg.rules.len() == before {
        return bad(format!("unknown firewall rule {id:?}"));
    }
    if let Err(e) = apply_firewall_atomic(&cfg, current_runtime_context()).await {
        return server(e);
    }
    if let Err(e) = save_firewall_config(&cfg) {
        return server(e);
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
            },
        );
        assert!(nft_ipa.contains("table inet cellcore\nflush table inet cellcore\n"));
        assert!(!nft_ipa.contains("flowtable f"), "flowtable must be suppressed when IPA is active");
        assert!(nft_ipa.contains("tcp dport { 53, 80, 443 } accept"));
        assert!(nft_ipa.contains("tcp dport 22 accept"));
        assert!(nft_ipa.contains("udp dport { 53, 67, 68 } accept"));
        assert!(nft_ipa.contains("tcp flags syn tcp option maxseg size set rt mtu"));
        assert!(nft_ipa.contains("masquerade comment \"cellcore:wan-masquerade\""));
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
            },
        );
        assert!(nft_sw.contains("flowtable f {"));
        assert!(nft_sw.contains("flow add @f"));

        // IPPT active -> NAT masquerade & port-forwards/DMZ skipped, ippt-forward added
        let nft_ippt = render_nft_ruleset(
            &cfg,
            ApplyRuntimeContext {
                ippt_active: true,
                ipa_offload_active: true,
            },
        );
        assert!(!nft_ippt.contains("masquerade"));
        assert!(!nft_ippt.contains("dnat ip to"));
        assert!(nft_ippt.contains("cellcore:ippt-forward"));
    }

    #[tokio::test]
    async fn apply_firewall_atomic_runs_dry_run_then_apply_and_flushes_fw4() {
        let sbx = crate::paths::TestSandbox::new("fw-atomic");
        let log = sbx.root.join("nft.log");
        sbx.write_exec(
            "/bin/nft",
            &format!(
                "#!/bin/sh\necho \"$*\" >> {}\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"tables\" ]; then\n  echo \"table inet fw4\"\n  echo \"table inet cellcore\"\nfi\nexit 0\n",
                log.display()
            ),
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
        assert_eq!(lines[1], "-f -");
        assert_eq!(lines[2], "list tables");
        assert_eq!(lines[3], "flush table inet fw4");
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
}
