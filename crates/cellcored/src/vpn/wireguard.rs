//! Generic dual-stack kernel WireGuard tunnel manager (`wg0`..`wg3`) using
//! pure-Rust `NETLINK_GENERIC` (`"wireguard"`) and `NETLINK_ROUTE`.
//!
//! Zero `/usr/bin/wg`, `/sbin/tc`, `/sbin/uci`, or `ubus` executions.
//! Secrets (`privateKey`, peer `presharedKey`) are stored at `0600` in
//! `/etc/cellcore/wireguard.json` and strictly redacted on every GET response.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::Response,
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};

use super::wg_netlink::{
    self, WgAllowedIp, WgDeviceInfo, WgDeviceSet, WgPeerSet, generate_keypair, key_from_base64,
    key_to_base64, x25519_public_from_private,
};
use crate::{
    admin::{audit, bad, fail, mutate_lock, ok, server},
    auth::now_secs,
    http::HttpCtx,
    state::save_json_atomic,
};

pub const WIREGUARD_CONFIG_FILE: &str = "wireguard.json";
pub const MAX_TUNNELS: usize = 4;
pub const MAX_PEERS_PER_TUNNEL: usize = 32;
pub const VALID_TUNNEL_IDS: [&str; MAX_TUNNELS] = ["wg0", "wg1", "wg2", "wg3"];
pub const DEFAULT_MTU: u16 = 1420;

/// Per-tunnel routing table base (51830..=51833; never collides with WARP's 51820).
const WG_TABLE_BASE: u32 = 51830;
/// Per-tunnel rule priority base (1430..=1469; after WARP 1400..1415 and before mwan3 2001).
const WG_RULE_PREF_BASE: u32 = 1430;
/// Per-tunnel default fwmark base (bit 25; disjoint from WARP 0x01000000 and Tailscale 0x00ff0000).
const WG_FWMARK_BASE: u32 = 0x0200_0001;

// ── Persisted Schema ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WgRoutingMode {
    #[default]
    Split,
    FullTunnel,
}

impl WgRoutingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::FullTunnel => "full_tunnel",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WgPeerConfig {
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: u16,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WgTunnelConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub private_key: String,
    pub public_key: String,
    pub addresses: Vec<String>,
    pub mtu: u16,
    pub listen_port: u16,
    pub fwmark: u32,
    pub routing_mode: WgRoutingMode,
    #[serde(default = "default_true")]
    pub masquerade: bool,
    pub peers: Vec<WgPeerConfig>,
}

impl Default for WgTunnelConfig {
    fn default() -> Self {
        Self {
            id: "wg0".into(),
            name: String::new(),
            enabled: false,
            private_key: String::new(),
            public_key: String::new(),
            addresses: Vec::new(),
            mtu: DEFAULT_MTU,
            listen_port: 0,
            fwmark: 0,
            routing_mode: WgRoutingMode::Split,
            masquerade: true,
            peers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WireGuardStore {
    pub tunnels: Vec<WgTunnelConfig>,
}

// ── Redacted API Views ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WgPeerView {
    pub public_key: String,
    pub has_preshared_key: bool,
    pub endpoint: Option<String>,
    pub live_endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: u16,
    pub last_handshake: Option<u64>,
    pub handshake_age: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WgTunnelView {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub has_private_key: bool,
    pub public_key: String,
    pub addresses: Vec<String>,
    pub mtu: u16,
    pub listen_port: u16,
    pub live_listen_port: Option<u16>,
    pub fwmark: u32,
    pub routing_mode: WgRoutingMode,
    pub masquerade: bool,
    pub up: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub peers: Vec<WgPeerView>,
    pub exported_conf: String,
}

// ── Persistence & Backup ────────────────────────────────────────────────────

fn store_path() -> String {
    let mapped = crate::paths::p(&format!("/etc/cellcore/{WIREGUARD_CONFIG_FILE}"));
    if mapped != format!("/etc/cellcore/{WIREGUARD_CONFIG_FILE}") {
        return mapped;
    }
    super::etc_cellcore_path(WIREGUARD_CONFIG_FILE)
}

pub fn load_store() -> WireGuardStore {
    let p = store_path();
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_store(store: &WireGuardStore) -> Result<(), String> {
    let p = store_path();
    save_json_atomic(&p, store, 0o600)
}

/// Export WireGuard tunnel configuration for `appbackup.rs`.
/// When `include_secrets` is `false`, `private_key` and peer `preshared_key` are stripped.
pub fn export_for_backup(include_secrets: bool) -> WireGuardStore {
    let mut store = load_store();
    if !include_secrets {
        for t in &mut store.tunnels {
            t.private_key.clear();
            for p in &mut t.peers {
                p.preshared_key = None;
            }
        }
    }
    store
}

/// Restore WireGuard tunnel configuration from `appbackup.rs`.
/// Preserves existing local secrets when a redacted backup leaves `private_key` or `preshared_key` empty.
pub fn import_from_backup(mut incoming: WireGuardStore) -> Result<WireGuardStore, String> {
    if incoming.tunnels.len() > MAX_TUNNELS {
        return Err(format!("at most {MAX_TUNNELS} WireGuard tunnels are allowed"));
    }
    let existing = load_store();
    let mut seen_ids = std::collections::HashSet::new();
    for t in &mut incoming.tunnels {
        if !seen_ids.insert(t.id.clone()) {
            return Err(format!("duplicate WireGuard tunnel id {}", t.id));
        }
        let prev = existing.tunnels.iter().find(|e| e.id == t.id);
        if t.private_key.trim().is_empty() {
            if let Some(prev_t) = prev
                && !prev_t.private_key.is_empty()
            {
                t.private_key = prev_t.private_key.clone();
            } else {
                let (sk, _) = generate_keypair();
                t.private_key = key_to_base64(&sk);
            }
        }
        if let Some(prev_t) = prev {
            for p in &mut t.peers {
                if p.preshared_key.is_none()
                    && let Some(prev_p) = prev_t.peers.iter().find(|ep| ep.public_key == p.public_key)
                {
                    p.preshared_key = prev_p.preshared_key.clone();
                }
            }
        }
        normalize_and_validate_tunnel(t)?;
    }
    incoming.tunnels.sort_by(|a, b| a.id.cmp(&b.id));
    save_store(&incoming)?;
    Ok(incoming)
}

// ── Validation Helpers ──────────────────────────────────────────────────────

pub fn tunnel_slot_index(id: &str) -> Result<usize, String> {
    VALID_TUNNEL_IDS
        .iter()
        .position(|&x| x == id)
        .ok_or_else(|| format!("tunnel id must be one of {}", VALID_TUNNEL_IDS.join(", ")))
}

fn slot_table(slot: usize) -> u32 {
    WG_TABLE_BASE + slot as u32
}

fn slot_rule_pref(slot: usize) -> u32 {
    WG_RULE_PREF_BASE + (slot as u32) * 10
}

fn slot_default_fwmark(slot: usize) -> u32 {
    WG_FWMARK_BASE + slot as u32
}

/// Validate a WireGuard endpoint: `host:port`, `ipv4:port`, or `[ipv6]:port`.
pub fn parse_endpoint_host_port(raw: &str) -> Result<(String, u16), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("endpoint cannot be empty".into());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (v6_s, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid IPv6 endpoint {s:?}; expected [addr]:port"))?;
        let v6: Ipv6Addr = v6_s
            .parse()
            .map_err(|_| format!("invalid IPv6 address in endpoint {s:?}"))?;
        let port = crate::admin::validate::parse_port(port_part)
            .ok_or_else(|| format!("invalid port in endpoint {s:?}"))?;
        return Ok((v6.to_string(), port));
    }
    let (host, port_s) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid endpoint {s:?}; expected host:port"))?;
    let port = crate::admin::validate::parse_port(port_s)
        .ok_or_else(|| format!("invalid port in endpoint {s:?}"))?;
    if host.parse::<Ipv4Addr>().is_ok() || crate::admin::validate::is_hostname(host) {
        Ok((host.to_string(), port))
    } else {
        Err(format!("invalid host in endpoint {s:?}"))
    }
}

pub fn normalize_and_validate_tunnel(t: &mut WgTunnelConfig) -> Result<(), String> {
    let slot = tunnel_slot_index(t.id.trim())?;
    t.id = VALID_TUNNEL_IDS[slot].to_string();
    t.name = t.name.trim().to_string();
    if t.name.is_empty() {
        t.name = t.id.clone();
    }
    if t.name.len() > 64 || t.name.bytes().any(|b| b.is_ascii_control()) {
        return Err("tunnel name must be 1..=64 printable characters".into());
    }

    let priv_bytes = key_from_base64(&t.private_key)
        .map_err(|e| format!("invalid interface privateKey: {e}"))?;
    t.private_key = key_to_base64(&priv_bytes);
    t.public_key = key_to_base64(&x25519_public_from_private(&priv_bytes));

    if t.mtu == 0 {
        t.mtu = DEFAULT_MTU;
    }
    if !(1280..=9000).contains(&t.mtu) {
        return Err("MTU must be between 1280 and 9000".into());
    }

    if t.addresses.is_empty() {
        return Err("at least one IPv4 or IPv6 interface CIDR address is required".into());
    }
    let mut clean_addrs = Vec::with_capacity(t.addresses.len());
    for raw in &t.addresses {
        let a = WgAllowedIp::parse_cidr(raw)?;
        clean_addrs.push(a.to_cidr_string());
    }
    t.addresses = clean_addrs;

    if t.peers.len() > MAX_PEERS_PER_TUNNEL {
        return Err(format!("at most {MAX_PEERS_PER_TUNNEL} peers per tunnel"));
    }
    let mut seen_peers = std::collections::HashSet::new();
    for p in &mut t.peers {
        let pub_bytes = key_from_base64(&p.public_key)
            .map_err(|e| format!("invalid peer publicKey: {e}"))?;
        p.public_key = key_to_base64(&pub_bytes);
        if !seen_peers.insert(p.public_key.clone()) {
            return Err(format!("duplicate peer publicKey {}", p.public_key));
        }
        if let Some(ref raw_psk) = p.preshared_key {
            let trimmed = raw_psk.trim();
            if trimmed.is_empty() {
                p.preshared_key = None;
            } else {
                let psk_bytes = key_from_base64(trimmed)
                    .map_err(|e| format!("invalid peer presharedKey: {e}"))?;
                p.preshared_key = Some(key_to_base64(&psk_bytes));
            }
        }
        if let Some(ref raw_ep) = p.endpoint {
            let trimmed = raw_ep.trim();
            if trimmed.is_empty() {
                p.endpoint = None;
            } else {
                let (h, port) = parse_endpoint_host_port(trimmed)?;
                p.endpoint = Some(if h.contains(':') {
                    format!("[{h}]:{port}")
                } else {
                    format!("{h}:{port}")
                });
            }
        }
        let mut clean_aips = Vec::with_capacity(p.allowed_ips.len());
        for raw_ip in &p.allowed_ips {
            let a = WgAllowedIp::parse_cidr(raw_ip)?;
            clean_aips.push(a.to_cidr_string());
        }
        p.allowed_ips = clean_aips;
    }

    if t.routing_mode == WgRoutingMode::FullTunnel && t.fwmark == 0 {
        t.fwmark = slot_default_fwmark(slot);
    }
    Ok(())
}

// ── wg-quick .conf Parser & Exporter ────────────────────────────────────────

/// Parse a `wg-quick` `.conf` file into a validated `WgTunnelConfig`.
pub fn parse_wg_quick_conf(
    text: &str,
    id_hint: Option<&str>,
    name_hint: Option<&str>,
) -> Result<WgTunnelConfig, String> {
    let mut tunnel = WgTunnelConfig {
        id: id_hint.unwrap_or("wg0").trim().to_string(),
        name: name_hint.unwrap_or("").trim().to_string(),
        enabled: false,
        ..Default::default()
    };

    enum Section {
        None,
        Interface,
        Peer,
    }
    let mut section = Section::None;
    let mut cur_peer: Option<WgPeerConfig> = None;

    let split_csv = |v: &str| -> Vec<String> {
        v.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    };

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            match name.as_str() {
                "interface" => {
                    if let Some(p) = cur_peer.take() {
                        tunnel.peers.push(p);
                    }
                    section = Section::Interface;
                }
                "peer" => {
                    if let Some(p) = cur_peer.take() {
                        tunnel.peers.push(p);
                    }
                    cur_peer = Some(WgPeerConfig::default());
                    section = Section::Peer;
                }
                _ => {
                    if let Some(p) = cur_peer.take() {
                        tunnel.peers.push(p);
                    }
                    section = Section::None;
                }
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match section {
            Section::Interface => match key.as_str() {
                "privatekey" => tunnel.private_key = val.to_string(),
                "address" => tunnel.addresses.extend(split_csv(val)),
                "mtu" => {
                    tunnel.mtu = val
                        .parse::<u16>()
                        .map_err(|_| format!("invalid MTU value {val:?}"))?;
                }
                "listenport" => {
                    tunnel.listen_port = val
                        .parse::<u16>()
                        .map_err(|_| format!("invalid ListenPort value {val:?}"))?;
                }
                "fwmark" => {
                    tunnel.fwmark = if let Some(hex_s) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
                        u32::from_str_radix(hex_s, 16)
                    } else {
                        val.parse::<u32>()
                    }
                    .map_err(|_| format!("invalid FwMark value {val:?}"))?;
                }
                _ => {}
            },
            Section::Peer => {
                if let Some(p) = cur_peer.as_mut() {
                    match key.as_str() {
                        "publickey" => p.public_key = val.to_string(),
                        "presharedkey" => p.preshared_key = Some(val.to_string()),
                        "endpoint" => p.endpoint = Some(val.to_string()),
                        "allowedips" => p.allowed_ips.extend(split_csv(val)),
                        "persistentkeepalive" => {
                            p.persistent_keepalive = if val.eq_ignore_ascii_case("off") {
                                0
                            } else {
                                val.parse::<u16>()
                                    .map_err(|_| format!("invalid PersistentKeepalive {val:?}"))?
                            };
                        }
                        _ => {}
                    }
                }
            }
            Section::None => {}
        }
    }
    if let Some(p) = cur_peer.take() {
        tunnel.peers.push(p);
    }

    let is_full_tunnel = tunnel.peers.iter().any(|p| {
        p.allowed_ips
            .iter()
            .any(|ip| matches!(ip.trim(), "0.0.0.0/0" | "::/0"))
    });
    tunnel.routing_mode = if is_full_tunnel {
        WgRoutingMode::FullTunnel
    } else {
        WgRoutingMode::Split
    };

    normalize_and_validate_tunnel(&mut tunnel)?;
    Ok(tunnel)
}

/// Export a tunnel configuration in `wg-quick` `.conf` format.
/// Redacts `PrivateKey` and `PresharedKey` unless `include_secrets` is `true`.
pub fn export_wg_quick_conf(tunnel: &WgTunnelConfig, include_secrets: bool) -> String {
    let mut out = String::new();
    out.push_str("[Interface]\n");
    if include_secrets && !tunnel.private_key.is_empty() {
        out.push_str(&format!("PrivateKey = {}\n", tunnel.private_key));
    } else {
        out.push_str("PrivateKey = <REDACTED>\n");
    }
    if !tunnel.addresses.is_empty() {
        out.push_str(&format!("Address = {}\n", tunnel.addresses.join(", ")));
    }
    if tunnel.listen_port > 0 {
        out.push_str(&format!("ListenPort = {}\n", tunnel.listen_port));
    }
    if tunnel.mtu > 0 {
        out.push_str(&format!("MTU = {}\n", tunnel.mtu));
    }
    if tunnel.fwmark > 0 {
        out.push_str(&format!("FwMark = {:#x}\n", tunnel.fwmark));
    }
    for p in &tunnel.peers {
        out.push_str("\n[Peer]\n");
        out.push_str(&format!("PublicKey = {}\n", p.public_key));
        if let Some(ref psk) = p.preshared_key
            && !psk.is_empty()
        {
            if include_secrets {
                out.push_str(&format!("PresharedKey = {psk}\n"));
            } else {
                out.push_str("PresharedKey = <REDACTED>\n");
            }
        }
        if let Some(ref ep) = p.endpoint
            && !ep.is_empty()
        {
            out.push_str(&format!("Endpoint = {ep}\n"));
        }
        if !p.allowed_ips.is_empty() {
            out.push_str(&format!("AllowedIPs = {}\n", p.allowed_ips.join(", ")));
        }
        if p.persistent_keepalive > 0 {
            out.push_str(&format!("PersistentKeepalive = {}\n", p.persistent_keepalive));
        }
    }
    out
}

// ── Pure-Rust Kernel Bring-Up / Teardown ────────────────────────────────────

async fn resolve_endpoint_addr(ep: &str, fwmark: u32) -> Result<SocketAddr, String> {
    let (host, port) = parse_endpoint_host_port(ep)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let lookup_str = format!("{host}:{port}");
    let addrs = tokio::net::lookup_host(&lookup_str)
        .await
        .map_err(|e| format!("DNS resolution failed for endpoint {ep}: {e}"))?;
    super::first_reachable(addrs, fwmark)
        .ok_or_else(|| format!("DNS resolution returned no addresses for endpoint {ep}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WgRoutingPlan {
    pub table: u32,
    pub pref: u32,
    pub fwmark: u32,
    pub v4_default: bool,
    pub v6_default: bool,
    pub v6_unreachable_leak_block: bool,
    pub v4_suppress_and_fwmark_rules: bool,
    pub v6_suppress_and_fwmark_rules: bool,
    pub table_routes: Vec<WgAllowedIp>,
    pub dst_rules: Vec<WgAllowedIp>,
}

pub(crate) fn plan_tunnel_routing(
    slot: usize,
    mode: WgRoutingMode,
    fwmark: u32,
    all_allowed: &[WgAllowedIp],
) -> WgRoutingPlan {
    let table = slot_table(slot);
    let pref = slot_rule_pref(slot);

    let mut specific: Vec<WgAllowedIp> = Vec::new();
    for a in all_allowed {
        if a.cidr == 0 {
            continue;
        }
        let canon = WgAllowedIp {
            ip: wg_netlink::mask_ip_prefix(a.ip, a.cidr),
            cidr: a.cidr,
        };
        if !specific.contains(&canon) {
            specific.push(canon);
        }
    }

    match mode {
        WgRoutingMode::Split => WgRoutingPlan {
            table,
            pref,
            fwmark,
            v4_default: false,
            v6_default: false,
            v6_unreachable_leak_block: false,
            v4_suppress_and_fwmark_rules: false,
            v6_suppress_and_fwmark_rules: false,
            table_routes: specific.clone(),
            dst_rules: specific,
        },
        WgRoutingMode::FullTunnel => {
            let v4_default = all_allowed
                .iter()
                .any(|a| matches!(a.ip, IpAddr::V4(_)) && a.cidr == 0);
            let v6_default = all_allowed
                .iter()
                .any(|a| matches!(a.ip, IpAddr::V6(_)) && a.cidr == 0);
            let v6_unreachable_leak_block = v4_default && !v6_default;
            let v4_suppress_and_fwmark_rules = v4_default;
            let v6_suppress_and_fwmark_rules = v6_default || v6_unreachable_leak_block;
            let dst_rules = specific
                .iter()
                .filter(|a| match a.ip {
                    IpAddr::V4(_) => !v4_suppress_and_fwmark_rules,
                    IpAddr::V6(_) => !v6_suppress_and_fwmark_rules,
                })
                .cloned()
                .collect();
            WgRoutingPlan {
                table,
                pref,
                fwmark,
                v4_default,
                v6_default,
                v6_unreachable_leak_block,
                v4_suppress_and_fwmark_rules,
                v6_suppress_and_fwmark_rules,
                table_routes: specific,
                dst_rules,
            }
        }
    }
}

pub async fn apply_tunnel_up(tunnel: &WgTunnelConfig) -> Result<(), String> {
    let slot = tunnel_slot_index(&tunnel.id)?;
    let priv_key = key_from_base64(&tunnel.private_key)?;
    let fwmark = if tunnel.routing_mode == WgRoutingMode::FullTunnel && tunnel.fwmark == 0 {
        slot_default_fwmark(slot)
    } else {
        tunnel.fwmark
    };
    let mut peers_set = Vec::with_capacity(tunnel.peers.len());
    for p in &tunnel.peers {
        let pub_key = key_from_base64(&p.public_key)?;
        let psk = match p.preshared_key.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(key_from_base64(s)?),
            _ => None,
        };
        let endpoint = match p.endpoint.as_deref() {
            Some(ep) if !ep.trim().is_empty() => Some(resolve_endpoint_addr(ep, fwmark).await?),
            _ => None,
        };
        let mut allowed_ips = Vec::with_capacity(p.allowed_ips.len());
        for cidr in &p.allowed_ips {
            allowed_ips.push(WgAllowedIp::parse_cidr(cidr)?);
        }
        peers_set.push(WgPeerSet {
            public_key: pub_key,
            preshared_key: psk,
            remove_me: false,
            replace_allowedips: true,
            update_only: false,
            endpoint,
            persistent_keepalive: Some(p.persistent_keepalive),
            allowed_ips,
        });
    }

    let dev_set = WgDeviceSet {
        ifname: tunnel.id.clone(),
        private_key: Some(priv_key),
        listen_port: (tunnel.listen_port > 0).then_some(tunnel.listen_port),
        fwmark: Some(fwmark),
        replace_peers: true,
        peers: peers_set,
    };

    let id = tunnel.id.clone();
    let addrs: Vec<WgAllowedIp> = tunnel
        .addresses
        .iter()
        .map(|a| WgAllowedIp::parse_cidr(a))
        .collect::<Result<Vec<_>, _>>()?;
    let mtu = u32::from(tunnel.mtu);
    let mode = tunnel.routing_mode;
    let all_allowed: Vec<WgAllowedIp> = dev_set
        .peers
        .iter()
        .flat_map(|p| p.allowed_ips.clone())
        .collect();

    tokio::task::spawn_blocking(move || -> Result<(), String> {
        wg_netlink::create_wg_link(&id)?;
        wg_netlink::wg_set_device(&dev_set)?;
        wg_netlink::flush_wg_addrs(&id)?;
        for a in &addrs {
            wg_netlink::add_wg_addr(&id, a.ip, a.cidr)?;
        }
        wg_netlink::set_wg_link_mtu_and_up(&id, mtu, true)?;

        let plan = plan_tunnel_routing(slot, mode, fwmark, &all_allowed);
        // Clean any prior slot policy rules and dedicated-table routes (both Split and FullTunnel)
        // before installing the fresh plan so TABLE_MAIN is never polluted and no stale routes remain.
        teardown_slot_policy_blocking(slot);

        if plan.v4_default {
            wg_netlink::replace_wg_route(&id, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, plan.table)?;
        }
        if plan.v4_suppress_and_fwmark_rules {
            wg_netlink::add_wg_suppress_main_rule(libc::AF_INET as u8, plan.pref)?;
            wg_netlink::add_wg_fwmark_rule(
                libc::AF_INET as u8,
                plan.pref + 1,
                plan.fwmark,
                plan.table,
                true,
            )?;
        }
        if plan.v6_default {
            wg_netlink::replace_wg_route(&id, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0, plan.table)?;
        } else if plan.v6_unreachable_leak_block {
            // IPv4-only full-tunnel peer: block IPv6 default egress via unreachable ::/0 so
            // dual-stack LAN hosts cannot silently leak IPv6 out rmnet_data*.
            wg_netlink::replace_wg_unreachable_route_v6(plan.table)?;
        }
        if plan.v6_suppress_and_fwmark_rules {
            wg_netlink::add_wg_suppress_main_rule(libc::AF_INET6 as u8, plan.pref)?;
            wg_netlink::add_wg_fwmark_rule(
                libc::AF_INET6 as u8,
                plan.pref + 1,
                plan.fwmark,
                plan.table,
                true,
            )?;
        }
        for aip in &plan.table_routes {
            let _ = wg_netlink::replace_wg_route(&id, aip.ip, aip.cidr, plan.table);
        }
        for aip in &plan.dst_rules {
            let _ = wg_netlink::add_wg_dst_rule(aip.ip, aip.cidr, plan.pref, plan.table);
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("wireguard up join error: {e}"))?
}

fn teardown_slot_policy_blocking(slot: usize) {
    let table = slot_table(slot);
    let pref = slot_rule_pref(slot);
    for fam in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let _ = wg_netlink::del_wg_rule_by_priority(fam, pref);
        let _ = wg_netlink::del_wg_rule_by_priority(fam, pref + 1);
    }
    let _ = wg_netlink::flush_wg_table_routes(table, None);
}

pub async fn apply_tunnel_down(id: &str) -> Result<(), String> {
    let slot = tunnel_slot_index(id)?;
    let iface = VALID_TUNNEL_IDS[slot].to_string();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        teardown_slot_policy_blocking(slot);
        wg_netlink::delete_wg_link(&iface)
    })
    .await
    .map_err(|e| format!("wireguard down join error: {e}"))?
}

/// Synchronize active `masquerade: true` WireGuard tunnel interfaces (`wg0`..`wg3`)
/// into `table inet cellcore` NAT masquerade rules.
pub async fn sync_wg_firewall_masquerade() {
    let mut ifaces: Vec<String> = load_store()
        .tunnels
        .into_iter()
        .filter(|t| t.enabled && t.masquerade)
        .map(|t| t.id)
        .collect();
    ifaces.sort();
    ifaces.dedup();
    let prev = crate::dataplane::firewall_nft::get_wg_masquerade_ifaces();
    crate::dataplane::firewall_nft::set_wg_masquerade_ifaces(ifaces.clone());
    // The rules also hold each tunnel's packet size.
    if prev != ifaces || load_store().tunnels.iter().any(|t| t.enabled) {
        let _ = crate::dataplane::firewall_nft::reapply_live_firewall().await;
    }
}

/// Reconcile all WireGuard slots (`wg0`..`wg3`) against persisted state:
/// brings UP enabled tunnels, tears down disabled or absent slots, and syncs
/// `table inet cellcore` NAT masquerade rules.
pub async fn reconcile_all() -> Vec<String> {
    let store = load_store();
    let mut errs = Vec::new();
    for slot_id in VALID_TUNNEL_IDS {
        match store.tunnels.iter().find(|t| t.id == slot_id) {
            Some(t) if t.enabled => {
                if let Err(e) = apply_tunnel_up(t).await {
                    errs.push(format!("{slot_id}: {e}"));
                }
            }
            _ => {
                if let Err(e) = apply_tunnel_down(slot_id).await {
                    errs.push(format!("{slot_id}: {e}"));
                }
            }
        }
    }
    sync_wg_firewall_masquerade().await;
    errs
}

/// Try the tunnels again that are on but not there: at boot the name of the other end often
/// cannot be looked up yet. Returns what still fails.
pub async fn bring_up_missing() -> Vec<String> {
    let mut errs = Vec::new();
    for t in load_store().tunnels.iter().filter(|t| t.enabled) {
        let present = std::path::Path::new(&crate::paths::p(&format!("/sys/class/net/{}", t.id))).exists();
        if !present && let Err(e) = apply_tunnel_up(t).await {
            errs.push(format!("{}: {e}", t.id));
        }
    }
    errs
}

// ── View Construction with Live Netlink Telemetry ───────────────────────────

fn build_tunnel_view(tunnel: &WgTunnelConfig, live: Option<&WgDeviceInfo>, now: u64) -> WgTunnelView {
    let mut total_rx = 0u64;
    let mut total_tx = 0u64;
    let peers: Vec<WgPeerView> = tunnel
        .peers
        .iter()
        .map(|p| {
            let live_peer = live.and_then(|d| {
                d.peers
                    .iter()
                    .find(|lp| key_to_base64(&lp.public_key) == p.public_key)
            });
            let (live_ep, hs, hs_age, rx, tx) = match live_peer {
                Some(lp) => {
                    let hs_u64 = (lp.last_handshake_sec > 0).then_some(lp.last_handshake_sec as u64);
                    let age = hs_u64.map(|t| now.saturating_sub(t));
                    (
                        lp.endpoint.map(|e| e.to_string()),
                        hs_u64,
                        age,
                        lp.rx_bytes,
                        lp.tx_bytes,
                    )
                }
                None => (None, None, None, 0, 0),
            };
            total_rx = total_rx.saturating_add(rx);
            total_tx = total_tx.saturating_add(tx);
            WgPeerView {
                public_key: p.public_key.clone(),
                has_preshared_key: p.preshared_key.as_deref().is_some_and(|s| !s.is_empty()),
                endpoint: p.endpoint.clone(),
                live_endpoint: live_ep,
                allowed_ips: p.allowed_ips.clone(),
                persistent_keepalive: p.persistent_keepalive,
                last_handshake: hs,
                handshake_age: hs_age,
                rx_bytes: rx,
                tx_bytes: tx,
            }
        })
        .collect();

    WgTunnelView {
        id: tunnel.id.clone(),
        name: tunnel.name.clone(),
        enabled: tunnel.enabled,
        has_private_key: !tunnel.private_key.is_empty(),
        public_key: tunnel.public_key.clone(),
        addresses: tunnel.addresses.clone(),
        mtu: tunnel.mtu,
        listen_port: tunnel.listen_port,
        live_listen_port: live.map(|d| d.listen_port).filter(|&p| p > 0),
        fwmark: tunnel.fwmark,
        routing_mode: tunnel.routing_mode,
        masquerade: tunnel.masquerade,
        up: live.is_some(),
        rx_bytes: total_rx,
        tx_bytes: total_tx,
        peers,
        exported_conf: export_wg_quick_conf(tunnel, false),
    }
}

async fn query_tunnel_view(tunnel: &WgTunnelConfig) -> WgTunnelView {
    let id = tunnel.id.clone();
    let live = tokio::task::spawn_blocking(move || wg_netlink::wg_get_device(&id).ok())
        .await
        .ok()
        .flatten();
    build_tunnel_view(tunnel, live.as_ref(), now_secs())
}

// ── CLI / Programmatic Helper API ───────────────────────────────────────────

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WgUpsertInput {
    pub id: Option<String>,
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub private_key: Option<String>,
    pub addresses: Vec<String>,
    pub mtu: Option<u16>,
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    pub routing_mode: Option<WgRoutingMode>,
    pub masquerade: Option<bool>,
    pub peers: Vec<WgPeerConfig>,
}

/// Generate a fresh Base64 `(private_key, public_key)` pair.
pub fn wg_keygen() -> (String, String) {
    let (sk, pk) = generate_keypair();
    (key_to_base64(&sk), key_to_base64(&pk))
}

/// Return full WireGuard tunnel status JSON (redacted, with live kernel telemetry).
pub async fn wg_list() -> Result<serde_json::Value, String> {
    let store = load_store();
    let kernel_available = tokio::task::spawn_blocking(wg_netlink::is_kernel_wireguard_available)
        .await
        .unwrap_or(false);
    let mut views = Vec::with_capacity(store.tunnels.len());
    for t in &store.tunnels {
        views.push(query_tunnel_view(t).await);
    }
    Ok(serde_json::json!({
        "status": "ok",
        "kernelAvailable": kernel_available,
        "maxTunnels": MAX_TUNNELS,
        "validIds": VALID_TUNNEL_IDS,
        "tunnels": views,
    }))
}

/// Create or update a WireGuard tunnel, persisting at `0600` and applying kernel state.
pub async fn wg_upsert(input: WgUpsertInput) -> Result<WgTunnelView, String> {
    let mut store = load_store();
    let target_id = match input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => {
            let slot = tunnel_slot_index(id)?;
            VALID_TUNNEL_IDS[slot].to_string()
        }
        None => VALID_TUNNEL_IDS
            .iter()
            .find(|&&cand| !store.tunnels.iter().any(|t| t.id == cand))
            .map(|&s| s.to_string())
            .ok_or_else(|| format!("maximum of {MAX_TUNNELS} WireGuard tunnels reached"))?,
    };

    let existing = store.tunnels.iter().find(|t| t.id == target_id).cloned();
    if existing.is_none() && store.tunnels.len() >= MAX_TUNNELS {
        return Err(format!("maximum of {MAX_TUNNELS} WireGuard tunnels reached"));
    }

    let private_key = match input.private_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(k) => k.to_string(),
        None => match existing.as_ref().filter(|e| !e.private_key.is_empty()) {
            Some(e) => e.private_key.clone(),
            None => wg_keygen().0,
        },
    };

    let mut peers = input.peers;
    if let Some(ref prev) = existing {
        for p in &mut peers {
            if p.preshared_key.is_none()
                && let Some(prev_p) = prev.peers.iter().find(|ep| ep.public_key == p.public_key)
            {
                p.preshared_key = prev_p.preshared_key.clone();
            }
        }
    }

    let mut tunnel = WgTunnelConfig {
        id: target_id.clone(),
        name: input
            .name
            .or_else(|| existing.as_ref().map(|e| e.name.clone()))
            .unwrap_or_else(|| target_id.clone()),
        enabled: input
            .enabled
            .unwrap_or_else(|| existing.as_ref().is_some_and(|e| e.enabled)),
        private_key,
        public_key: String::new(),
        addresses: input.addresses,
        mtu: input
            .mtu
            .unwrap_or_else(|| existing.as_ref().map_or(DEFAULT_MTU, |e| e.mtu)),
        listen_port: input
            .listen_port
            .unwrap_or_else(|| existing.as_ref().map_or(0, |e| e.listen_port)),
        fwmark: input
            .fwmark
            .unwrap_or_else(|| existing.as_ref().map_or(0, |e| e.fwmark)),
        routing_mode: input
            .routing_mode
            .unwrap_or_else(|| existing.as_ref().map_or(WgRoutingMode::Split, |e| e.routing_mode)),
        masquerade: input
            .masquerade
            .unwrap_or_else(|| existing.as_ref().is_none_or(|e| e.masquerade)),
        peers,
    };

    normalize_and_validate_tunnel(&mut tunnel)?;

    if tunnel.enabled {
        apply_tunnel_up(&tunnel).await?;
    } else if existing.as_ref().is_some_and(|e| e.enabled) {
        let _ = apply_tunnel_down(&tunnel.id).await;
    }

    if let Some(pos) = store.tunnels.iter().position(|t| t.id == tunnel.id) {
        store.tunnels[pos] = tunnel.clone();
    } else {
        store.tunnels.push(tunnel.clone());
        store.tunnels.sort_by(|a, b| a.id.cmp(&b.id));
    }
    save_store(&store)?;
    sync_wg_firewall_masquerade().await;
    Ok(query_tunnel_view(&tunnel).await)
}

async fn wg_import_conf_inner(
    id: Option<String>,
    name: Option<String>,
    conf: &str,
    enabled: bool,
    masquerade: Option<bool>,
) -> Result<WgTunnelView, String> {
    let store = load_store();
    let chosen_id = match id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => {
            let slot = tunnel_slot_index(explicit)?;
            VALID_TUNNEL_IDS[slot].to_string()
        }
        None => VALID_TUNNEL_IDS
            .iter()
            .find(|&&cand| !store.tunnels.iter().any(|t| t.id == cand))
            .map(|&s| s.to_string())
            .ok_or_else(|| format!("maximum of {MAX_TUNNELS} WireGuard tunnels reached"))?,
    };
    let parsed = parse_wg_quick_conf(conf, Some(&chosen_id), name.as_deref())?;
    wg_upsert(WgUpsertInput {
        id: Some(parsed.id),
        name: Some(parsed.name),
        enabled: Some(enabled),
        private_key: Some(parsed.private_key),
        addresses: parsed.addresses,
        mtu: Some(parsed.mtu),
        listen_port: Some(parsed.listen_port),
        fwmark: Some(parsed.fwmark),
        routing_mode: Some(parsed.routing_mode),
        masquerade: Some(masquerade.unwrap_or(parsed.masquerade)),
        peers: parsed.peers,
    })
    .await
}

/// What an imported file asks for that is not carried over, in words for the owner.
fn conf_leftovers(conf: &str) -> Vec<String> {
    let has = |key: &str| {
        conf.lines()
            .filter_map(|l| l.split('#').next()?.split_once('='))
            .find(|(k, v)| k.trim().eq_ignore_ascii_case(key) && !v.trim().is_empty())
            .map(|(_, v)| v.trim().to_string())
    };
    let mut out = Vec::new();
    if let Some(dns) = has("DNS") {
        out.push(format!("DNS servers in the file ({dns}) are not used. Set them for the LAN if you want them."));
    }
    let scripts: Vec<&str> = ["Table", "PreUp", "PostUp", "PreDown", "PostDown"].into_iter().filter(|k| has(k).is_some()).collect();
    if !scripts.is_empty() {
        out.push(format!("Not carried over: {}.", scripts.join(", ")));
    }
    out
}

/// Import a `wg-quick` `.conf` text as a new or updated WireGuard tunnel.
pub async fn wg_import_conf(
    id: Option<String>,
    name: Option<String>,
    conf: &str,
    enabled: bool,
) -> Result<WgTunnelView, String> {
    wg_import_conf_inner(id, name, conf, enabled, None).await
}

/// Enable or disable an existing WireGuard tunnel.
pub async fn wg_toggle(id: &str, enabled: bool) -> Result<WgTunnelView, String> {
    let slot = tunnel_slot_index(id)?;
    let canonical = VALID_TUNNEL_IDS[slot];
    let mut store = load_store();
    let pos = store
        .tunnels
        .iter()
        .position(|t| t.id == canonical)
        .ok_or_else(|| format!("WireGuard tunnel {canonical} not found"))?;
    let mut updated = store.tunnels[pos].clone();
    updated.enabled = enabled;
    if enabled {
        apply_tunnel_up(&updated).await?;
    } else {
        apply_tunnel_down(canonical).await?;
    }
    store.tunnels[pos] = updated.clone();
    save_store(&store)?;
    sync_wg_firewall_masquerade().await;
    Ok(query_tunnel_view(&updated).await)
}

/// Tear down and delete a WireGuard tunnel.
pub async fn wg_delete(id: &str) -> Result<(), String> {
    let slot = tunnel_slot_index(id)?;
    let canonical = VALID_TUNNEL_IDS[slot];
    let mut store = load_store();
    let before = store.tunnels.len();
    store.tunnels.retain(|t| t.id != canonical);
    if store.tunnels.len() == before {
        return Err(format!("WireGuard tunnel {canonical} not found"));
    }
    let _ = apply_tunnel_down(canonical).await;
    save_store(&store)?;
    sync_wg_firewall_masquerade().await;
    Ok(())
}

// ── HTTP Handlers & Router ──────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostWireGuardReq {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    conf: Option<String>,
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    mtu: Option<u16>,
    #[serde(default)]
    listen_port: Option<u16>,
    #[serde(default)]
    fwmark: Option<u32>,
    #[serde(default)]
    routing_mode: Option<WgRoutingMode>,
    #[serde(default)]
    masquerade: Option<bool>,
    #[serde(default)]
    peers: Vec<WgPeerConfig>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToggleReq {
    enabled: bool,
}

pub async fn get_wireguard() -> Response {
    match wg_list().await {
        Ok(v) => ok(v),
        Err(e) => server(e),
    }
}

pub async fn post_wireguard(State(ctx): State<HttpCtx>, Json(req): Json<PostWireGuardReq>) -> Response {
    if let Some(action) = req.action.as_deref() {
        match action {
            "generate_keypair" => {
                let (private_key, public_key) = wg_keygen();
                audit(&ctx, "vpn: generated WireGuard X25519 keypair");
                return ok(serde_json::json!({
                    "status": "ok",
                    "privateKey": private_key,
                    "publicKey": public_key,
                }));
            }
            "import_conf" => {
                let Some(conf) = req.conf.as_deref() else {
                    return bad("conf field is required for import_conf");
                };
                let _g = mutate_lock().await;
                return match wg_import_conf_inner(
                    req.id,
                    req.name,
                    conf,
                    req.enabled.unwrap_or(false),
                    req.masquerade,
                )
                .await
                {
                    Ok(view) => {
                        audit(&ctx, format!("vpn: imported WireGuard tunnel {}", view.id));
                        ok(serde_json::json!({ "status": "ok", "tunnel": view, "notes": conf_leftovers(conf) }))
                    }
                    Err(e) => bad(e),
                };
            }
            other => return bad(format!("unsupported action {other:?}")),
        }
    }

    let _g = mutate_lock().await;
    match wg_upsert(WgUpsertInput {
        id: req.id,
        name: req.name,
        enabled: req.enabled,
        private_key: req.private_key,
        addresses: req.addresses,
        mtu: req.mtu,
        listen_port: req.listen_port,
        fwmark: req.fwmark,
        routing_mode: req.routing_mode,
        masquerade: req.masquerade,
        peers: req.peers,
    })
    .await
    {
        Ok(view) => {
            audit(
                &ctx,
                format!(
                    "vpn: saved WireGuard tunnel {} (mode={}, enabled={})",
                    view.id,
                    view.routing_mode.as_str(),
                    view.enabled
                ),
            );
            ok(serde_json::json!({ "status": "ok", "tunnel": view }))
        }
        Err(e) => bad(e),
    }
}

pub async fn post_wireguard_toggle(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ToggleReq>,
) -> Response {
    if tunnel_slot_index(&id).is_err() {
        return bad(format!("tunnel id must be one of {}", VALID_TUNNEL_IDS.join(", ")));
    }
    let _g = mutate_lock().await;
    match wg_toggle(&id, req.enabled).await {
        Ok(view) => {
            audit(&ctx, format!("vpn: toggled WireGuard tunnel {} enabled={}", view.id, view.enabled));
            ok(serde_json::json!({ "status": "ok", "tunnel": view }))
        }
        Err(e) if e.contains("not found") => fail(StatusCode::NOT_FOUND, e),
        Err(e) => server(e),
    }
}

pub async fn delete_wireguard(
    State(ctx): State<HttpCtx>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if tunnel_slot_index(&id).is_err() {
        return bad(format!("tunnel id must be one of {}", VALID_TUNNEL_IDS.join(", ")));
    }
    let _g = mutate_lock().await;
    match wg_delete(&id).await {
        Ok(()) => {
            audit(&ctx, format!("vpn: deleted WireGuard tunnel {id}"));
            ok(serde_json::json!({ "status": "ok", "id": id }))
        }
        Err(e) if e.contains("not found") => fail(StatusCode::NOT_FOUND, e),
        Err(e) => server(e),
    }
}

/// Generic WireGuard REST routes (`/api/v1/vpn/wireguard*`).
pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/vpn/wireguard", get(get_wireguard).post(post_wireguard))
        .route("/api/v1/vpn/wireguard/{id}/toggle", post(post_wireguard_toggle))
        .route("/api/v1/vpn/wireguard/{id}", delete(delete_wireguard))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_import_names_what_it_leaves_out() {
        assert!(conf_leftovers("[Interface]\nAddress = 10.0.0.2/32\nDNS =\n# DNS = 1.1.1.1\n").is_empty());
        let notes = conf_leftovers("[Interface]\nDNS = 10.64.0.1\nPostUp = iptables -A x\nTable = off\n");
        assert_eq!(notes.len(), 2);
        assert!(notes[0].contains("10.64.0.1"));
        assert_eq!(notes[1], "Not carried over: Table, PostUp.");
    }

    #[test]
    fn wg_quick_conf_import_export_and_secret_redaction() {
        let (priv_b64, pub_b64) = wg_keygen();
        let (_, peer_pub) = wg_keygen();
        let (psk_b64, _) = wg_keygen();

        let conf = format!(
            "# Test dual-stack tunnel\n\
             [Interface]\n\
             PrivateKey = {priv_b64}\n\
             Address = 10.66.66.2/32, fd42:42:42::2/128\n\
             MTU = 1380\n\
             ListenPort = 51825\n\
             \n\
             [Peer]\n\
             PublicKey = {peer_pub}\n\
             PresharedKey = {psk_b64}\n\
             Endpoint = [2001:db8::1]:51820\n\
             AllowedIPs = 0.0.0.0/0, ::/0\n\
             PersistentKeepalive = 25\n"
        );

        let parsed = parse_wg_quick_conf(&conf, Some("wg1"), Some("Office")).unwrap();
        assert_eq!(parsed.id, "wg1");
        assert_eq!(parsed.name, "Office");
        assert_eq!(parsed.public_key, pub_b64);
        assert_eq!(parsed.mtu, 1380);
        assert_eq!(parsed.listen_port, 51825);
        assert_eq!(parsed.routing_mode, WgRoutingMode::FullTunnel);
        assert_ne!(parsed.fwmark, 0, "full tunnel gets automatic fwmark");
        assert_eq!(parsed.addresses, vec!["10.66.66.2/32", "fd42:42:42::2/128"]);
        assert_eq!(parsed.peers.len(), 1);
        assert_eq!(parsed.peers[0].endpoint.as_deref(), Some("[2001:db8::1]:51820"));

        let redacted = export_wg_quick_conf(&parsed, false);
        assert!(!redacted.contains(&priv_b64), "private key leaked in redacted export");
        assert!(!redacted.contains(&psk_b64), "preshared key leaked in redacted export");
        assert!(redacted.contains("PrivateKey = <REDACTED>"));
        assert!(redacted.contains("PresharedKey = <REDACTED>"));

        let full = export_wg_quick_conf(&parsed, true);
        assert!(full.contains(&priv_b64));
        assert!(full.contains(&psk_b64));
        let roundtrip = parse_wg_quick_conf(&full, Some("wg1"), Some("Office")).unwrap();
        assert_eq!(roundtrip.public_key, parsed.public_key);
        assert_eq!(roundtrip.peers, parsed.peers);
    }

    #[test]
    fn validation_rejects_bad_ids_keys_cidrs_and_enforces_max_4() {
        let (priv_b64, _) = wg_keygen();
        let (_, peer_pub) = wg_keygen();

        // Invalid tunnel ID
        let mut t = WgTunnelConfig {
            id: "wg4".into(),
            private_key: priv_b64.clone(),
            addresses: vec!["10.0.0.2/32".into()],
            ..Default::default()
        };
        assert!(normalize_and_validate_tunnel(&mut t).is_err());

        // Invalid Base64 key
        t.id = "wg0".into();
        t.private_key = "not-a-valid-key".into();
        assert!(normalize_and_validate_tunnel(&mut t).is_err());

        // Invalid CIDR prefix
        t.private_key = priv_b64.clone();
        t.addresses = vec!["10.0.0.2/33".into()];
        assert!(normalize_and_validate_tunnel(&mut t).is_err());

        // Valid split-tunnel config
        t.addresses = vec!["10.0.0.2/32".into(), "fd00::2/128".into()];
        t.peers = vec![WgPeerConfig {
            public_key: peer_pub,
            preshared_key: None,
            endpoint: Some("vpn.example.com:51820".into()),
            allowed_ips: vec!["10.10.0.0/16".into(), "fd00:10::/48".into()],
            persistent_keepalive: 25,
        }];
        normalize_and_validate_tunnel(&mut t).unwrap();
        assert_eq!(t.routing_mode, WgRoutingMode::Split);

        // Max 4 tunnels in backup import
        let mut over = WireGuardStore::default();
        for i in 0..5 {
            let mut x = t.clone();
            x.id = format!("wg{i}");
            over.tunnels.push(x);
        }
        assert!(import_from_backup(over).is_err());
    }

    #[tokio::test]
    async fn persistence_redaction_and_backup_roundtrip_0600() {
        use std::os::unix::fs::PermissionsExt;
        let sbx = crate::paths::TestSandbox::new("wg-store");
        let (priv_b64, pub_b64) = wg_keygen();
        let (_, peer_pub) = wg_keygen();
        let (psk_b64, _) = wg_keygen();

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let view = wg_upsert(WgUpsertInput {
                    id: Some("wg0".into()),
                    name: Some("Lab".into()),
                    enabled: Some(false),
                    private_key: Some(priv_b64.clone()),
                    addresses: vec!["10.77.0.2/32".into()],
                    mtu: Some(1420),
                    listen_port: Some(0),
                    fwmark: Some(0),
                    routing_mode: Some(WgRoutingMode::Split),
                    masquerade: None,
                    peers: vec![WgPeerConfig {
                        public_key: peer_pub.clone(),
                        preshared_key: Some(psk_b64.clone()),
                        endpoint: Some("198.51.100.1:51820".into()),
                        allowed_ips: vec!["10.77.0.0/24".into()],
                        persistent_keepalive: 25,
                    }],
                })
                .await
                .unwrap();

                assert_eq!(view.id, "wg0");
                assert_eq!(view.public_key, pub_b64);
                assert!(view.has_private_key);
                assert!(view.peers[0].has_preshared_key);

                let view_json = serde_json::to_string(&view).unwrap();
                assert!(!view_json.contains(&priv_b64), "privateKey leaked in GET view");
                assert!(!view_json.contains(&psk_b64), "presharedKey leaked in GET view");

                let path = crate::paths::p("/etc/cellcore/wireguard.json");
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "wireguard.json must be 0600");

                // Redacted backup strips secrets, restore preserves local secrets!
                let redacted_bk = export_for_backup(false);
                assert!(redacted_bk.tunnels[0].private_key.is_empty());
                assert!(redacted_bk.tunnels[0].peers[0].preshared_key.is_none());
                let restored = import_from_backup(redacted_bk).unwrap();
                assert_eq!(restored.tunnels[0].private_key, priv_b64);
                assert_eq!(restored.tunnels[0].peers[0].preshared_key.as_deref(), Some(psk_b64.as_str()));

                // Delete cleans up store
                wg_delete("wg0").await.unwrap();
                assert!(load_store().tunnels.is_empty());
            })
            .await;
    }

    #[test]
    fn full_tunnel_ipv4_only_emits_ipv6_unreachable_leak_block() {
        let allowed_v4_only = vec![
            WgAllowedIp::parse_cidr("0.0.0.0/0").unwrap(),
            WgAllowedIp::parse_cidr("10.99.0.0/16").unwrap(),
        ];
        let plan = plan_tunnel_routing(0, WgRoutingMode::FullTunnel, WG_FWMARK_BASE, &allowed_v4_only);
        assert_eq!(plan.table, 51830);
        assert_eq!(plan.pref, 1430);
        assert!(plan.v4_default);
        assert!(!plan.v6_default);
        assert!(
            plan.v6_unreachable_leak_block,
            "IPv4-only full tunnel must install IPv6 unreachable ::/0 leak block"
        );
        assert!(plan.v4_suppress_and_fwmark_rules);
        assert!(
            plan.v6_suppress_and_fwmark_rules,
            "IPv4-only full tunnel must install IPv6 suppress_prefixlength + not-fwmark rules"
        );
        assert_eq!(plan.table_routes, vec![WgAllowedIp::parse_cidr("10.99.0.0/16").unwrap()]);
        assert!(plan.dst_rules.is_empty());

        // Dual-stack full tunnel routes ::/0 via wg instead of unreachable leak block.
        let allowed_dual = vec![
            WgAllowedIp::parse_cidr("0.0.0.0/0").unwrap(),
            WgAllowedIp::parse_cidr("::/0").unwrap(),
        ];
        let dual_plan = plan_tunnel_routing(1, WgRoutingMode::FullTunnel, WG_FWMARK_BASE + 1, &allowed_dual);
        assert_eq!(dual_plan.table, 51831);
        assert_eq!(dual_plan.pref, 1440);
        assert!(dual_plan.v4_default && dual_plan.v6_default);
        assert!(!dual_plan.v6_unreachable_leak_block);
        assert!(dual_plan.v4_suppress_and_fwmark_rules && dual_plan.v6_suppress_and_fwmark_rules);
    }

    #[test]
    fn split_tunnel_uses_dedicated_table_never_table_main_and_transitions_cleanly() {
        let split_allowed = vec![
            WgAllowedIp::parse_cidr("10.20.1.55/24").unwrap(),
            WgAllowedIp::parse_cidr("fd00:20::1/48").unwrap(),
            WgAllowedIp::parse_cidr("0.0.0.0/0").unwrap(),
        ];
        let split = plan_tunnel_routing(2, WgRoutingMode::Split, 0, &split_allowed);
        assert_eq!(split.table, 51832);
        assert_ne!(split.table, crate::netlink::TABLE_MAIN);
        assert_eq!(split.pref, 1450);
        assert!(!split.v4_default && !split.v6_default && !split.v6_unreachable_leak_block);
        assert!(!split.v4_suppress_and_fwmark_rules && !split.v6_suppress_and_fwmark_rules);
        let expected_routes = vec![
            WgAllowedIp::parse_cidr("10.20.1.0/24").unwrap(),
            WgAllowedIp::parse_cidr("fd00:20::/48").unwrap(),
        ];
        assert_eq!(split.table_routes, expected_routes);
        assert_eq!(split.dst_rules, expected_routes);

        // Transitioning the same slot to FullTunnel reuses table 51832 / pref 1450,
        // so teardown_slot_policy_blocking(2) removes all prior split rules and table routes.
        let full = plan_tunnel_routing(
            2,
            WgRoutingMode::FullTunnel,
            slot_default_fwmark(2),
            &[WgAllowedIp::parse_cidr("0.0.0.0/0").unwrap()],
        );
        assert_eq!(full.table, split.table);
        assert_eq!(full.pref, split.pref);
        assert!(full.v4_default && full.v6_unreachable_leak_block);
        assert!(full.dst_rules.is_empty());
    }

    #[test]
    fn masquerade_defaults_true_serializes_and_renders_firewall_nft_rule() {
        let (priv_b64, _) = wg_keygen();
        let (_, peer_pub) = wg_keygen();
        // Legacy JSON omitting `masquerade` must deserialize with `masquerade: true`.
        let legacy_json = serde_json::json!({
            "id": "wg0",
            "name": "Legacy",
            "enabled": true,
            "privateKey": priv_b64,
            "addresses": ["10.88.0.2/32"],
            "peers": [{
                "publicKey": peer_pub,
                "allowedIps": ["10.88.0.0/24"]
            }]
        });
        let parsed: WgTunnelConfig = serde_json::from_value(legacy_json).unwrap();
        assert!(parsed.masquerade, "masquerade must default to true");

        let view = build_tunnel_view(&parsed, None, 1_790_000_000);
        assert!(view.masquerade);
        let view_val = serde_json::to_value(&view).unwrap();
        assert_eq!(view_val["masquerade"], serde_json::json!(true));

        // Verify firewall_nft renders the wg-masquerade NAT rule for enabled masqueraded tunnels.
        let fw_cfg = crate::dataplane::firewall_nft::FirewallConfig::default();
        let rt = crate::dataplane::firewall_nft::ApplyRuntimeContext {
            wg_masquerade_ifaces: vec!["wg0".into(), "wg2".into()],
            ..Default::default()
        };
        let nft = crate::dataplane::firewall_nft::render_nft_ruleset(&fw_cfg, rt);
        assert!(
            nft.contains("oifname { \"wg0\", \"wg2\" } meta nfproto ipv4 masquerade comment \"cellcore:wg-masquerade\""),
            "expected wg-masquerade rule in rendered nftables script:\n{nft}"
        );
    }
}
