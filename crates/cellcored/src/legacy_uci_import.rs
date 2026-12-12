//! One-shot pure-Rust (zero-fork) importer for legacy `/etc/config/*` OpenWrt
//! files into `/etc/cellcore/{settings,profiles,network,firewall,system}.json`.

use std::{
    collections::HashMap,
    fs,
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

use serde_json::{Value, json};

use crate::{
    admin::validate::{ipv4_in_subnet, is_ip_or_cidr},
    dataplane::{
        dhcp_lan,
        firewall_nft::{FirewallRule, PortForward, validate_firewall_rule, validate_port_forward},
    },
    state::{DaemonSettings, ETC_QM_DIR, atomic_write},
};

#[derive(Debug, Clone, Default)]
pub struct UciBlock {
    pub stype: String,
    pub name: String,
    pub opts: HashMap<String, String>,
    pub lists: HashMap<String, Vec<String>>,
}

impl UciBlock {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.opts.get(k).map(String::as_str)
    }
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && ((t.starts_with('\'') && t.ends_with('\'')) || (t.starts_with('"') && t.ends_with('"'))) {
        t[1..t.len() - 1].replace("'\\''", "'")
    } else {
        t.to_string()
    }
}

/// Pure-Rust parser for `/etc/config/<name>` files (zero `/sbin/uci` forks).
pub fn parse_uci_file(text: &str) -> Vec<UciBlock> {
    let mut blocks = Vec::new();
    let mut cur: Option<UciBlock> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            if let Some(b) = cur.take() { blocks.push(b); }
            let mut it = rest.split_whitespace();
            cur = Some(UciBlock {
                stype: unquote(it.next().unwrap_or("")),
                name: unquote(it.next().unwrap_or("")),
                ..Default::default()
            });
        } else if let Some(rest) = line.strip_prefix("option ")
            && let Some(b) = cur.as_mut()
            && let Some((k, v)) = rest.split_once(char::is_whitespace)
        {
            b.opts.insert(k.trim().to_string(), unquote(v));
        } else if let Some(rest) = line.strip_prefix("list ")
            && let Some(b) = cur.as_mut()
            && let Some((k, v)) = rest.split_once(char::is_whitespace)
        {
            b.lists.entry(k.trim().to_string()).or_default().push(unquote(v));
        }
    }
    if let Some(b) = cur { blocks.push(b); }
    blocks
}

fn read_first_uci(names: &[&str]) -> Option<Vec<UciBlock>> {
    names.iter().find_map(|n| {
        let raw = fs::read_to_string(crate::paths::p(&format!("/etc/config/{n}"))).ok()?;
        let parsed = parse_uci_file(&raw);
        (!parsed.is_empty()).then_some(parsed)
    })
}

fn target_missing(rel: &str) -> bool {
    !Path::new(&crate::paths::p(&format!("{ETC_QM_DIR}/{rel}"))).exists()
}

fn write_json_once(rel: &str, v: &Value) -> bool {
    let dst = crate::paths::p(&format!("{ETC_QM_DIR}/{rel}"));
    !Path::new(&dst).exists()
        && serde_json::to_vec_pretty(v)
            .ok()
            .is_some_and(|b| atomic_write(Path::new(&dst), &b, 0o600).is_ok())
}

fn mask_to_prefix(mask: &str) -> u8 {
    mask.parse::<Ipv4Addr>().map(|ip| u32::from(ip).leading_ones() as u8).unwrap_or(24)
}

fn is_wan_or_mhi_iface(iface: &str) -> bool {
    let low = iface.trim().to_ascii_lowercase();
    low.starts_with("wan") || low.starts_with("mhi")
}

fn is_real_linux_netdev(iface: &str, lan_iface: &str) -> bool {
    let name = iface.trim();
    if name.is_empty() || name.len() > 15 {
        return false;
    }
    if name == lan_iface || name == "lo" {
        return true;
    }
    if Path::new(&crate::paths::p(&format!("/sys/class/net/{name}"))).exists() {
        return true;
    }
    const NETDEV_PREFIXES: &[&str] = &[
        "br-", "eth", "en", "wlan", "rmnet", "wwan", "wg", "tun", "tap",
        "tailscale", "vlan", "bond", "usb", "veth", "dummy", "gre", "sit", "ip6tnl",
    ];
    NETDEV_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn raw_uci_proto(b: &UciBlock) -> String {
    if let Some(list) = b.lists.get("proto")
        && !list.is_empty()
    {
        return list.join(" ");
    }
    b.get("proto").unwrap_or("").to_string()
}

/// Normalize UCI firewall `proto` to `firewall_nft`'s canonical values
/// (`"tcp"`, `"udp"`, `"both"`, `"icmp"`, `"icmpv6"`, `"any"`).
/// Returns `None` for unsupported L4 protocols (`igmp`, `esp`, `gre`, etc.).
fn normalize_uci_rule_proto(raw: &str) -> Option<&'static str> {
    let tokens: Vec<String> = raw
        .split(|c: char| c.is_ascii_whitespace() || c == '+' || c == ',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return Some("any");
    }
    if tokens.len() == 1 {
        return match tokens[0].as_str() {
            "all" | "any" => Some("any"),
            "tcp" | "6" => Some("tcp"),
            "udp" | "17" => Some("udp"),
            "both" => Some("both"),
            "icmp" | "1" => Some("icmp"),
            "icmpv6" | "ipv6-icmp" | "58" => Some("icmpv6"),
            _ => None,
        };
    }
    if tokens.len() == 2 {
        let a = tokens[0].as_str();
        let b = tokens[1].as_str();
        if matches!((a, b), ("tcp", "udp") | ("udp", "tcp") | ("6", "17") | ("17", "6")) {
            return Some("both");
        }
    }
    None
}

fn derive_uci_dhcp_pool(
    dhcp_blocks: &[UciBlock],
    lan_ip: &str,
    lan_prefix: u8,
) -> (String, String) {
    let fallback = dhcp_lan::default_pool_for_lan(lan_ip, lan_prefix);
    let Ok(lan_v4) = lan_ip.trim().parse::<Ipv4Addr>() else {
        return fallback;
    };
    if !(8..=30).contains(&lan_prefix) {
        return fallback;
    }
    let Some(lan_dhcp) = dhcp_blocks
        .iter()
        .find(|b| b.stype == "dhcp" && (b.name == "lan" || b.get("interface") == Some("lan")))
    else {
        return fallback;
    };
    let Some(start_off) = lan_dhcp.get("start").and_then(|s| s.trim().parse::<u32>().ok()) else {
        return fallback;
    };
    let Some(limit) = lan_dhcp
        .get("limit")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&l| l >= 1)
    else {
        return fallback;
    };
    let mask = u32::MAX << (32 - u32::from(lan_prefix));
    let net = u32::from(lan_v4) & mask;
    let bcast = net | !mask;
    let Some(s_u32) = net.checked_add(start_off) else {
        return fallback;
    };
    let Some(e_u32) = s_u32.checked_add(limit.saturating_sub(1)) else {
        return fallback;
    };
    let s_ip = Ipv4Addr::from(s_u32);
    let e_ip = Ipv4Addr::from(e_u32);
    if s_u32 <= e_u32
        && s_u32 > net
        && e_u32 < bcast
        && ipv4_in_subnet(s_ip, lan_v4, lan_prefix)
        && ipv4_in_subnet(e_ip, lan_v4, lan_prefix)
    {
        (s_ip.to_string(), e_ip.to_string())
    } else {
        fallback
    }
}

/// Run one-shot legacy UCI import for any missing `/etc/cellcore/*.json` stores.
pub fn run_one_shot_import() -> Vec<String> {
    let mut imported = Vec::new();
    if target_missing("settings.json") && let Some(blocks) = read_first_uci(&["cellcore", "quecmanager"]) {
        let mut s = DaemonSettings::default();
        for b in &blocks {
            if (b.name == "eth_link" || b.stype == "eth_link") && let Some(v) = b.get("speed_limit") {
                s.eth_link_speed = v.to_string();
            }
            if let Some(v) = b.get("ttl_value").and_then(|x| x.parse::<u8>().ok()) { s.ttl_value = Some(v); }
            if let Some(v) = b.get("ping_host") { s.ping_host = v.to_string(); }
        }
        if let Ok(v) = serde_json::to_value(&s) && write_json_once("settings.json", &v) {
            imported.push("settings.json".into());
        }
    }
    if target_missing("profiles.json") && let Some(blocks) = read_first_uci(&["cellprofiles", "quecprofiles"]) {
        let items: Vec<Value> = blocks.iter().filter(|b| b.stype == "profile").enumerate().filter_map(|(i, b)| {
            Some(json!({
                "index": i, "name": b.get("name")?, "iccid": b.get("iccid")?, "imei": b.get("imei").unwrap_or(""),
                "apn": b.get("apn")?, "pdp_type": b.get("pdp_type").unwrap_or("IPV4V6"),
                "lte_bands": b.get("lte_bands").unwrap_or(""), "sa_nr5g_bands": b.get("sa_nr5g_bands").unwrap_or(""),
                "nsa_nr5g_bands": b.get("nsa_nr5g_bands").unwrap_or(""), "network_type": b.get("network_type").unwrap_or("LTE:NR5G"),
                "ttl": b.get("ttl").unwrap_or("0"), "mobile_provider": b.get("mobile_provider").unwrap_or("Other"),
                "mbn_profile": b.get("mbn_profile").unwrap_or(""), "paused": b.get("paused").unwrap_or("0"),
            }))
        }).collect();
        if !items.is_empty() && write_json_once("profiles.json", &Value::Array(items)) {
            imported.push("profiles.json".into());
        }
    }
    if target_missing("network.json") && let Some(net) = read_first_uci(&["network"]) {
        let (mut lan_iface, mut lan_ip, mut lan_prefix) = ("br-lan".to_string(), "192.168.1.1".to_string(), 24u8);
        let (mut routes, mut dns, mut reservations) = (Vec::new(), Vec::new(), Vec::new());

        // Pass 1: resolve LAN interface, IP/prefix, and DNS before importing routes.
        for b in &net {
            if b.stype == "interface" && b.name == "lan" {
                if let Some(d) = b.get("device").or_else(|| b.get("ifname")) { lan_iface = d.trim().to_string(); }
                if let Some(ip) = b.get("ipaddr") { lan_ip = ip.trim().to_string(); }
                if let Some(m) = b.get("netmask") { lan_prefix = mask_to_prefix(m.trim()); }
                if let Some(l) = b.lists.get("dns") { dns.extend(l.iter().cloned()); }
            }
        }

        // Pass 2: import only main-table routes with valid target, skipping non-main policy tables
        // and logical QCMAP WAN/MHI dummy routes.
        for (i, b) in net.iter().enumerate() {
            if !matches!(b.stype.as_str(), "route" | "route6") {
                continue;
            }
            let Some(tgt_raw) = b.get("target").map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            // Skip non-main policy routing tables (e.g. QCMAP/mwan3 table 301).
            if let Some(tbl) = b.get("table").map(str::trim).filter(|s| !s.is_empty())
                && !tbl.eq_ignore_ascii_case("main")
                && tbl != "254"
            {
                continue;
            }
            let raw_iface = b.get("interface").map(str::trim).filter(|s| !s.is_empty());
            if raw_iface.is_some_and(is_wan_or_mhi_iface) {
                continue;
            }
            // Map logical UCI "lan" -> resolved lan_iface (e.g. "br-lan") before netdev check.
            let mapped_iface = raw_iface.map(|ifn| {
                if ifn.eq_ignore_ascii_case("lan") {
                    lan_iface.clone()
                } else {
                    ifn.to_string()
                }
            });
            let gateway = b
                .get("gateway")
                .map(str::trim)
                .filter(|g| g.parse::<IpAddr>().is_ok())
                .map(str::to_string);
            let has_real_netdev = mapped_iface
                .as_deref()
                .is_some_and(|ifn| is_real_linux_netdev(ifn, &lan_iface));
            if gateway.is_none() && !has_real_netdev {
                continue;
            }

            let is_v6 = b.stype == "route6" || tgt_raw.contains(':');
            let target = if tgt_raw.contains('/') {
                tgt_raw.to_string()
            } else if is_v6 {
                let plen = b
                    .get("netmask")
                    .and_then(|m| m.trim().parse::<u8>().ok())
                    .filter(|&n| n <= 128)
                    .unwrap_or(128);
                format!("{tgt_raw}/{plen}")
            } else {
                format!("{tgt_raw}/{}", b.get("netmask").map(mask_to_prefix).unwrap_or(32))
            };
            if !is_ip_or_cidr(&target) {
                continue;
            }
            routes.push(json!({
                "id": format!("uci-rt-{i}"), "name": format!("Imported {tgt_raw}"), "target": target,
                "gateway": gateway, "interface": mapped_iface,
                "metric": b.get("metric").and_then(|m| m.parse::<u32>().ok()), "enabled": b.get("disabled") != Some("1"),
            }));
        }

        let (mut start_ip, mut end_ip) = dhcp_lan::default_pool_for_lan(&lan_ip, lan_prefix);
        if let Some(dhcp) = read_first_uci(&["dhcp"]) {
            (start_ip, end_ip) = derive_uci_dhcp_pool(&dhcp, &lan_ip, lan_prefix);
            for (i, b) in dhcp.iter().filter(|b| b.stype == "host").enumerate() {
                if let (Some(mac), Some(ip)) = (b.get("mac"), b.get("ip")) {
                    reservations.push(json!({ "id": format!("uci-res-{i}"), "mac": mac, "ip": ip, "hostname": b.get("name").unwrap_or("") }));
                }
            }
        }
        let doc = json!({
            "lanIface": lan_iface, "lanIp": lan_ip, "lanPrefix": lan_prefix, "dnsServers": dns, "staticRoutes": routes,
            "dhcp": { "enabled": false, "startIp": start_ip, "endIp": end_ip, "leaseSecs": 43200, "dnsServers": [], "domain": "lan", "reservations": reservations },
            "ippt": { "enabled": false, "mac": "auto", "leaseSecs": 90 },
        });
        if write_json_once("network.json", &doc) { imported.push("network.json".into()); }
    }
    if target_missing("firewall.json") && let Some(fw) = read_first_uci(&["firewall"]) {
        let (mut pfs, mut rules) = (Vec::new(), Vec::new());
        for (i, b) in fw.iter().enumerate() {
            if b.stype == "redirect" && b.get("target").unwrap_or("DNAT").eq_ignore_ascii_case("DNAT")
                && let (Some(ext), Some(dip)) = (b.get("src_dport"), b.get("dest_ip"))
            {
                let raw_p = raw_uci_proto(b);
                let proto = match normalize_uci_rule_proto(&raw_p) {
                    Some("udp") => "udp",
                    Some("both") | Some("any") => "both",
                    Some("tcp") => "tcp",
                    _ => {
                        eprintln!(
                            "cellcored: legacy UCI import skipped firewall redirect {:?}: unsupported proto {:?}",
                            b.get("name").unwrap_or("Imported Forward"),
                            raw_p
                        );
                        continue;
                    }
                };
                let pf = PortForward {
                    id: format!("uci-pf-{i}"),
                    name: b.get("name").unwrap_or("Imported Forward").to_string(),
                    enabled: b.get("enabled") != Some("0"),
                    proto: proto.to_string(),
                    src_cidr: b.get("src_ip").map(str::to_string),
                    external_port: ext.trim().to_string(),
                    internal_ip: dip.trim().to_string(),
                    internal_port: b.get("dest_port").map(|s| s.trim().to_string()),
                };
                if validate_port_forward(&pf).is_ok()
                    && let Ok(v) = serde_json::to_value(&pf)
                {
                    pfs.push(v);
                }
            } else if b.stype == "rule" && let Some(tgt) = b.get("target") {
                let raw_p = raw_uci_proto(b);
                let Some(mut proto) = normalize_uci_rule_proto(&raw_p) else {
                    eprintln!(
                        "cellcored: legacy UCI import skipped firewall rule {:?}: unsupported proto {:?}",
                        b.get("name").unwrap_or("Imported Rule"),
                        raw_p
                    );
                    continue;
                };
                let dst_port = b
                    .get("dest_port")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if dst_port.is_some() && proto == "any" {
                    proto = "both";
                }
                let action = match tgt.to_ascii_lowercase().as_str() { "accept" => "accept", "reject" => "reject", _ => "drop" };
                let rule = FirewallRule {
                    id: format!("uci-rule-{i}"),
                    name: b.get("name").unwrap_or("Imported Rule").to_string(),
                    enabled: b.get("enabled") != Some("0"),
                    direction: if b.get("dest").is_some() { "lan_forward" } else { "wan_in" }.to_string(),
                    proto: proto.to_string(),
                    src_cidr: b.get("src_ip").map(|s| s.trim().to_string()),
                    dst_cidr: b.get("dest_ip").map(|s| s.trim().to_string()),
                    dst_port,
                    action: action.to_string(),
                };
                if let Err(err) = validate_firewall_rule(&rule) {
                    eprintln!(
                        "cellcored: legacy UCI import skipped firewall rule {:?}: {err}",
                        rule.name
                    );
                    continue;
                }
                if let Ok(v) = serde_json::to_value(&rule) {
                    rules.push(v);
                }
            }
        }
        let doc = json!({
            "enabled": true, "wanDefaultDrop": true, "lanSafeGuard": true, "sshAllowLan": true, "sshPort": 22,
            "tcpMssClamp": true, "natMasquerade": true, "dmzIp": null, "hwOffloadMode": "ipa",
            "portForwards": pfs, "rules": rules,
        });
        if write_json_once("firewall.json", &doc) { imported.push("firewall.json".into()); }
    }
    if target_missing("system.json") && let Some(sys) = read_first_uci(&["system"]) {
        let s = sys.iter().find(|b| b.stype == "system");
        let n = sys.iter().find(|b| b.stype == "timeserver");
        let doc = json!({
            "hostname": s.and_then(|b| b.get("hostname")).unwrap_or("cellcore"),
            "zonename": s.and_then(|b| b.get("zonename")).unwrap_or("UTC"),
            "timezone": s.and_then(|b| b.get("timezone")).unwrap_or("UTC0"),
            "ntpEnabled": n.and_then(|b| b.get("enabled")) != Some("0"),
            "ntpServer": n.and_then(|b| b.get("enable_server")) == Some("1"),
            "ntpServers": n.and_then(|b| b.lists.get("server")).cloned().unwrap_or_default(),
        });
        if write_json_once("system.json", &doc) { imported.push("system.json".into()); }
    }
    imported
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::{
        dhcp_lan::{NetworkConfig, validate_network_config},
        firewall_nft::{FirewallConfig, validate_firewall_config},
    };

    #[test]
    fn imports_all_legacy_uci_files_once_without_overwriting() {
        let sbx = crate::paths::TestSandbox::new("legacy-uci-import");
        sbx.write("/etc/config/cellcore", "config eth_link 'eth_link'\n\toption speed_limit '1000'\n");
        sbx.write("/etc/config/cellprofiles", "config profile\n\toption name 'TMO'\n\toption iccid '89012600000000000001'\n\toption apn 'fast.t-mobile.com'\n");
        sbx.write("/etc/config/network", "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.100.1'\n\toption netmask '255.255.252.0'\nconfig route\n\toption interface 'lan'\n\toption target '10.20.0.0'\n\toption netmask '255.255.0.0'\n\toption gateway '192.168.100.2'\n");
        sbx.write("/etc/config/dhcp", "config host\n\toption name 'srv'\n\toption mac '02:aa:bb:cc:dd:ee'\n\toption ip '192.168.100.10'\n");
        sbx.write("/etc/config/firewall", "config redirect\n\toption name 'Web'\n\toption proto 'tcp'\n\toption src_dport '8443'\n\toption dest_ip '192.168.100.10'\n\toption dest_port '443'\n");
        sbx.write("/etc/config/system", "config system\n\toption hostname 'modem-box'\n\toption zonename 'UTC'\n\toption timezone 'UTC0'\nconfig timeserver 'ntp'\n\tlist server 'time.cloudflare.com'\n");

        let first = run_one_shot_import();
        assert_eq!(first.len(), 5, "{first:?}");
        assert!(run_one_shot_import().is_empty());

        let net: Value = serde_json::from_str(&fs::read_to_string(sbx.root.join("etc/cellcore/network.json")).unwrap()).unwrap();
        assert_eq!(net["lanPrefix"], 22);
        assert_eq!(net["staticRoutes"][0]["target"], "10.20.0.0/16");
        assert_eq!(net["staticRoutes"][0]["interface"], "br-lan");
        assert_eq!(net["dhcp"]["enabled"], false);
        assert_eq!(net["dhcp"]["startIp"], "192.168.100.100");
        assert_eq!(net["dhcp"]["endIp"], "192.168.100.200");
        assert_eq!(net["dhcp"]["reservations"][0]["mac"], "02:aa:bb:cc:dd:ee");
        let fw: Value = serde_json::from_str(&fs::read_to_string(sbx.root.join("etc/cellcore/firewall.json")).unwrap()).unwrap();
        assert_eq!(fw["portForwards"][0]["externalPort"], "8443");
    }

    #[test]
    fn skips_policy_tables_qcmap_wan_routes_fixes_v6_host_prefix_and_normalizes_firewall() {
        let sbx = crate::paths::TestSandbox::new("legacy-uci-realistic");
        sbx.write(
            "/etc/config/network",
            "\
config route
\toption interface 'lan'
\toption target '10.20.0.0'
\toption netmask '255.255.0.0'
\toption gateway '192.168.100.2'

config route
\toption interface 'lan'
\toption target '172.16.10.0/24'
\toption gateway '192.168.100.2'
\toption table 'main'

config route
\toption interface 'lan'
\toption target '172.16.20.0/24'
\toption gateway '192.168.100.2'
\toption table '254'

config route
\toption interface 'lan'
\toption target '10.99.0.0/16'
\toption gateway '192.168.100.2'
\toption table '301'

config route
\toption interface 'wan'
\toption target '0.0.0.0'
\toption netmask '0.0.0.0'

config route
\toption interface 'waneth0'
\toption target '198.51.100.0/24'

config route
\toption interface 'mhi0'
\toption target '198.51.100.1'

config route6
\toption interface 'wan_v6'
\toption target '::/0'

config route6
\toption interface 'lan'
\toption target '2001:db8::42'
\toption gateway 'fe80::1'

config route
\toption interface 'logical_orphan'
\toption target '10.44.0.0/24'

config interface 'lan'
\toption device 'br-lan'
\toption ipaddr '192.168.100.1'
\toption netmask '255.255.252.0'
",
        );
        sbx.write(
            "/etc/config/dhcp",
            "\
config dhcp 'lan'
\toption interface 'lan'
\toption start '150'
\toption limit '51'

config host
\toption name 'host01'
\toption mac '02:aa:bb:cc:dd:ee'
\toption ip '192.168.100.10'
",
        );
        sbx.write(
            "/etc/config/firewall",
            "\
config rule
\toption name 'Allow-DNS-Both'
\toption proto 'tcp udp'
\toption dest_port '53'
\toption target 'ACCEPT'

config rule
\toption name 'Allow-Plus'
\toption proto 'tcp+udp'
\toption dest_port '123'
\toption target 'ACCEPT'

config rule
\toption name 'Allow-All'
\toption proto 'all'
\toption target 'ACCEPT'

config rule
\toption name 'Allow-ICMPv6'
\toption proto 'ipv6-icmp'
\toption target 'ACCEPT'

config rule
\toption name 'Allow-IGMP'
\toption proto 'igmp'
\toption target 'ACCEPT'

config rule
\toption name 'Allow-ESP'
\toption proto 'esp'
\toption target 'ACCEPT'

config rule
\toption name 'Allow-GRE'
\toption proto 'gre'
\toption target 'ACCEPT'
",
        );

        let imported = run_one_shot_import();
        assert!(imported.contains(&"network.json".to_string()));
        assert!(imported.contains(&"firewall.json".to_string()));

        let net_cfg: NetworkConfig = serde_json::from_str(
            &fs::read_to_string(sbx.root.join("etc/cellcore/network.json")).unwrap(),
        )
        .unwrap();
        assert!(validate_network_config(&net_cfg).is_ok(), "{net_cfg:?}");
        assert_eq!(net_cfg.lan_iface, "br-lan");
        assert_eq!(net_cfg.lan_ip, "192.168.100.1");
        assert_eq!(net_cfg.lan_prefix, 22);
        assert!(!net_cfg.dhcp.enabled);
        // Honored UCI start=150, limit=51 relative to 192.168.100.0/22 -> .150..=.200
        assert_eq!(net_cfg.dhcp.start_ip, "192.168.100.150");
        assert_eq!(net_cfg.dhcp.end_ip, "192.168.100.200");
        assert_eq!(net_cfg.dhcp.reservations.len(), 1);
        assert_eq!(net_cfg.dhcp.reservations[0].hostname, "host01");

        // Kept: 3 main-table LAN v4 routes + 1 bare IPv6 host route fixed to /128
        let targets: Vec<&str> = net_cfg.static_routes.iter().map(|r| r.target.as_str()).collect();
        assert_eq!(
            targets,
            vec![
                "10.20.0.0/16",
                "172.16.10.0/24",
                "172.16.20.0/24",
                "2001:db8::42/128",
            ]
        );
        for r in &net_cfg.static_routes {
            assert_eq!(r.interface.as_deref(), Some("br-lan"));
        }

        let fw_cfg: FirewallConfig = serde_json::from_str(
            &fs::read_to_string(sbx.root.join("etc/cellcore/firewall.json")).unwrap(),
        )
        .unwrap();
        assert!(validate_firewall_config(&fw_cfg).is_ok(), "{fw_cfg:?}");
        let rule_summary: Vec<(&str, &str)> = fw_cfg
            .rules
            .iter()
            .map(|r| (r.name.as_str(), r.proto.as_str()))
            .collect();
        assert_eq!(
            rule_summary,
            vec![
                ("Allow-DNS-Both", "both"),
                ("Allow-Plus", "both"),
                ("Allow-All", "any"),
                ("Allow-ICMPv6", "icmpv6"),
            ]
        );
    }
}
