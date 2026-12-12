//! One-shot pure-Rust (zero-fork) importer for legacy `/etc/config/*` OpenWrt
//! files into `/etc/cellcore/{settings,profiles,network,firewall,system}.json`.

use std::{collections::HashMap, fs, net::Ipv4Addr, path::Path};

use serde_json::{Value, json};

use crate::state::{DaemonSettings, ETC_QM_DIR, atomic_write};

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
        for (i, b) in net.iter().enumerate() {
            if b.stype == "interface" && b.name == "lan" {
                if let Some(d) = b.get("device").or_else(|| b.get("ifname")) { lan_iface = d.to_string(); }
                if let Some(ip) = b.get("ipaddr") { lan_ip = ip.to_string(); }
                if let Some(m) = b.get("netmask") { lan_prefix = mask_to_prefix(m); }
                if let Some(l) = b.lists.get("dns") { dns.extend(l.iter().cloned()); }
            } else if matches!(b.stype.as_str(), "route" | "route6") && let Some(tgt) = b.get("target") {
                let target = if tgt.contains('/') { tgt.to_string() } else { format!("{tgt}/{}", b.get("netmask").map(mask_to_prefix).unwrap_or(32)) };
                routes.push(json!({
                    "id": format!("uci-rt-{i}"), "name": format!("Imported {tgt}"), "target": target,
                    "gateway": b.get("gateway"), "interface": b.get("interface"),
                    "metric": b.get("metric").and_then(|m| m.parse::<u32>().ok()), "enabled": b.get("disabled") != Some("1"),
                }));
            }
        }
        if let Some(dhcp) = read_first_uci(&["dhcp"]) {
            for (i, b) in dhcp.iter().filter(|b| b.stype == "host").enumerate() {
                if let (Some(mac), Some(ip)) = (b.get("mac"), b.get("ip")) {
                    reservations.push(json!({ "id": format!("uci-res-{i}"), "mac": mac, "ip": ip, "hostname": b.get("name").unwrap_or("") }));
                }
            }
        }
        let doc = json!({
            "lanIface": lan_iface, "lanIp": lan_ip, "lanPrefix": lan_prefix, "dnsServers": dns, "staticRoutes": routes,
            "dhcp": { "enabled": false, "startIp": "192.168.1.100", "endIp": "192.168.1.200", "leaseSecs": 43200, "dnsServers": [], "domain": "lan", "reservations": reservations },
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
                let proto = match b.get("proto").unwrap_or("tcp") { "udp" => "udp", "tcp udp" | "both" => "both", _ => "tcp" };
                pfs.push(json!({
                    "id": format!("uci-pf-{i}"), "name": b.get("name").unwrap_or("Imported Forward"),
                    "enabled": b.get("enabled") != Some("0"), "proto": proto, "srcCidr": b.get("src_ip"),
                    "externalPort": ext, "internalIp": dip, "internalPort": b.get("dest_port"),
                }));
            } else if b.stype == "rule" && let Some(tgt) = b.get("target") {
                let action = match tgt.to_ascii_lowercase().as_str() { "accept" => "accept", "reject" => "reject", _ => "drop" };
                rules.push(json!({
                    "id": format!("uci-rule-{i}"), "name": b.get("name").unwrap_or("Imported Rule"),
                    "enabled": b.get("enabled") != Some("0"), "direction": if b.get("dest").is_some() { "lan_forward" } else { "wan_in" },
                    "proto": b.get("proto").unwrap_or("any"), "srcCidr": b.get("src_ip"),
                    "dstCidr": b.get("dest_ip"), "dstPort": b.get("dest_port"), "action": action,
                }));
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
        assert_eq!(net["dhcp"]["reservations"][0]["mac"], "02:aa:bb:cc:dd:ee");
        let fw: Value = serde_json::from_str(&fs::read_to_string(sbx.root.join("etc/cellcore/firewall.json")).unwrap()).unwrap();
        assert_eq!(fw["portForwards"][0]["externalPort"], "8443");
    }
}
