use std::{
    fs,
    net::Ipv4Addr,
    path::Path,
    time::Duration,
};

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::{
    http::HttpCtx,
    parsers::{MpdnRule, QmapLanIpInfo, is_valid_mac, parse_mpdn_rules, parse_qmap_lan_ip},
    smd::Priority,
    state::{save_json_atomic_async, save_json_compact_atomic_async, save_json_compact_tmpfs_async},
    telemetry::{DATA_USAGE_PATH, DATA_USAGE_TMP_PATH},
    uci::{
        detect_wan_rmnet_ifaces_blocking, ensure_uci_config_file, is_valid_uci_ident, run_cmd,
        uci_add_section, uci_commit, uci_get, uci_set, uci_show,
    },
};

use super::{SETTINGS_JSON_PATH, TAILSCALE_INIT, bootstrap::is_read_token, err_resp};

pub async fn get_network_lan(
    State(ctx): State<HttpCtx>,
    who: Option<axum::Extension<crate::http::AuthCtx>>,
) -> Response {
    let native_mode = crate::dataplane::is_native_mode();
    let cmds = if native_mode {
        vec![("AT+QCFG=\"usbnet\"".into(), Duration::from_secs(4))]
    } else {
        vec![
            ("AT+QMAP=\"LANIP\"".into(), Duration::from_secs(4)),
            ("AT+QMAP=\"MPDN_RULE\"".into(), Duration::from_secs(4)),
            ("AT+QMAP=\"DHCPV4DNS\"".into(), Duration::from_secs(4)),
            ("AT+QCFG=\"usbnet\"".into(), Duration::from_secs(4)),
        ]
    };
    let res = ctx.app.smd.exec_batch(cmds, Priority::Interactive).await.ok();
    let get_b = |i: usize| -> String {
        res.as_ref()
            .and_then(|v| v.get(i))
            .and_then(|r| r.as_ref().ok())
            .map(|r| r.body.clone())
            .unwrap_or_default()
    };

    let (lan_ip, mpdn_rules, dhcp_dns_raw, usbnet_raw) = if native_mode {
        (resolve_live_lan_ip(None).await, Vec::new(), String::new(), get_b(0))
    } else {
        let lan_ip = resolve_live_lan_ip(parse_qmap_lan_ip(&get_b(0))).await;
        let mut mpdn_rules = parse_mpdn_rules(&get_b(1));
        if mpdn_rules.iter().any(|r| r.mode != "0" && r.mac.is_empty())
            && Path::new(&crate::paths::p("/etc/config/qcmap_lan")).exists()
        {
            let qcmap_show = uci_show("qcmap_lan").await;
            enrich_mpdn_rules_from_qcmap_lan(&mut mpdn_rules, &qcmap_show);
        }
        (lan_ip, mpdn_rules, get_b(2), get_b(3))
    };
    // LAN client MACs are household inventory: not for monitoring tokens.
    let arp_clients = if is_read_token(&who) { Vec::new() } else { read_arp_macs() };
    let settings = ctx.app.settings.read().await.clone();

    let live_ttl = read_live_mangle_val("iptables", "--ttl-set");
    let live_hl = read_live_mangle_val("ip6tables", "--hl-set");
    let mtu_iface = detect_wan_rmnet_ifaces_blocking()
        .into_iter()
        .next()
        .unwrap_or_else(|| "rmnet_data0".into());
    let live_mtu_opt = fs::read_to_string(crate::paths::p(&format!("/sys/class/net/{mtu_iface}/mtu")))
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok());
    let mtu_enabled = Path::new(&crate::paths::p("/etc/firewall.user.mtu")).exists();
    let file_mtu = if mtu_enabled {
        fs::read_to_string(crate::paths::p("/etc/firewall.user.mtu"))
            .ok()
            .and_then(|content| {
                content
                    .split_whitespace()
                    .skip_while(|&w| w != "mtu")
                    .nth(1)
                    .and_then(|v| v.parse::<u16>().ok())
            })
            .filter(|v| (1280..=1500).contains(v))
    } else {
        None
    };
    let live_mtu = if mtu_enabled {
        live_mtu_opt
            .filter(|&v| v != 1500)
            .or(settings.mtu_value)
            .or(file_mtu)
            .or(live_mtu_opt)
            .unwrap_or(1500)
    } else {
        live_mtu_opt.unwrap_or(1500)
    };
    let (eth_speed, _) = crate::telemetry::read_eth0_speed_and_duplex();
    let dns_uci = uci_get("dhcp.lan.dhcp_option").await.unwrap_or_default();
    let tailscale = query_tailscale_status().await;

    Json(serde_json::json!({
        "lanIp": lan_ip,
        "mpdnRules": mpdn_rules,
        "dhcpDnsRaw": dhcp_dns_raw,
        "usbnetRaw": usbnet_raw,
        "arpClients": arp_clients,
        "ethLink": {
            "currentLimit": settings.eth_link_speed,
            "actualSpeed": eth_speed,
        },
        "ttl": {
            "enabled": live_ttl.unwrap_or(0) > 0,
            "ttl": live_ttl.or(settings.ttl_value).unwrap_or(0),
            "hl": live_hl.or(settings.hl_value).unwrap_or(0),
        },
        "mtu": {
            "enabled": mtu_enabled,
            "value": live_mtu,
        },
        "dns": {
            "uciOption": dns_uci,
            "custom": settings.custom_dns,
        },
        "tailscale": tailscale,
    }))
    .into_response()
}

/// Parse OpenWrt `ubus call network.interface.lan status` IPv4 gateway + prefix.
pub(super) fn parse_ubus_lan_ipv4(status_json: &str) -> Option<(Ipv4Addr, u8)> {
    let v: serde_json::Value = serde_json::from_str(status_json).ok()?;
    let a = v.get("ipv4-address")?.as_array()?.first()?;
    let ip = a.get("address")?.as_str()?.trim().parse::<Ipv4Addr>().ok()?;
    let mask = u8::try_from(a.get("mask")?.as_u64()?).ok()?;
    (1..=32).contains(&mask).then_some((ip, mask))
}

/// Parse UCI `network.lan` IPv4 gateway + CIDR prefix length.
pub(super) fn parse_uci_lan_ipv4(ipaddr_raw: &str, netmask_raw: Option<&str>) -> Option<(Ipv4Addr, u8)> {
    let raw = ipaddr_raw.trim();
    if let Some((ip_s, pfx_s)) = raw.split_once('/') {
        let ip = ip_s.trim().parse::<Ipv4Addr>().ok()?;
        let pfx = pfx_s.trim().parse::<u8>().ok()?;
        if (1..=32).contains(&pfx) {
            return Some((ip, pfx));
        }
    }
    let ip = raw.parse::<Ipv4Addr>().ok()?;
    let prefix = netmask_raw
        .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
        .map(u32::from)
        .filter(|&bits| bits != 0 && bits.leading_ones() + bits.trailing_zeros() == 32)
        .map(|bits| bits.leading_ones() as u8)
        .unwrap_or(24);
    Some((ip, prefix))
}

/// Read active DHCPv4 pool start/end for the LAN subnet from `/var/etc/dnsmasq.conf*`.
pub(super) fn read_dnsmasq_lan_dhcp_range(gw: Ipv4Addr, mask_u32: u32) -> Option<(String, String)> {
    let net_u32 = u32::from(gw) & mask_u32;
    let var_etc = crate::paths::p("/var/etc");
    let mut files: Vec<std::path::PathBuf> = fs::read_dir(&var_etc)
        .ok()?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("dnsmasq.conf"))
        })
        .collect();
    files.sort();

    let mut untagged_fallback: Option<(String, String)> = None;
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for raw_line in text.lines() {
            let Some(rest) = raw_line.trim().strip_prefix("dhcp-range=") else {
                continue;
            };
            let tokens: Vec<&str> = rest.split(',').map(str::trim).collect();
            if tokens.contains(&"static") {
                continue;
            }
            let is_lan_tag = tokens
                .iter()
                .any(|&t| matches!(t, "set:lan" | "tag:lan" | "lan"));
            let mut ips = tokens
                .iter()
                .filter_map(|t| t.parse::<Ipv4Addr>().ok())
                .filter(|ip| (u32::from(*ip) & mask_u32) == net_u32);
            if let (Some(start), Some(end)) = (ips.next(), ips.next()) {
                let pair = (start.to_string(), end.to_string());
                if is_lan_tag {
                    return Some(pair);
                }
                if untagged_fallback.is_none() {
                    untagged_fallback = Some(pair);
                }
            }
        }
    }
    untagged_fallback
}

/// Compute the DHCPv4 pool start/end from UCI `dhcp.lan` options (`start`, `limit`, `ignore`, `dhcpv4`).
pub(super) fn pool_from_uci_dhcp_lan(
    gw: Ipv4Addr,
    prefix: u8,
    opts: &std::collections::BTreeMap<String, String>,
) -> (String, String) {
    let ignored = opts
        .get("ignore")
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes" | "on"));
    let v4_disabled = opts
        .get("dhcpv4")
        .is_some_and(|v| matches!(v.as_str(), "disabled" | "0"));
    if ignored || v4_disabled {
        return (String::new(), String::new());
    }
    let mask_u32 = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix.min(32)) };
    let net_u32 = u32::from(gw) & mask_u32;
    let bcast_u32 = net_u32 | !mask_u32;
    let max_host = if prefix >= 31 { bcast_u32 } else { bcast_u32.saturating_sub(1) };
    let raw_start = match opts.get("start").map(|s| s.trim()) {
        Some(s) if !s.is_empty() => {
            if let Ok(ip) = s.parse::<Ipv4Addr>() {
                u32::from(ip)
            } else if let Ok(off) = s.parse::<u32>() {
                net_u32.saturating_add(off)
            } else {
                net_u32.saturating_add(100)
            }
        }
        _ => net_u32.saturating_add(100),
    };
    let limit: u32 = opts
        .get("limit")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(150);
    if limit == 0 {
        return (String::new(), String::new());
    }
    let start_u32 = raw_start.clamp(net_u32, max_host);
    let end_u32 = start_u32.saturating_add(limit - 1).min(max_host);
    (Ipv4Addr::from(start_u32).to_string(), Ipv4Addr::from(end_u32).to_string())
}

pub(super) async fn resolve_lan_gateway_cidr() -> Option<(Ipv4Addr, u8)> {
    if let Ok(ubus_out) = run_cmd("ubus", &["call", "network.interface.lan", "status"], Duration::from_secs(3)).await
        && let Some(pair) = parse_ubus_lan_ipv4(&ubus_out)
    {
        return Some(pair);
    }
    let net_raw = uci_show("network.lan").await;
    let net_secs = parse_uci_sections(&net_raw, "network");
    let lan_sec = net_secs.get("lan")?;
    let ipaddr = lan_sec.opts.get("ipaddr").map(String::as_str)?;
    parse_uci_lan_ipv4(ipaddr, lan_sec.opts.get("netmask").map(String::as_str))
}

/// Prefer OpenWrt's live LAN interface (`ubus`/`network.lan`) and `dnsmasq`/`dhcp.lan` pool over stale `AT+QMAP="LANIP"`.
pub(super) async fn resolve_live_lan_ip(qmap_fallback: Option<QmapLanIpInfo>) -> Option<QmapLanIpInfo> {
    if !Path::new(&crate::paths::p("/etc/config/network")).exists() {
        return qmap_fallback;
    }
    let Some((gw_ip, prefix)) = resolve_lan_gateway_cidr().await else {
        return qmap_fallback;
    };

    let mask_u32 = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix.min(32)) };
    let dotted = Ipv4Addr::from(mask_u32);
    let netmask = format!("{dotted} (/{prefix})");

    let (pool_start, pool_end) = if let Some(pair) = read_dnsmasq_lan_dhcp_range(gw_ip, mask_u32) {
        pair
    } else {
        let dhcp_raw = uci_show("dhcp.lan").await;
        let dhcp_secs = parse_uci_sections(&dhcp_raw, "dhcp");
        match dhcp_secs.get("lan") {
            Some(sec) => pool_from_uci_dhcp_lan(gw_ip, prefix, &sec.opts),
            None => (String::new(), String::new()),
        }
    };

    let raw = if pool_start.is_empty() {
        gw_ip.to_string()
    } else {
        format!("{pool_start}, {pool_end}, {gw_ip}")
    };
    Some(QmapLanIpInfo {
        pool_start,
        pool_end,
        gateway_ip: gw_ip.to_string(),
        netmask,
        raw,
    })
}

pub(super) fn read_arp_macs() -> Vec<serde_json::Value> {
    let mut hosts_by_ip = std::collections::HashMap::new();
    let mut hosts_by_mac = std::collections::HashMap::new();
    if let Ok(leases) = fs::read_to_string(crate::paths::p("/tmp/dhcp.leases")) {
        for line in leases.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 && cols[3] != "*" {
                hosts_by_mac.insert(cols[1].to_ascii_lowercase(), cols[3].to_string());
                hosts_by_ip.insert(cols[2].to_string(), cols[3].to_string());
            }
        }
    }
    let mut out = Vec::new();
    if let Ok(arp) = fs::read_to_string(crate::paths::p("/proc/net/arp")) {
        for line in arp.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 {
                let ip = cols[0];
                let flags = cols[2];
                let mac = cols[3].to_ascii_lowercase();
                if mac.is_empty() || mac == "00:00:00:00:00:00" || flags == "0x0" {
                    continue;
                }
                let hostname = hosts_by_ip
                    .get(ip)
                    .or_else(|| hosts_by_mac.get(&mac))
                    .cloned()
                    .unwrap_or_else(|| ip.to_string());
                out.push(serde_json::json!({ "hostname": hostname, "ip": ip, "mac": mac }));
            }
        }
    }
    out
}

pub(super) fn read_live_mangle_val(bin: &str, flag: &str) -> Option<u8> {
    let out = crate::uci::run_cmd_blocking(bin, &["-t", "mangle", "-S", "POSTROUTING"]).ok()?;
    for tok in out.split_whitespace().collect::<Vec<_>>().windows(2) {
        if tok[0] == flag
            && let Ok(n) = tok[1].parse::<u8>()
        {
            return Some(n);
        }
    }
    None
}

pub(super) async fn query_tailscale_status() -> serde_json::Value {
    let installed = Path::new(&crate::paths::p("/etc/init.d/tailscale")).exists();
    if !installed {
        return serde_json::json!({ "installed": false, "running": false, "authenticated": false, "peers": [] });
    }
    let running = run_cmd("/etc/init.d/tailscale", &["status"], Duration::from_secs(2))
        .await
        .map(|s| s.trim() == "running")
        .unwrap_or(false);
    let mut authenticated = false;
    let mut login_url: Option<String> = None;
    let mut self_ip: Option<String> = None;
    let mut peers = Vec::new();
    if running
        && let Ok(ts_json) = run_cmd("tailscale", &["status", "--json"], Duration::from_secs(3)).await
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&ts_json)
    {
        authenticated = v.get("BackendState").and_then(|s| s.as_str()) == Some("Running");
        login_url = v
            .get("AuthURL")
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        self_ip = v
            .get("Self")
            .and_then(|s| s.get("TailscaleIPs"))
            .and_then(|a| a.get(0))
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        if let Some(map) = v.get("Peer").and_then(|p| p.as_object()) {
            for (_, pv) in map {
                peers.push(serde_json::json!({
                    "hostName": pv.get("HostName").and_then(|x| x.as_str()).unwrap_or("peer"),
                    "ip": pv.get("TailscaleIPs").and_then(|a| a.get(0)).and_then(|x| x.as_str()).unwrap_or("--"),
                    "online": pv.get("Online").and_then(|x| x.as_bool()).unwrap_or(false),
                    "os": pv.get("OS").and_then(|x| x.as_str()).unwrap_or(""),
                }));
            }
        }
    }
    serde_json::json!({
        "installed": true,
        "running": running,
        "authenticated": authenticated,
        "loginUrl": login_url,
        "selfIp": self_ip,
        "peers": peers,
    })
}

pub fn parse_partner_advertised_speeds(ethtool_out: &str) -> Option<Vec<&'static str>> {
    let mut found_header = false;
    let mut collecting = false;
    let mut speeds = std::collections::BTreeSet::<u32>::new();

    for line in ethtool_out.lines() {
        let trimmed = line.trim();
        if !found_header {
            if let Some(idx) = trimmed.find("Link partner advertised link modes:") {
                found_header = true;
                collecting = true;
                let rest = trimmed[idx + "Link partner advertised link modes:".len()..].trim();
                if rest.eq_ignore_ascii_case("Not reported") {
                    collecting = false;
                } else {
                    collect_ethtool_speeds(rest, &mut speeds);
                }
            }
            continue;
        }
        if !collecting {
            break;
        }
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains(':') || trimmed.eq_ignore_ascii_case("Not reported") {
            break;
        }
        collect_ethtool_speeds(trimmed, &mut speeds);
    }

    if !found_header {
        return None;
    }
    Some(
        speeds
            .into_iter()
            .filter_map(|s| match s {
                10 => Some("10"),
                100 => Some("100"),
                1000 => Some("1000"),
                2500 => Some("2500"),
                5000 => Some("5000"),
                10000 => Some("10000"),
                _ => None,
            })
            .collect(),
    )
}

pub(super) fn collect_ethtool_speeds(segment: &str, out: &mut std::collections::BTreeSet<u32>) {
    for tok in segment.split_whitespace() {
        let lower = tok.to_ascii_lowercase();
        let speed = if lower.starts_with("10base") {
            Some(10)
        } else if lower.starts_with("100base") {
            Some(100)
        } else if lower.starts_with("1000base") {
            Some(1000)
        } else if lower.starts_with("2500base") {
            Some(2500)
        } else if lower.starts_with("5000base") {
            Some(5000)
        } else if lower.starts_with("10000base") {
            Some(10000)
        } else {
            None
        };
        if let Some(s) = speed {
            out.insert(s);
        }
    }
}

pub fn check_partner_speed_limit(ethtool_out: &str, limit: &str) -> Result<(), String> {
    let Some(speeds) = parse_partner_advertised_speeds(ethtool_out) else {
        return Ok(());
    };
    if !speeds.is_empty() && !speeds.contains(&limit) {
        return Err(format!(
            "Link partner does not advertise {limit} Mb/s (advertised: {} Mb/s)",
            speeds.join(", ")
        ));
    }
    Ok(())
}

pub(super) async fn clean_live_tcpmss_rules(ifaces: &[String]) {
    for bin in ["iptables", "ip6tables"] {
        let Ok(rules) = run_cmd(bin, &["-t", "mangle", "-S", "FORWARD"], Duration::from_secs(3)).await else {
            continue;
        };
        for line in rules.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with("-A FORWARD ") || !trimmed.contains("TCPMSS") {
                continue;
            }
            let matches_wan = ifaces.iter().any(|i| trimmed.contains(i))
                || trimmed.contains("rmnet_data")
                || trimmed.contains("wwan");
            if !matches_wan {
                continue;
            }
            let toks: Vec<&str> = trimmed.split_whitespace().collect();
            if toks.len() < 3 {
                continue;
            }
            let mut del_args: Vec<&str> = Vec::with_capacity(toks.len() + 2);
            del_args.extend(["-t", "mangle", "-D"]);
            del_args.extend(&toks[1..]);
            let _ = run_cmd(bin, &del_args, Duration::from_secs(3)).await;
        }
    }
}

pub(super) async fn apply_live_tcpmss_rules(ifaces: &[String], mtu_val: u32) {
    if !(1280..1500).contains(&mtu_val) {
        return;
    }
    let mss4 = (mtu_val - 40).to_string();
    let mss6 = (mtu_val - 60).to_string();
    for iface in ifaces {
        let trimmed = iface.trim();
        if !trimmed.starts_with("rmnet_data") && !trimmed.starts_with("wwan") {
            continue;
        }
        for dir in ["-o", "-i"] {
            let _ = run_cmd(
                "iptables",
                &[
                    "-t", "mangle", "-A", "FORWARD", dir, trimmed, "-p", "tcp",
                    "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", &mss4,
                ],
                Duration::from_secs(3),
            )
            .await;
            let _ = run_cmd(
                "ip6tables",
                &[
                    "-t", "mangle", "-A", "FORWARD", dir, trimmed, "-p", "tcp",
                    "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", &mss6,
                ],
                Duration::from_secs(3),
            )
            .await;
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum NetworkMutateReq {
    MpdnRule { slot: i32, mode: i32, mac: Option<String> },
    EthLimit { limit: String },
    Ttl { enabled: bool, ttl: u8, hl: u8 },
    Mtu { enabled: bool, mtu: u16 },
    Dns { enabled: bool, nic: Option<String>, servers: Option<Vec<String>> },
    TailscaleToggle { enabled: bool },
}

pub(super) fn extract_xml_u32_tag(block: &str, tag: &str) -> Option<u32> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let (_, after_open) = block.split_once(&open)?;
    let (inner, _) = after_open.split_once(&close)?;
    inner.trim().parse::<u32>().ok()
}

pub(super) fn parse_mobileap_wwan_profiles(
    xml: &str,
) -> (std::collections::BTreeSet<u32>, std::collections::BTreeSet<u32>) {
    let mut profiles = std::collections::BTreeSet::new();
    let mut used_umts = std::collections::BTreeSet::new();
    let mut rest = xml;
    while let Some((_, after_start)) = rest.split_once("<MobileAPWanCfg>") {
        let Some((block, tail)) = after_start.split_once("</MobileAPWanCfg>") else {
            break;
        };
        if let Some(p) = extract_xml_u32_tag(block, "Profile") {
            profiles.insert(p);
        }
        if let Some(u) = extract_xml_u32_tag(block, "V4_UMTS_PROFILE_INDEX") {
            used_umts.insert(u);
        }
        rest = tail;
    }
    (profiles, used_umts)
}

pub(super) async fn write_qcmap_stage(stdin: &mut tokio::process::ChildStdin, data: &[u8]) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    stdin.write_all(data).await.map_err(|e| format!("write QCMAP_CLI stdin: {e}"))?;
    stdin.flush().await.map_err(|e| format!("flush QCMAP_CLI stdin: {e}"))
}

pub(super) async fn run_qcmap_cli_create_wwan_policy(umts: u32, timeout: Duration) -> Result<String, String> {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::Command;

    let prog = crate::paths::program("/usr/bin/QCMAP_CLI");
    let mut child = Command::new(&prog)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("spawn QCMAP_CLI ({prog}): {e}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "QCMAP_CLI missing piped stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "QCMAP_CLI missing piped stdout".to_string())?;

    // Hold stdin open across all 3 stages until child.kill(): QCMAP_CLI busy-loops on EOF.
    let mut lines = BufReader::new(stdout).lines();
    let mut collected = String::new();
    let failure_markers = [
        "Failed to Create WWAN policy",
        "Max Profiles reached",
        "Invalid/Duplicate Profile request",
        "Invalid ip familiy",
        "Invalid tech preference",
        "Couldn't setup QcMapClient",
        "MobileAP Enable fails",
    ];

    let handshake = tokio::time::timeout(timeout, async {
        // Stage 1: wait for QCMAP server UP indication before sending menu commands.
        let mut up = false;
        while let Ok(Some(line)) = lines.next_line().await {
            if !collected.is_empty() {
                collected.push('\n');
            }
            collected.push_str(&line);
            if line.contains("Couldn't setup QcMapClient") {
                return Err(format!("QCMAP_CLI failed to connect: {line}"));
            }
            if line.contains("QCMAP_Server status update on MDM: UP") {
                up = true;
                break;
            }
        }
        if !up {
            return Err(format!(
                "QCMAP_CLI exited before MDM UP: {}",
                collected.trim()
            ));
        }

        // Stage 2: acquire mobile_ap_handle via idempotent EnableMobileAP (1 -> 2 -> 1).
        write_qcmap_stage(&mut stdin, b"1\n2\n1\n").await?;
        let mut enabled = false;
        while let Ok(Some(line)) = lines.next_line().await {
            collected.push('\n');
            collected.push_str(&line);
            if line.contains("MobileAP Enable fails") {
                return Err(format!("QCMAP_CLI {line}"));
            }
            if line.contains("MobileAP Enable succeeds") {
                enabled = true;
                break;
            }
        }
        if !enabled {
            return Err(format!(
                "QCMAP_CLI exited before MobileAP Enable: {}",
                collected.trim()
            ));
        }

        // Stage 3: create WWAN profile (6 -> 2 -> 25 -> tech=0 -> subs=0 -> UMTS -> cdma=0 -> apn="" -> ip=10).
        let payload = format!("6\n2\n25\n0\n0\n{umts}\n0\n\n10\n");
        write_qcmap_stage(&mut stdin, payload.as_bytes()).await?;
        while let Ok(Some(line)) = lines.next_line().await {
            collected.push('\n');
            collected.push_str(&line);
            if line.contains("Create WWAN policy succeeds")
                || failure_markers.iter().any(|m| line.contains(m))
            {
                break;
            }
        }
        Ok(())
    })
    .await;

    let _ = child.kill().await;
    let _ = child.wait().await;
    drop(stdin);

    match handshake {
        Err(_) => {
            return Err(format!(
                "QCMAP_CLI timed out creating WWAN policy (UMTS={umts})"
            ));
        }
        Ok(Err(e)) => return Err(e),
        Ok(Ok(())) => {}
    }

    if !collected.contains("Create WWAN policy succeeds") {
        let err_line = collected
            .lines()
            .rev()
            .find(|l| failure_markers.iter().any(|m| l.contains(m)) || l.contains("Error"))
            .unwrap_or_else(|| collected.trim())
            .trim();
        return Err(format!(
            "QCMAP_CLI Create WWAN policy (UMTS={umts}) failed: {err_line}"
        ));
    }
    Ok(collected)
}

pub(super) fn parse_qmap_csv(line: &str) -> Option<Vec<&str>> {
    let t = line.trim();
    if t.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("+QMAP:")) {
        Some(t.get(6..).unwrap_or("").trim().split(',').map(|s| s.trim().trim_matches('"')).collect())
    } else {
        None
    }
}

pub(super) fn qmap_vlan_is_enabled(body: &str, vlan_id: i32) -> bool {
    for line in body.lines() {
        let Some(parts) = parse_qmap_csv(line) else {
            continue;
        };
        if parts.first().is_some_and(|p| p.eq_ignore_ascii_case("VLAN"))
            && parts.get(1).and_then(|s| s.parse::<i32>().ok()) == Some(vlan_id)
        {
            return !matches!(parts.get(2).copied(), Some(s) if s.eq_ignore_ascii_case("disable") || s == "0");
        }
    }
    false
}

pub(super) fn mpdn_slot_vlan(body: &str, slot: i32) -> Option<i32> {
    for line in body.lines() {
        let Some(parts) = parse_qmap_csv(line) else {
            continue;
        };
        if parts.first().is_some_and(|p| p.eq_ignore_ascii_case("MPDN_rule"))
            && parts.get(1).and_then(|s| s.parse::<i32>().ok()) == Some(slot)
        {
            return parts.get(3).and_then(|s| s.parse::<i32>().ok());
        }
    }
    None
}

pub(super) fn mpdn_vlan_used_by_other_slot(body: &str, excluded_slot: i32, vlan_id: i32) -> bool {
    for line in body.lines() {
        let Some(parts) = parse_qmap_csv(line) else {
            continue;
        };
        if parts.first().is_some_and(|p| p.eq_ignore_ascii_case("MPDN_rule"))
            && let Some(row_slot) = parts.get(1).and_then(|s| s.parse::<i32>().ok())
            && row_slot != excluded_slot
            && (parts.get(2).copied() != Some("0") || parts.get(4).copied() != Some("0"))
            && parts.get(3).and_then(|s| s.parse::<i32>().ok()) == Some(vlan_id)
        {
            return true;
        }
    }
    false
}

pub(super) fn mpdn_slot_is_empty(body: &str, slot: i32) -> bool {
    for line in body.lines() {
        let Some(parts) = parse_qmap_csv(line) else {
            continue;
        };
        if parts.first().is_some_and(|p| p.eq_ignore_ascii_case("MPDN_rule"))
            && parts.get(1).and_then(|s| s.parse::<i32>().ok()) == Some(slot)
        {
            return parts.get(2).copied() == Some("0") && parts.get(4).copied() == Some("0");
        }
    }
    false
}

#[derive(Default)]
pub(super) struct UciSection {
    sec_type: String,
    opts: std::collections::BTreeMap<String, String>,
}

pub(super) fn trim_uci_quotes(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix('\'')
        .and_then(|x| x.strip_suffix('\''))
        .or_else(|| t.strip_prefix('"').and_then(|x| x.strip_suffix('"')))
        .unwrap_or(t)
}

pub(super) fn parse_uci_sections(uci_show_out: &str, config: &str) -> std::collections::BTreeMap<String, UciSection> {
    let mut sections: std::collections::BTreeMap<String, UciSection> = std::collections::BTreeMap::new();
    let prefix = format!("{config}.");
    for raw in uci_show_out.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix(&prefix) else {
            continue;
        };
        let Some((lhs, rhs)) = rest.split_once('=') else {
            continue;
        };
        let val = trim_uci_quotes(rhs).to_string();
        if let Some((sec, opt)) = lhs.split_once('.') {
            sections.entry(sec.to_string()).or_default().opts.insert(opt.to_string(), val);
        } else {
            sections.entry(lhs.to_string()).or_default().sec_type = val;
        }
    }
    sections
}

/// On SDX75 (RM551E-GL), `AT+QMAP="MPDN_rule"` only outputs 5 integer fields and
/// omits `<IPPT_info>`. QCMAP persists the active passthrough MAC in `qcmap_lan`.
pub(super) fn enrich_mpdn_rules_from_qcmap_lan(rules: &mut [MpdnRule], qcmap_show: &str) {
    let sections = parse_uci_sections(qcmap_show, "qcmap_lan");
    let profiles: Vec<&UciSection> = sections
        .iter()
        .filter(|(k, s)| s.sec_type == "profile" || k.starts_with("@profile["))
        .map(|(_, s)| s)
        .collect();
    for rule in rules.iter_mut() {
        if rule.mode == "0" || !rule.mac.is_empty() {
            continue;
        }
        if let Some(mac) = profiles.iter().find_map(|p| {
            (p.opts.get("ippt_enable").map(String::as_str) == Some("1"))
                .then(|| p.opts.get("ippt_bridge_context").and_then(|v| v.parse::<i32>().ok()))
                .flatten()
                .filter(|&ctx| ctx == rule.vlan_id)
                .and_then(|_| p.opts.get("ippt_mac_addr"))
                .filter(|m| is_valid_mac(m))
        }) {
            rule.mac = mac.clone();
        }
    }
}

pub(super) fn qmap_has_any_secondary_vlan_enabled(body: &str) -> bool {
    for line in body.lines() {
        let Some(parts) = parse_qmap_csv(line) else {
            continue;
        };
        if parts.first().is_some_and(|p| p.eq_ignore_ascii_case("VLAN"))
            && let Some(vlan_id) = parts.get(1).and_then(|s| s.parse::<i32>().ok())
            && vlan_id >= 2
            && !matches!(parts.get(2).copied(), Some(s) if s.eq_ignore_ascii_case("disable") || s == "0")
        {
            return true;
        }
    }
    false
}

/// Prevent `/etc/data/lan_config.sh::add_vlan` from rebooting (`eth_vlan_count` `0 -> 1`).
pub(super) async fn prepare_qcmap_ipa_vlan_enable() {
    prepare_qcmap_ipa_vlan_min(1).await;
}

/// Prevent `/etc/data/lan_config.sh::del_vlan` from rebooting (`eth_vlan_count == 1`).
pub(super) async fn prepare_qcmap_ipa_vlan_disable() {
    prepare_qcmap_ipa_vlan_min(2).await;
}

pub(super) async fn prepare_qcmap_ipa_vlan_min(min_count: i32) {
    if !Path::new(&crate::paths::p("/etc/config/qcmap_lan")).exists() {
        return;
    }
    let cur = uci_get("qcmap_lan.@ipa_vlan_phy_config[0].eth_vlan_count")
        .await
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(0);
    if cur < min_count {
        let _ = uci_set(
            "qcmap_lan.@ipa_vlan_phy_config[0].eth_vlan_count",
            &min_count.to_string(),
        )
        .await;
        let _ = uci_commit("qcmap_lan").await;
    }
}

pub(super) async fn reconcile_qcmap_ipa_vlan_count(smd: &crate::smd::SmdClient) {
    if !Path::new(&crate::paths::p("/etc/config/qcmap_lan")).exists() {
        return;
    }
    if let Ok(vr) = smd
        .exec("AT+QMAP=\"VLAN\"", Priority::Interactive, Duration::from_secs(6))
        .await
        && vr.ok
        && vr.body.to_ascii_uppercase().contains("+QMAP:")
        && !qmap_has_any_secondary_vlan_enabled(&vr.body)
    {
        let _ = uci_set("qcmap_lan.@ipa_vlan_phy_config[0].eth_vlan_count", "0").await;
        let _ = uci_commit("qcmap_lan").await;
    }
}

pub(super) async fn disable_qcmap_vlan_non_rebooting(smd: &crate::smd::SmdClient, vlan_id: i32) {
    prepare_qcmap_ipa_vlan_disable().await;
    let _ = smd
        .exec(
            format!("AT+QMAP=\"VLAN\",{vlan_id},\"disable\""),
            Priority::Interactive,
            Duration::from_secs(15),
        )
        .await;
    reconcile_qcmap_ipa_vlan_count(smd).await;
}

pub(super) fn qcmap_policy_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub(super) async fn repair_qcmap_wwan_uci_inner(profiles: &std::collections::BTreeSet<u32>) -> Result<bool, String> {
    if !Path::new(&crate::paths::p("/etc/config/qcmap_lan")).exists() {
        return Ok(false);
    }
    let bind_val = uci_get("ql_cust_config.@qcmap_configs[0].bind_when_create_wwan")
        .await
        .filter(|v| v == "0" || v == "1")
        .unwrap_or_else(|| "1".into());
    let qcmap_show = uci_show("qcmap_lan").await;
    let qcmap_secs = parse_uci_sections(&qcmap_show, "qcmap_lan");
    let existing_qcmap_profiles: Vec<&UciSection> = qcmap_secs
        .iter()
        .filter(|(k, s)| s.sec_type == "profile" || k.starts_with("@profile["))
        .map(|(_, s)| s)
        .collect();
    let mut profile_count = existing_qcmap_profiles.len();
    let existing_profile_ids: std::collections::BTreeSet<u32> = existing_qcmap_profiles
        .iter()
        .filter_map(|s| s.opts.get("profile_id").and_then(|v| v.parse::<u32>().ok()))
        .collect();

    let fw_show = uci_show("firewall").await;
    let fw_secs = parse_uci_sections(&fw_show, "firewall");

    let mut changed_dhcp = false;
    let mut changed_net = false;
    let mut changed_qcmap = false;
    let mut changed_fw = false;

    for p in (2u32..=4).filter(|p| profiles.contains(p)) {
        let wan = format!("wan{p}");
        let wan_v6 = format!("wan{p}_v6");
        let lan_wan = format!("lan_wan{p}");
        let p_str = p.to_string();

        if uci_get(&format!("dhcp.{wan}")).await.is_none() {
            uci_set(&format!("dhcp.{wan}"), "dhcp").await?;
            uci_set(&format!("dhcp.{wan}.interface"), &wan).await?;
            uci_set(&format!("dhcp.{wan}.ignore"), "1").await?;
            changed_dhcp = true;
        }

        if uci_get(&format!("network.{wan}")).await.is_none() {
            uci_set(&format!("network.{wan}"), "interface").await?;
            uci_set(&format!("network.{wan}.proto"), "rmnet").await?;
            uci_set(&format!("network.{wan}.profile"), &p_str).await?;
            uci_set(&format!("network.{wan}.type"), "internet").await?;
            uci_set(&format!("network.{wan}.bind"), &bind_val).await?;
            uci_set(&format!("network.{wan}.ipv6"), "0").await?;
            uci_set(&format!("network.{wan}.defaultroute"), "0").await?;
            changed_net = true;
        }

        if uci_get(&format!("network.{wan_v6}")).await.is_none() {
            uci_set(&format!("network.{wan_v6}"), "interface").await?;
            uci_set(&format!("network.{wan_v6}.proto"), "rmnet").await?;
            uci_set(&format!("network.{wan_v6}.profile"), &p_str).await?;
            uci_set(&format!("network.{wan_v6}.type"), "internet").await?;
            uci_set(&format!("network.{wan_v6}.bind"), &bind_val).await?;
            uci_set(&format!("network.{wan_v6}.ipv6"), "1").await?;
            uci_set(&format!("network.{wan_v6}.defaultroute"), "0").await?;
            changed_net = true;
        }

        if !existing_profile_ids.contains(&p) {
            let sec = uci_add_section("qcmap_lan", "profile").await?;
            uci_set(&format!("qcmap_lan.{sec}.profile_id"), &p_str).await?;
            uci_set(&format!("qcmap_lan.{sec}.nat_type"), "SYM").await?;
            uci_set(&format!("qcmap_lan.{sec}.firewall_enabled"), "0").await?;
            uci_set(&format!("qcmap_lan.{sec}.pkts_allowed"), "0").await?;
            uci_set(&format!("qcmap_lan.{sec}.no_of_snat_rules"), "0").await?;
            uci_set(&format!("qcmap_lan.{sec}.no_of_v4_fw_rules"), "0").await?;
            uci_set(&format!("qcmap_lan.{sec}.no_of_v6_fw_rules"), "0").await?;
            uci_set(&format!("qcmap_lan.{sec}.ip_type"), "10").await?;
            uci_set(&format!("qcmap_lan.{sec}.ipv4_nat_disable"), "0").await?;
            uci_set(&format!("qcmap_lan.{sec}.bh_present"), "wan").await?;
            uci_set(&format!("qcmap_lan.{sec}.bh_present_v6"), "wan").await?;
            profile_count += 1;
            changed_qcmap = true;
        }

        let has_wan_zone = fw_secs
            .values()
            .any(|s| s.sec_type == "zone" && s.opts.get("name").map(String::as_str) == Some(&wan));
        if !has_wan_zone {
            let z = uci_add_section("firewall", "zone").await?;
            uci_set(&format!("firewall.{z}.name"), &wan).await?;
            uci_set(&format!("firewall.{z}.network"), &wan).await?;
            uci_set(&format!("firewall.{z}.input"), "REJECT").await?;
            uci_set(&format!("firewall.{z}.output"), "ACCEPT").await?;
            uci_set(&format!("firewall.{z}.forward"), "REJECT").await?;
            uci_set(&format!("firewall.{z}.masq"), "1").await?;
            changed_fw = true;
        }

        let has_lan_wan_zone = fw_secs
            .values()
            .any(|s| s.sec_type == "zone" && s.opts.get("name").map(String::as_str) == Some(&lan_wan));
        if !has_lan_wan_zone {
            let lz = uci_add_section("firewall", "zone").await?;
            uci_set(&format!("firewall.{lz}.name"), &lan_wan).await?;
            uci_set(&format!("firewall.{lz}.input"), "ACCEPT").await?;
            uci_set(&format!("firewall.{lz}.output"), "ACCEPT").await?;
            uci_set(&format!("firewall.{lz}.forward"), "ACCEPT").await?;
            changed_fw = true;
        }

        let has_fwd = fw_secs.values().any(|s| {
            s.sec_type == "forwarding"
                && s.opts.get("src").map(String::as_str) == Some(&lan_wan)
                && s.opts.get("dest").map(String::as_str) == Some(&wan)
        });
        if !has_fwd {
            let f = uci_add_section("firewall", "forwarding").await?;
            uci_set(&format!("firewall.{f}.src"), &lan_wan).await?;
            uci_set(&format!("firewall.{f}.dest"), &wan).await?;
            changed_fw = true;
        }
    }

    if changed_qcmap {
        uci_set(
            "qcmap_lan.@no_of_configs[0].no_of_profiles",
            &profile_count.to_string(),
        )
        .await?;
        uci_commit("qcmap_lan").await?;
    }
    if changed_dhcp {
        uci_commit("dhcp").await?;
    }
    if changed_net {
        uci_commit("network").await?;
    }
    if changed_fw {
        uci_commit("firewall").await?;
    }
    if changed_net || changed_fw || changed_dhcp {
        let _ = run_cmd("ubus", &["call", "network", "reload"], Duration::from_secs(5)).await;
        let _ = run_cmd("/etc/init.d/firewall", &["reload"], Duration::from_secs(10)).await;
        crate::dataplane::request_native_firewall_heal();
        let _ = run_cmd("/etc/init.d/dnsmasq", &["reload"], Duration::from_secs(5)).await;
    }

    Ok(changed_dhcp || changed_net || changed_qcmap || changed_fw)
}

/// Repair missing `wan{2..4}` UCI entries for QCMAP profiles already in `/etc/data/mobileap_cfg.xml`.
pub(crate) async fn repair_qcmap_wwan_uci_for_existing_xml_profiles() -> Result<bool, String> {
    let _guard = qcmap_policy_lock().lock().await;
    let xml_path = crate::paths::p("/etc/data/mobileap_cfg.xml");
    if !Path::new(&xml_path).exists() || !Path::new(&crate::paths::p("/etc/config/qcmap_lan")).exists() {
        return Ok(false);
    }
    let xml = tokio::fs::read_to_string(&xml_path)
        .await
        .map_err(|e| format!("read {xml_path}: {e}"))?;
    let (profiles, _) = parse_mobileap_wwan_profiles(&xml);
    repair_qcmap_wwan_uci_inner(&profiles).await
}

/// Prevent `libql_atcop.so::ql_get_vlan_wwan_profile_id` from entering an unbounded
/// `Ql_MoblieAP_PDN_Config_Create` loop by ensuring `/etc/data/mobileap_cfg.xml` / QCMAP
/// has 4 WWAN policies (`Profile` 1..=4) and matching UCI sections before any `AT+QMAP="MPDN_rule"` write.
pub(super) async fn ensure_qcmap_four_wwan_policies() -> Result<(), String> {
    let _guard = qcmap_policy_lock().lock().await;

    let xml_path = crate::paths::p("/etc/data/mobileap_cfg.xml");
    if !Path::new(&xml_path).exists() {
        return Ok(());
    }
    let xml = tokio::fs::read_to_string(&xml_path)
        .await
        .map_err(|e| format!("read {xml_path}: {e}"))?;
    let (mut profiles, mut used_umts) = parse_mobileap_wwan_profiles(&xml);
    if profiles.len() >= 4 && profiles.contains(&4) {
        repair_qcmap_wwan_uci_inner(&profiles).await?;
        return Ok(());
    }

    let needed = 4usize
        .saturating_sub(profiles.len())
        .max(usize::from(!profiles.contains(&4)));
    for _ in 0..needed {
        let umts = (22u32..=30)
            .find(|u| !used_umts.contains(u))
            .ok_or_else(|| "No free UMTS profile index in 22..=30 for QCMAP WWAN policy".to_string())?;
        run_qcmap_cli_create_wwan_policy(umts, Duration::from_secs(10)).await?;
        used_umts.insert(umts);
    }

    let mut ready = false;
    for attempt in 0..10 {
        let xml2 = tokio::fs::read_to_string(&xml_path)
            .await
            .map_err(|e| format!("re-read {xml_path}: {e}"))?;
        let (profiles2, _) = parse_mobileap_wwan_profiles(&xml2);
        if profiles2.len() >= 4 && profiles2.contains(&4) {
            profiles = profiles2;
            ready = true;
            break;
        }
        if attempt < 9 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    if !ready {
        return Err("QCMAP WWAN policy table has fewer than 4 entries; refusing MPDN_rule to prevent atfwd-daemon lockup".into());
    }
    repair_qcmap_wwan_uci_inner(&profiles).await?;
    Ok(())
}

pub async fn post_network_lan(State(ctx): State<HttpCtx>, Json(body): Json<NetworkMutateReq>) -> Response {
    match body {
        NetworkMutateReq::MpdnRule { slot, mode, mac } => {
            if !(0..=3).contains(&slot) || !(0..=1).contains(&mode) {
                return err_resp(StatusCode::BAD_REQUEST, "Invalid MPDN slot or mode");
            }
            if mode == 1 {
                let m = mac.unwrap_or_default().trim().to_string();
                if !is_valid_mac(&m) {
                    return err_resp(StatusCode::BAD_REQUEST, "Valid MAC address required for passthrough");
                }
                if slot > 0
                    && let Err(e) = ensure_qcmap_four_wwan_policies().await
                {
                    return err_resp(StatusCode::BAD_GATEWAY, e);
                }
                if let Ok(pre) = ctx
                    .app
                    .smd
                    .exec("AT+QMAP=\"MPDN_rule\"", Priority::Interactive, Duration::from_secs(6))
                    .await
                    && pre.ok
                    && !mpdn_slot_is_empty(&pre.body, slot)
                {
                    match ctx
                        .app
                        .smd
                        .exec(
                            format!("AT+QMAP=\"MPDN_rule\",{slot}"),
                            Priority::Interactive,
                            Duration::from_secs(15),
                        )
                        .await
                    {
                        Ok(clr) if clr.ok => {}
                        Ok(clr) => return err_resp(StatusCode::BAD_REQUEST, clr.body),
                        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e),
                    }
                }
                let vlan_id = if slot == 0 { 0 } else { slot + 1 };
                let mut newly_enabled_vlan = false;
                if vlan_id > 0
                    && let Ok(vr) = ctx
                        .app
                        .smd
                        .exec("AT+QMAP=\"VLAN\"", Priority::Interactive, Duration::from_secs(6))
                        .await
                    && vr.ok
                    && vr.body.to_ascii_uppercase().contains("+QMAP:")
                    && !qmap_vlan_is_enabled(&vr.body, vlan_id)
                {
                    prepare_qcmap_ipa_vlan_enable().await;
                    match ctx
                        .app
                        .smd
                        .exec(
                            format!("AT+QMAP=\"VLAN\",{vlan_id},\"enable\""),
                            Priority::Interactive,
                            Duration::from_secs(15),
                        )
                        .await
                    {
                        Ok(en) if en.ok => {
                            newly_enabled_vlan = true;
                        }
                        Ok(en) => return err_resp(StatusCode::BAD_REQUEST, en.body),
                        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e),
                    }
                }
                let cmd = format!("AT+QMAP=\"MPDN_rule\",{slot},1,{vlan_id},1,1,\"{m}\"");
                match ctx.app.smd.exec(cmd, Priority::Interactive, Duration::from_secs(15)).await {
                    Ok(r) if r.ok => Json(serde_json::json!({ "status": "success" })).into_response(),
                    Ok(r) => {
                        if newly_enabled_vlan {
                            disable_qcmap_vlan_non_rebooting(&ctx.app.smd, vlan_id).await;
                        }
                        err_resp(StatusCode::BAD_REQUEST, r.body)
                    }
                    Err(e) => {
                        if newly_enabled_vlan {
                            disable_qcmap_vlan_non_rebooting(&ctx.app.smd, vlan_id).await;
                        }
                        err_resp(StatusCode::BAD_GATEWAY, e)
                    }
                }
            } else {
                let pre = ctx
                    .app
                    .smd
                    .exec("AT+QMAP=\"MPDN_rule\"", Priority::Interactive, Duration::from_secs(6))
                    .await;
                if let Ok(ref pr) = pre
                    && pr.ok
                    && mpdn_slot_is_empty(&pr.body, slot)
                {
                    return Json(serde_json::json!({ "status": "success" })).into_response();
                }
                let prev_vlan = pre.as_ref().ok().filter(|r| r.ok).and_then(|r| mpdn_slot_vlan(&r.body, slot));
                let cmd = format!("AT+QMAP=\"MPDN_rule\",{slot}");
                let clear_res = ctx.app.smd.exec(cmd, Priority::Interactive, Duration::from_secs(15)).await;
                let cleared = match clear_res {
                    Ok(r) if r.ok => true,
                    Ok(r) => {
                        let already_empty = ctx
                            .app
                            .smd
                            .exec("AT+QMAP=\"MPDN_rule\"", Priority::Interactive, Duration::from_secs(6))
                            .await
                            .is_ok_and(|post| post.ok && mpdn_slot_is_empty(&post.body, slot));
                        if !already_empty {
                            return err_resp(StatusCode::BAD_REQUEST, r.body);
                        }
                        true
                    }
                    Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e),
                };
                if cleared && slot > 0 {
                    let vlan_id = prev_vlan.filter(|v| *v >= 2).unwrap_or(slot + 1);
                    if let (Ok(post_mpdn), Ok(vr)) = (
                        ctx.app
                            .smd
                            .exec("AT+QMAP=\"MPDN_rule\"", Priority::Interactive, Duration::from_secs(6))
                            .await,
                        ctx.app
                            .smd
                            .exec("AT+QMAP=\"VLAN\"", Priority::Interactive, Duration::from_secs(6))
                            .await,
                    ) && post_mpdn.ok
                        && vr.ok
                        && vr.body.to_ascii_uppercase().contains("+QMAP:")
                        && qmap_vlan_is_enabled(&vr.body, vlan_id)
                        && !mpdn_vlan_used_by_other_slot(&post_mpdn.body, slot, vlan_id)
                    {
                        disable_qcmap_vlan_non_rebooting(&ctx.app.smd, vlan_id).await;
                    }
                }
                Json(serde_json::json!({ "status": "success" })).into_response()
            }
        }
        NetworkMutateReq::EthLimit { limit } => {
            let adv = match limit.as_str() {
                "auto" => None,
                "10" => Some("0x003"),
                "100" => Some("0x00f"),
                "1000" => Some("0x02f"),
                _ => return err_resp(StatusCode::BAD_REQUEST, "Invalid Ethernet limit"),
            };
            if matches!(limit.as_str(), "10" | "100" | "1000")
                && let Ok(info) = run_cmd("ethtool", &["eth0"], Duration::from_secs(4)).await
                && let Err(msg) = check_partner_speed_limit(&info, &limit)
            {
                return err_resp(StatusCode::BAD_REQUEST, msg);
            }
            let res = match adv {
                None => match run_cmd("ethtool", &["-s", "eth0", "autoneg", "on", "advertise", "0x80000000002f"], Duration::from_secs(4)).await {
                    Ok(out) => Ok(out),
                    Err(_) => run_cmd("ethtool", &["-s", "eth0", "autoneg", "on"], Duration::from_secs(4)).await,
                },
                Some(h) => run_cmd("ethtool", &["-s", "eth0", "advertise", h, "autoneg", "on"], Duration::from_secs(4)).await,
            };
            if let Err(e) = res {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            let _ = run_cmd("ethtool", &["-r", "eth0"], Duration::from_secs(3)).await;
            ensure_uci_config_file("cellcore").await;
            let _ = uci_set("cellcore.eth_link", "eth_link").await;
            let _ = uci_set("cellcore.eth_link.speed_limit", &limit).await;
            let _ = uci_commit("cellcore").await;
            let snap = {
                let mut s = ctx.app.settings.write().await;
                s.eth_link_speed = limit;
                s.clone()
            };
            let _ = save_json_atomic_async(SETTINGS_JSON_PATH, snap, 0o600).await;
            Json(serde_json::json!({ "status": "success" })).into_response()
        }
        NetworkMutateReq::Ttl { enabled, ttl, hl } => {
            if enabled && (!(1..=255).contains(&ttl) || !(1..=255).contains(&hl)) {
                return err_resp(StatusCode::BAD_REQUEST, "TTL and HL must be 1..255");
            }
            for (bin, flag) in [("iptables", "--ttl-set"), ("ip6tables", "--hl-set")] {
                let target = if bin == "iptables" { "TTL" } else { "HL" };
                for _ in 0..8 {
                    let Some(old) = read_live_mangle_val(bin, flag) else { break };
                    if run_cmd(bin, &["-t", "mangle", "-D", "POSTROUTING", "-o", "rmnet+", "-j", target, flag, &old.to_string()], Duration::from_secs(3))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            if enabled {
                let script = format!(
                    "iptables -t mangle -C POSTROUTING -o rmnet+ -j TTL --ttl-set {ttl} 2>/dev/null || iptables -t mangle -A POSTROUTING -o rmnet+ -j TTL --ttl-set {ttl}\n\
                     ip6tables -t mangle -C POSTROUTING -o rmnet+ -j HL --hl-set {hl} 2>/dev/null || ip6tables -t mangle -A POSTROUTING -o rmnet+ -j HL --hl-set {hl}\n"
                );
                let _ = crate::state::atomic_write(Path::new("/etc/firewall.user.ttl"), script.as_bytes(), 0o644);
                let _ = run_cmd("iptables", &["-t", "mangle", "-A", "POSTROUTING", "-o", "rmnet+", "-j", "TTL", "--ttl-set", &ttl.to_string()], Duration::from_secs(3)).await;
                let _ = run_cmd("ip6tables", &["-t", "mangle", "-A", "POSTROUTING", "-o", "rmnet+", "-j", "HL", "--hl-set", &hl.to_string()], Duration::from_secs(3)).await;
                let mut s = ctx.app.settings.write().await;
                s.ttl_value = Some(ttl);
                s.hl_value = Some(hl);
            } else {
                let _ = fs::remove_file(crate::paths::p("/etc/firewall.user.ttl"));
                let mut s = ctx.app.settings.write().await;
                s.ttl_value = None;
                s.hl_value = None;
            }
            Json(serde_json::json!({ "status": "success" })).into_response()
        }
        NetworkMutateReq::Mtu { enabled, mtu } => {
            let val = if enabled {
                if !(1280..=1500).contains(&mtu) {
                    return err_resp(StatusCode::BAD_REQUEST, "MTU must be 1280..1500");
                }
                mtu
            } else {
                let mapped_mtu = crate::paths::p("/etc/firewall.user.mtu");
                let _ = tokio::task::spawn_blocking(move || fs::remove_file(&mapped_mtu)).await;
                1500
            };
            let ifaces = tokio::task::spawn_blocking(detect_wan_rmnet_ifaces_blocking)
                .await
                .unwrap_or_default();
            // Always clean stale TCPMSS clamp rules before applying updated ones (or disabling).
            clean_live_tcpmss_rules(&ifaces).await;
            let val_s = val.to_string();
            for iface in &ifaces {
                let _ = run_cmd("ip", &["link", "set", iface, "mtu", &val_s], Duration::from_secs(3)).await;
            }
            if enabled {
                let script = crate::reconcile::build_mtu_firewall_script(&ifaces, u32::from(val));
                if !script.is_empty() {
                    let mapped_mtu = crate::paths::p("/etc/firewall.user.mtu");
                    let script_bytes = script.into_bytes();
                    let _ = tokio::task::spawn_blocking(move || {
                        crate::state::atomic_write(Path::new(&mapped_mtu), &script_bytes, 0o644)
                    })
                    .await;
                }
                if (1280..1500).contains(&val) {
                    apply_live_tcpmss_rules(&ifaces, u32::from(val)).await;
                }
                let snap = {
                    let mut s = ctx.app.settings.write().await;
                    s.mtu_value = Some(val);
                    s.clone()
                };
                let _ = save_json_atomic_async(SETTINGS_JSON_PATH, snap, 0o600).await;
            } else {
                let snap = {
                    let mut s = ctx.app.settings.write().await;
                    s.mtu_value = None;
                    s.clone()
                };
                let _ = save_json_atomic_async(SETTINGS_JSON_PATH, snap, 0o600).await;
            }
            Json(serde_json::json!({ "status": "success" })).into_response()
        }
        NetworkMutateReq::Dns { enabled, nic, servers } => {
            let iface = nic.unwrap_or_else(|| "lan".into());
            if !is_valid_uci_ident(&iface) {
                return err_resp(StatusCode::BAD_REQUEST, "Invalid interface name");
            }
            if enabled {
                let list = servers.unwrap_or_default();
                if list.is_empty() || !list.iter().all(|ip| ip.parse::<Ipv4Addr>().is_ok()) {
                    return err_resp(StatusCode::BAD_REQUEST, "Valid IPv4 DNS server(s) required");
                }
                let opt = format!("6,{}", list.join(","));
                let _ = uci_set(&format!("dhcp.{iface}.dhcp_option"), &opt).await;
                let _ = uci_commit("dhcp").await;
                ctx.app.settings.write().await.custom_dns = Some(list);
            } else {
                let _ = run_cmd("uci", &["-q", "delete", &format!("dhcp.{iface}.dhcp_option")], Duration::from_secs(3)).await;
                let _ = uci_commit("dhcp").await;
                ctx.app.settings.write().await.custom_dns = None;
            }
            let _ = run_cmd("/etc/init.d/dnsmasq", &["restart"], Duration::from_secs(5)).await;
            Json(serde_json::json!({ "status": "success" })).into_response()
        }
        NetworkMutateReq::TailscaleToggle { enabled } => {
            if !Path::new(&crate::paths::p(TAILSCALE_INIT)).exists() {
                return err_resp(
                    StatusCode::CONFLICT,
                    "Tailscale is not installed. Install the tailscale package (System › Software) first, then start it here.",
                );
            }
            let action = if enabled { "start" } else { "stop" };
            match run_cmd(TAILSCALE_INIT, &[action], Duration::from_secs(6)).await {
                Ok(_) => {
                    for _ in 0..20 {
                        let running = run_cmd(TAILSCALE_INIT, &["status"], Duration::from_secs(2))
                            .await
                            .map(|s| s.trim() == "running")
                            .unwrap_or(false);
                        if running == enabled {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                    Json(serde_json::json!({ "status": "success" })).into_response()
                }
                Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Tailscale {action} failed: {e}")),
            }
        }
    }
}

pub async fn get_data_usage(State(ctx): State<HttpCtx>) -> Response {
    Json(ctx.app.data_usage.read().await.clone()).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataUsageConfigReq {
    billing_cycle_day: Option<u8>,
    /// absent = keep, null = clear, number = set
    #[serde(default, deserialize_with = "deserialize_present")]
    pub(super) quota_bytes: Option<Option<u64>>,
}

pub(super) fn deserialize_present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

pub async fn post_data_usage(State(ctx): State<HttpCtx>, Json(body): Json<DataUsageConfigReq>) -> Response {
    let snap = {
        let mut u = ctx.app.data_usage.write().await;
        if let Some(d) = body.billing_cycle_day {
            // 29-31 are valid: short months start the cycle on their last day.
            u.billing_cycle_day = d.clamp(1, 31);
        }
        if let Some(q) = body.quota_bytes {
            u.quota_bytes = q;
        }
        u.clone()
    };
    let _ = save_json_compact_atomic_async(DATA_USAGE_PATH, snap.clone(), 0o600).await;
    let _ = save_json_compact_tmpfs_async(DATA_USAGE_TMP_PATH, snap.clone(), 0o600).await;
    Json(serde_json::json!({ "status": "success", "dataUsage": snap })).into_response()
}

pub async fn delete_data_usage(State(ctx): State<HttpCtx>) -> Response {
    let snap = {
        let mut u = ctx.app.data_usage.write().await;
        u.daily.clear();
        u.monthly.clear();
        u.clone()
    };
    let _ = save_json_compact_atomic_async(DATA_USAGE_PATH, snap.clone(), 0o600).await;
    let _ = save_json_compact_tmpfs_async(DATA_USAGE_TMP_PATH, snap.clone(), 0o600).await;
    Json(serde_json::json!({ "status": "success", "dataUsage": snap })).into_response()
}
