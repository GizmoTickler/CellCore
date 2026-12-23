use std::{
    fs,
    net::Ipv4Addr,
    path::Path,
    sync::{Mutex, OnceLock},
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
    dataplane::dhcp_lan::{
        NETWORK_CONFIG_PATH, load_network_config, reconcile_lan_netlink, save_network_config,
    },
    http::HttpCtx,
    parsers::{MpdnRule, QmapLanIpInfo, is_valid_mac, parse_mpdn_rules, parse_qmap_lan_ip},
    proc_exec::{detect_wan_rmnet_ifaces_blocking, run_cmd, run_cmd_blocking},
    smd::Priority,
    state::{save_json_compact_atomic_async, save_json_compact_tmpfs_async},
    telemetry::{DATA_USAGE_PATH, DATA_USAGE_TMP_PATH},
};

use super::{TAILSCALE_INIT, bootstrap::is_read_token, err_resp, not_saved, save_settings};

/// Hardware-fixed `eth0` supported link modes cached after the first successful
/// non-empty `ethtool eth0` read so `GET /api/v1/network/lan` never forks on polls.
static ETH0_SUPPORTED_SPEEDS: OnceLock<Mutex<Option<Vec<&'static str>>>> = OnceLock::new();

async fn cached_eth0_supported_speeds() -> Vec<&'static str> {
    let slot = ETH0_SUPPORTED_SPEEDS.get_or_init(|| Mutex::new(None));
    if let Some(cached) = slot.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return cached;
    }
    let speeds = run_cmd("ethtool", &["eth0"], Duration::from_secs(2))
        .await
        .map(|out| parse_supported_link_modes(&out))
        .unwrap_or_default();
    if !speeds.is_empty() {
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(speeds.clone());
    }
    speeds
}

pub async fn get_network_lan(
    State(ctx): State<HttpCtx>,
    who: Option<axum::Extension<crate::http::AuthCtx>>,
) -> Response {
    let native_mode = crate::dataplane::is_native_mode();
    let raw_replies: Vec<String> = if let Some((cached_native, cached_vals)) =
        super::radio::radio_cache(&ctx.app, |c| c.lan_at_read.clone())
        && cached_native == native_mode
    {
        crate::obs::perf::record_read_cache_hit();
        cached_vals
    } else {
        crate::obs::perf::record_read_cache_miss();
        let epoch_before = super::radio::modem_read_cache_epoch(&ctx.app);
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
        let expected_len = cmds.len();
        let res = ctx.app.smd.exec_batch(cmds, Priority::Interactive).await.ok();
        let all_ok = res
            .as_ref()
            .is_some_and(|v| v.len() == expected_len && v.iter().all(|r| r.as_ref().is_ok_and(|r| r.ok)));
        let vals: Vec<String> = (0..expected_len)
            .map(|i| {
                res.as_ref()
                    .and_then(|v| v.get(i))
                    .and_then(|r| r.as_ref().ok())
                    .map(|r| r.body.clone())
                    .unwrap_or_default()
            })
            .collect();
        if all_ok {
            super::radio::radio_cache(&ctx.app, |c| {
                if c.read_epoch == epoch_before {
                    c.lan_at_read = Some((native_mode, vals.clone()));
                }
            });
        }
        vals
    };
    let get_b = |i: usize| -> String { raw_replies.get(i).cloned().unwrap_or_default() };

    let (lan_ip, mpdn_rules, dhcp_dns_raw, usbnet_raw) = if native_mode {
        (resolve_live_lan_ip(None).await, Vec::new(), String::new(), get_b(0))
    } else {
        let lan_ip = resolve_live_lan_ip(parse_qmap_lan_ip(&get_b(0))).await;
        let mpdn_rules = parse_mpdn_rules(&get_b(1));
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
        crate::reconcile::mtu_override().and_then(|m| u16::try_from(m).ok())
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
    let eth_supported_speeds = cached_eth0_supported_speeds().await;
    let net_cfg = load_network_config();
    let dns_list = if !net_cfg.dhcp.dns_servers.is_empty() {
        &net_cfg.dhcp.dns_servers
    } else {
        &net_cfg.dns_servers
    };
    let dns_opt = if dns_list.is_empty() {
        String::new()
    } else {
        format!("6,{}", dns_list.join(","))
    };
    let mut tailscale = query_tailscale_status().await;
    if is_read_token(&who) && tailscale.get("loginUrl").is_some() {
        // A login link adopts this node into whoever opens it: not for monitoring tokens.
        tailscale["loginUrl"] = serde_json::Value::Null;
    }

    Json(serde_json::json!({
        "lanIp": lan_ip,
        "mpdnRules": mpdn_rules,
        "dhcpDnsRaw": dhcp_dns_raw,
        "usbnetRaw": usbnet_raw,
        "arpClients": arp_clients,
        "ethSupportedSpeeds": eth_supported_speeds,
        "ethLink": {
            "currentLimit": settings.eth_link_speed,
            "actualSpeed": eth_speed,
            "supportedSpeeds": eth_supported_speeds,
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
            "uciOption": dns_opt,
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

/// Parse IPv4 gateway + CIDR prefix length (e.g. `192.168.1.1/24` or ip + dotted netmask).
#[allow(dead_code)]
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

/// Compute the DHCPv4 pool start/end from legacy key/value options (`start`, `limit`, `ignore`, `dhcpv4`).
#[allow(dead_code)]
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
    if Path::new(&crate::paths::p(NETWORK_CONFIG_PATH)).exists() {
        let cfg = load_network_config();
        if let Ok(ip) = cfg.lan_ip.trim().parse::<Ipv4Addr>()
            && (1..=32).contains(&cfg.lan_prefix)
        {
            return Some((ip, cfg.lan_prefix));
        }
    }
    None
}

/// Prefer `/etc/cellcore/network.json` or live LAN interface (`ubus` / `dnsmasq`) over stale `AT+QMAP="LANIP"`.
pub(super) async fn resolve_live_lan_ip(qmap_fallback: Option<QmapLanIpInfo>) -> Option<QmapLanIpInfo> {
    let has_native_cfg = Path::new(&crate::paths::p(NETWORK_CONFIG_PATH)).exists();
    let has_legacy_cfg = Path::new(&crate::paths::p("/etc/config/network")).exists();
    if !has_native_cfg && !has_legacy_cfg {
        return qmap_fallback;
    }
    let Some((gw_ip, prefix)) = resolve_lan_gateway_cidr().await else {
        return qmap_fallback;
    };

    let mask_u32 = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix.min(32)) };
    let dotted = Ipv4Addr::from(mask_u32);
    let netmask = format!("{dotted} (/{prefix})");

    let (pool_start, pool_end) = if has_native_cfg {
        let cfg = load_network_config();
        if cfg.dhcp.enabled && !cfg.dhcp.start_ip.is_empty() && !cfg.dhcp.end_ip.is_empty() {
            (cfg.dhcp.start_ip, cfg.dhcp.end_ip)
        } else {
            read_dnsmasq_lan_dhcp_range(gw_ip, mask_u32).unwrap_or_default()
        }
    } else {
        read_dnsmasq_lan_dhcp_range(gw_ip, mask_u32).unwrap_or_default()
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
    for (ip, mac, name) in crate::dataplane::dhcp_lan::lease_names() {
        hosts_by_ip.insert(ip, name.clone());
        hosts_by_mac.insert(mac, name);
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
    let out = run_cmd_blocking(bin, &["-t", "mangle", "-S", "POSTROUTING"]).ok()?;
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

/// Parse `Supported link modes:` from `ethtool eth0` output dynamically (`10`..`10000`).
pub fn parse_supported_link_modes(ethtool_out: &str) -> Vec<&'static str> {
    crate::reconcile::parse_supported_link_modes(ethtool_out)
}

/// Compute Linux `ethtool -s eth0 advertise <hex>` bitmask for local NIC-supported speeds
/// and optional manual ceiling (`None` = advertise all hardware-supported speeds).
pub fn compute_advertise_mask(supported: &[&str], ceiling_mbps: Option<u32>) -> Option<String> {
    crate::reconcile::compute_advertise_mask(supported, ceiling_mbps)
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

/// Validate a manual Ethernet ceiling against both local NIC `Supported link modes`
/// and `Link partner advertised link modes`.
pub fn check_eth_speed_limit(ethtool_out: &str, limit: &str) -> Result<(), String> {
    crate::reconcile::check_local_eth_speed_limit(ethtool_out, limit)?;
    check_partner_speed_limit(ethtool_out, limit)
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
#[allow(dead_code)]
pub(super) struct UciSection {
    sec_type: String,
    opts: std::collections::BTreeMap<String, String>,
}

#[allow(dead_code)]
pub(super) fn trim_uci_quotes(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix('\'')
        .and_then(|x| x.strip_suffix('\''))
        .or_else(|| t.strip_prefix('"').and_then(|x| x.strip_suffix('"')))
        .unwrap_or(t)
}

#[allow(dead_code)]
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
/// omits `<IPPT_info>`. Kept for unit-test compatibility; no live `uci` calls occur.
#[allow(dead_code)]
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

#[allow(dead_code)]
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

pub(super) async fn prepare_qcmap_ipa_vlan_min(_min_count: i32) {
    // Zero-UCI native dataplane: QCMAP UCI manipulation is retired.
}

pub(super) async fn reconcile_qcmap_ipa_vlan_count(_smd: &crate::smd::SmdClient) {
    // Zero-UCI native dataplane: QCMAP UCI manipulation is retired.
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

pub(super) async fn repair_qcmap_wwan_uci_inner(_profiles: &std::collections::BTreeSet<u32>) -> Result<bool, String> {
    Ok(false)
}

/// Zero-UCI no-op retained for boot caller compatibility.
#[allow(dead_code)]
pub(crate) async fn repair_qcmap_wwan_uci_for_existing_xml_profiles() -> Result<bool, String> {
    Ok(false)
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
    let _inv = super::radio::ReadCacheInvalidateGuard(&ctx.app);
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
            let ceiling_mbps: Option<u32> = match limit.as_str() {
                "auto" => None,
                "10" => Some(10),
                "100" => Some(100),
                "1000" => Some(1000),
                "2500" => Some(2500),
                "5000" => Some(5000),
                "10000" => Some(10000),
                _ => return err_resp(StatusCode::BAD_REQUEST, "Invalid Ethernet limit"),
            };
            let eth_info = run_cmd("ethtool", &["eth0"], Duration::from_secs(4)).await.ok();
            let supported = eth_info
                .as_deref()
                .map(parse_supported_link_modes)
                .unwrap_or_default();
            if ceiling_mbps.is_some()
                && let Some(ref info) = eth_info
                && let Err(msg) = check_eth_speed_limit(info, &limit)
            {
                return err_resp(StatusCode::BAD_REQUEST, msg);
            }
            let adv_mask = compute_advertise_mask(&supported, ceiling_mbps);
            let res = match (ceiling_mbps, adv_mask.as_deref()) {
                (None, Some(mask)) => match run_cmd(
                    "ethtool",
                    &["-s", "eth0", "autoneg", "on", "advertise", mask],
                    Duration::from_secs(4),
                )
                .await
                {
                    Ok(out) => Ok(out),
                    Err(_) => run_cmd("ethtool", &["-s", "eth0", "autoneg", "on"], Duration::from_secs(4)).await,
                },
                (None, None) => {
                    run_cmd("ethtool", &["-s", "eth0", "autoneg", "on"], Duration::from_secs(4)).await
                }
                (Some(_), Some(mask)) => {
                    run_cmd("ethtool", &["-s", "eth0", "advertise", mask, "autoneg", "on"], Duration::from_secs(4)).await
                }
                (Some(_), None) => {
                    return err_resp(StatusCode::BAD_REQUEST, "Unable to compute Ethernet advertise mask");
                }
            };
            if let Err(e) = res {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            let _ = run_cmd("ethtool", &["-r", "eth0"], Duration::from_secs(3)).await;
            let snap = {
                let mut s = ctx.app.settings.write().await;
                s.eth_link_speed = limit;
                s.clone()
            };
            if let Some(resp) = save_settings(snap).await {
                return resp;
            }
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
                if let Some(resp) = not_saved(crate::state::atomic_write(
                    Path::new(&crate::paths::p("/etc/firewall.user.ttl")),
                    script.as_bytes(),
                    0o644,
                )) {
                    return resp;
                }
                let (ttl_s, hl_s) = (ttl.to_string(), hl.to_string());
                for (bin, target, flag, value) in [("iptables", "TTL", "--ttl-set", &ttl_s), ("ip6tables", "HL", "--hl-set", &hl_s)] {
                    let args = ["-t", "mangle", "-A", "POSTROUTING", "-o", "rmnet+", "-j", target, flag, value];
                    if let Err(e) = run_cmd(bin, &args, Duration::from_secs(3)).await {
                        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("The {target} rule was refused: {e}"));
                    }
                }
            } else {
                let _ = fs::remove_file(crate::paths::p("/etc/firewall.user.ttl"));
            }
            let snap = {
                let mut s = ctx.app.settings.write().await;
                s.ttl_value = enabled.then_some(ttl);
                s.hl_value = enabled.then_some(hl);
                s.clone()
            };
            if let Some(resp) = save_settings(snap).await {
                return resp;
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
            // Without an override the running session goes back to the carrier's value itself; it
            // would not notice a link set to something else here.
            let by_session = !enabled && crate::dataplane::is_native_mode();
            for iface in ifaces.iter().filter(|_| !by_session) {
                if let Err(e) = run_cmd("ip", &["link", "set", iface, "mtu", &val_s], Duration::from_secs(3)).await {
                    return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{iface} did not take the MTU: {e}"));
                }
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
                if let Some(resp) = save_settings(snap).await {
                    return resp;
                }
            } else {
                let snap = {
                    let mut s = ctx.app.settings.write().await;
                    s.mtu_value = None;
                    s.clone()
                };
                if let Some(resp) = save_settings(snap).await {
                    return resp;
                }
            }
            // The running session takes it over: default route, and segment size in the firewall.
            crate::dataplane::request_native_firewall_heal();
            Json(serde_json::json!({ "status": "success" })).into_response()
        }
        NetworkMutateReq::Dns { enabled, nic, servers } => {
            let iface = nic.unwrap_or_else(|| "lan".into());
            let valid_iface = !iface.is_empty()
                && iface.len() <= 32
                && iface
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
            if !valid_iface {
                return err_resp(StatusCode::BAD_REQUEST, "Invalid interface name");
            }
            let mut net_cfg = load_network_config();
            let snap = if enabled {
                let list = servers.unwrap_or_default();
                if list.is_empty() || !list.iter().all(|ip| ip.parse::<Ipv4Addr>().is_ok()) {
                    return err_resp(StatusCode::BAD_REQUEST, "Valid IPv4 DNS server(s) required");
                }
                net_cfg.dns_servers = list.clone();
                net_cfg.dhcp.dns_servers = list.clone();
                let mut s = ctx.app.settings.write().await;
                s.custom_dns = Some(list);
                s.clone()
            } else {
                net_cfg.dns_servers.clear();
                net_cfg.dhcp.dns_servers.clear();
                let mut s = ctx.app.settings.write().await;
                s.custom_dns = None;
                s.clone()
            };
            if let Err(e) = save_network_config(&net_cfg) {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            let _ = reconcile_lan_netlink(&net_cfg);
            if let Some(resp) = save_settings(snap).await {
                return resp;
            }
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
    let saved = save_json_compact_atomic_async(DATA_USAGE_PATH, snap.clone(), 0o600).await;
    let _ = save_json_compact_tmpfs_async(DATA_USAGE_TMP_PATH, snap.clone(), 0o600).await;
    if let Some(resp) = not_saved(saved) {
        return resp;
    }
    Json(serde_json::json!({ "status": "success", "dataUsage": snap })).into_response()
}

pub async fn delete_data_usage(State(ctx): State<HttpCtx>) -> Response {
    let snap = {
        let mut u = ctx.app.data_usage.write().await;
        u.daily.clear();
        u.monthly.clear();
        u.clone()
    };
    crate::obs::usage_cycle::forget_sent_thresholds();
    let saved = save_json_compact_atomic_async(DATA_USAGE_PATH, snap.clone(), 0o600).await;
    let _ = save_json_compact_tmpfs_async(DATA_USAGE_TMP_PATH, snap.clone(), 0o600).await;
    if let Some(resp) = not_saved(saved) {
        return resp;
    }
    Json(serde_json::json!({ "status": "success", "dataUsage": snap })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RM551E_25G_ETHTOOL: &str = "\
Settings for eth0:
\tSupported ports: [ TP MII ]
\tSupported link modes:   100baseT/Full
\t                        1000baseT/Full
\t                        2500baseT/Full
\tAdvertised link modes:  100baseT/Full
\t                        1000baseT/Full
\t                        2500baseT/Full
\tLink partner advertised link modes:  100baseT/Full
\t                                     1000baseT/Full
\t                                     2500baseT/Full
\t                                     5000baseT/Full
\t                                     10000baseT/Full
\tSpeed: 2500Mb/s
";

    const AQR113C_10G_ETHTOOL: &str = "\
Settings for eth0:
\tSupported ports: [ TP ]
\tSupported link modes:   100baseT/Full
\t                        1000baseT/Full
\t                        2500baseT/Full
\t                        5000baseT/Full
\t                        10000baseT/Full
\tAdvertised link modes:  100baseT/Full
\t                        1000baseT/Full
\t                        2500baseT/Full
\t                        5000baseT/Full
\t                        10000baseT/Full
\tLink partner advertised link modes:  100baseT/Full
\t                                     1000baseT/Full
\t                                     2500baseT/Full
\t                                     5000baseT/Full
\t                                     10000baseT/Full
\tSpeed: 10000Mb/s
";

    #[test]
    fn parses_rm551e_25g_and_aqr113c_10g_supported_modes_and_masks() {
        let rm = parse_supported_link_modes(RM551E_25G_ETHTOOL);
        assert_eq!(rm, vec!["100", "1000", "2500"]);
        assert_eq!(compute_advertise_mask(&rm, None).as_deref(), Some("0x80000000002f"));
        assert_eq!(compute_advertise_mask(&rm, Some(100)).as_deref(), Some("0x00f"));
        assert_eq!(compute_advertise_mask(&rm, Some(1000)).as_deref(), Some("0x02f"));
        assert_eq!(compute_advertise_mask(&rm, Some(2500)).as_deref(), Some("0x80000000002f"));

        let aqr = parse_supported_link_modes(AQR113C_10G_ETHTOOL);
        assert_eq!(aqr, vec!["100", "1000", "2500", "5000", "10000"]);
        assert_eq!(compute_advertise_mask(&aqr, None).as_deref(), Some("0x180000000102f"));
        assert_eq!(compute_advertise_mask(&aqr, Some(5000)).as_deref(), Some("0x180000000002f"));
        assert_eq!(compute_advertise_mask(&aqr, Some(10000)).as_deref(), Some("0x180000000102f"));

        // Pure optical 10GbE-only NIC without 10/100 copper
        assert_eq!(compute_advertise_mask(&["10000"], None).as_deref(), Some("0x1000"));
        // Empty supported list: auto returns None (falls back to `autoneg on`)
        assert_eq!(compute_advertise_mask(&[], None), None);
    }

    #[test]
    fn validates_manual_ceiling_against_both_local_and_partner_modes() {
        // RM551E-GL (2.5G NIC) connected to 10G switch: 2500 OK, 5000/10000 rejected by local NIC
        assert!(check_eth_speed_limit(RM551E_25G_ETHTOOL, "2500").is_ok());
        assert!(check_eth_speed_limit(RM551E_25G_ETHTOOL, "5000").is_err());
        assert!(check_eth_speed_limit(RM551E_25G_ETHTOOL, "10000").is_err());
        assert!(check_eth_speed_limit(RM551E_25G_ETHTOOL, "10").is_err());

        // AQR113C (10G NIC) connected to 10G switch: 2500/5000/10000 all OK
        assert!(check_eth_speed_limit(AQR113C_10G_ETHTOOL, "2500").is_ok());
        assert!(check_eth_speed_limit(AQR113C_10G_ETHTOOL, "5000").is_ok());
        assert!(check_eth_speed_limit(AQR113C_10G_ETHTOOL, "10000").is_ok());

        // AQR113C connected to 1G-only partner: 2500 rejected by partner check
        let aqr_1g_partner = "\
Settings for eth0:
\tSupported link modes:   100baseT/Full 1000baseT/Full 2500baseT/Full 5000baseT/Full 10000baseT/Full
\tLink partner advertised link modes:  100baseT/Full 1000baseT/Full
";
        assert!(check_eth_speed_limit(aqr_1g_partner, "1000").is_ok());
        let err = check_eth_speed_limit(aqr_1g_partner, "2500").unwrap_err();
        assert!(err.contains("Link partner"), "{err}");
    }
}
