//! Network status: interfaces (`AF_NETLINK` + sysfs counters), routing tables
//! (`AF_NETLINK` + `/proc/net/{route,ipv6_route}`), neighbours (`/proc/net/arp`
//! and `ip neigh`), connection tracking (`/proc/net/nf_conntrack`), and static
//! route CRUD persisted in `/etc/cellcore/network.json`. Zero `uci`/`ubus`.

use std::{
    collections::HashMap,
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

use axum::{Json, extract::State, response::Response};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    audit, bad,
    exec::{ExecOpts, MIB, run, run_ok},
    forbidden, mutate_lock, ok, require_confirm, server,
    validate::{is_ip_or_cidr, is_ipv4_cidr, is_safe_name, parse_ipv4},
};
use crate::{http::HttpCtx, netlink};

const MAX_CONNTRACK_BYTES: usize = 4 * MIB;
const MAX_CONN_ROWS: usize = 300;

// ── interfaces ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Iface {
    pub name: String,
    pub up: bool,
    pub proto: String,
    pub device: String,
    pub l3_device: String,
    pub uptime: u64,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub dns: Vec<String>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub rx_packets: Option<u64>,
    pub tx_packets: Option<u64>,
}

#[allow(dead_code)]
fn addrs(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    let addr = x.get("address")?.as_str()?;
                    let mask = x.get("mask").and_then(Value::as_u64);
                    Some(match mask {
                        Some(m) => format!("{addr}/{m}"),
                        None => addr.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[allow(dead_code)]
pub fn parse_iface_dump(json: &str) -> Vec<Iface> {
    let Ok(v) = serde_json::from_str::<Value>(json) else { return Vec::new() };
    let s = |x: &Value, k: &str| x.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    v.get("interface")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|i| {
                    let mut ipv6 = addrs(i, "ipv6-address");
                    // Delegated prefixes assigned to this interface carry its global address.
                    if let Some(a) = i.get("ipv6-prefix-assignment").and_then(Value::as_array) {
                        for p in a {
                            if let Some(la) = p.get("local-address")
                                && let Some(addr) = la.get("address").and_then(Value::as_str)
                            {
                                let m = la.get("mask").and_then(Value::as_u64).unwrap_or(64);
                                ipv6.push(format!("{addr}/{m}"));
                            }
                        }
                    }
                    Iface {
                        name: s(i, "interface"),
                        up: i.get("up").and_then(Value::as_bool).unwrap_or(false),
                        proto: s(i, "proto"),
                        device: s(i, "device"),
                        l3_device: s(i, "l3_device"),
                        uptime: i.get("uptime").and_then(Value::as_u64).unwrap_or(0),
                        ipv4: addrs(i, "ipv4-address"),
                        ipv6,
                        dns: i
                            .get("dns-server")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                            .unwrap_or_default(),
                        rx_bytes: None,
                        tx_bytes: None,
                        rx_packets: None,
                        tx_packets: None,
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn sysfs_stat(dev: &str, name: &str) -> Option<u64> {
    if dev.is_empty() || dev.contains('/') || dev.starts_with('.') {
        return None;
    }
    std::fs::read_to_string(format!("/sys/class/net/{dev}/statistics/{name}")).ok()?.trim().parse().ok()
}

pub async fn get_interfaces() -> Response {
    let links = match tokio::task::spawn_blocking(netlink::list_links).await {
        Ok(Ok(l)) => l,
        Ok(Err(e)) => return server(e),
        Err(e) => return server(format!("netlink list_links: {e}")),
    };
    let addrs = tokio::task::spawn_blocking(netlink::list_addrs)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    let mut ifaces = Vec::with_capacity(links.len());
    for l in links {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for a in addrs.iter().filter(|a| a.ifindex == l.ifindex) {
            let cidr = format!("{}/{}", a.address, a.prefix_len);
            if a.family as i32 == libc::AF_INET {
                ipv4.push(cidr);
            } else if a.family as i32 == libc::AF_INET6 {
                ipv6.push(cidr);
            }
        }
        let proto = l.kind.clone().unwrap_or_else(|| "static".into());
        ifaces.push(Iface {
            name: l.name.clone(),
            up: l.up,
            proto,
            device: l.name.clone(),
            l3_device: l.name.clone(),
            uptime: 0,
            ipv4,
            ipv6,
            dns: Vec::new(),
            rx_bytes: sysfs_stat(&l.name, "rx_bytes"),
            tx_bytes: sysfs_stat(&l.name, "tx_bytes"),
            rx_packets: sysfs_stat(&l.name, "rx_packets"),
            tx_packets: sysfs_stat(&l.name, "tx_packets"),
        });
    }
    ok(serde_json::json!({ "interfaces": ifaces }))
}

// ── routes ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Route {
    /// unicast | local | broadcast | anycast | multicast | unreachable | …
    pub kind: String,
    pub dst: String,
    pub via: Option<String>,
    pub dev: Option<String>,
    pub table: String,
    pub proto: Option<String>,
    pub scope: Option<String>,
    pub src: Option<String>,
    pub metric: Option<u32>,
    pub mtu: Option<String>,
    pub flags: Vec<String>,
}

#[allow(dead_code)]
const ROUTE_TYPES: &[&str] = &["unicast", "local", "broadcast", "anycast", "multicast", "unreachable", "blackhole", "prohibit", "throw", "nat"];

/// Parse `ip [-6] route show table all` text.
#[allow(dead_code)]
pub fn parse_routes(text: &str) -> Vec<Route> {
    text.lines()
        .filter_map(|l| {
            let mut t = l.split_whitespace().peekable();
            let mut r = Route { kind: "unicast".into(), table: "main".into(), ..Default::default() };
            let first = *t.peek()?;
            if ROUTE_TYPES.contains(&first) {
                r.kind = first.to_string();
                t.next();
            }
            r.dst = t.next()?.to_string();
            while let Some(tok) = t.next() {
                match tok {
                    "via" => r.via = t.next().map(str::to_string),
                    "dev" => r.dev = t.next().map(str::to_string),
                    "table" => r.table = t.next().unwrap_or("").to_string(),
                    "proto" => r.proto = t.next().map(str::to_string),
                    "scope" => r.scope = t.next().map(str::to_string),
                    "src" => r.src = t.next().map(str::to_string),
                    "metric" => r.metric = t.next().and_then(|x| x.parse().ok()),
                    "mtu" => {
                        let mut v = t.next().unwrap_or("").to_string();
                        if v == "lock" {
                            v = format!("{} (locked)", t.next().unwrap_or(""));
                        }
                        r.mtu = Some(v);
                    }
                    "pref" | "expires" | "error" | "hoplimit" | "advmss" | "weight" | "realm" => {
                        t.next();
                    }
                    "linkdown" | "onlink" | "dead" | "pervasive" | "offload" | "trap" => r.flags.push(tok.to_string()),
                    _ => {}
                }
            }
            Some(r)
        })
        .collect()
}

pub async fn get_routes() -> Response {
    let res = tokio::task::spawn_blocking(|| -> Result<(Vec<Route>, Vec<Route>), String> {
        let links = netlink::list_links()?;
        let routes = netlink::list_routes(None)?;
        let ifname: HashMap<i32, String> = links.into_iter().map(|l| (l.ifindex, l.name)).collect();
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for r in routes {
            let table = match r.table {
                254 => "main".to_string(),
                255 => "local".to_string(),
                253 => "default".to_string(),
                t => t.to_string(),
            };
            let row = Route {
                kind: "unicast".into(),
                dst: if r.dst == "0.0.0.0/0" || r.dst == "::/0" {
                    "default".into()
                } else {
                    r.dst
                },
                via: r.gateway,
                dev: r.oif.and_then(|o| ifname.get(&o).cloned()),
                table,
                proto: None,
                scope: None,
                src: None,
                metric: r.priority,
                mtu: None,
                flags: Vec::new(),
            };
            if r.family as i32 == libc::AF_INET6 {
                v6.push(row);
            } else {
                v4.push(row);
            }
        }
        Ok((v4, v6))
    })
    .await;

    match res {
        Ok(Ok((ipv4, ipv6))) => ok(serde_json::json!({
            "ipv4": ipv4,
            "ipv6": ipv6,
            "rules": Vec::<String>::new(),
        })),
        Ok(Err(e)) => server(e),
        Err(e) => server(format!("netlink list_routes: {e}")),
    }
}

// ── neighbours ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Neighbour {
    pub address: String,
    pub dev: String,
    pub lladdr: Option<String>,
    pub state: String,
    pub router: bool,
    pub family: &'static str,
}

/// Parse `ip neigh show`: `ADDR dev DEV [lladdr MAC] [router] STATE`.
pub fn parse_neigh(text: &str) -> Vec<Neighbour> {
    text.lines()
        .filter_map(|l| {
            let toks: Vec<&str> = l.split_whitespace().collect();
            let address = (*toks.first()?).to_string();
            let mut n = Neighbour {
                family: if address.contains(':') { "ipv6" } else { "ipv4" },
                address,
                dev: String::new(),
                lladdr: None,
                state: String::new(),
                router: false,
            };
            let mut i = 1;
            while i < toks.len() {
                match toks[i] {
                    "dev" => {
                        n.dev = toks.get(i + 1).unwrap_or(&"").to_string();
                        i += 1;
                    }
                    "lladdr" => {
                        n.lladdr = toks.get(i + 1).map(|s| s.to_string());
                        i += 1;
                    }
                    "router" => n.router = true,
                    "proxy" | "extern_learn" => {}
                    s if s.chars().all(|c| c.is_ascii_uppercase() || c == '_') => n.state = s.to_string(),
                    _ => {}
                }
                i += 1;
            }
            Some(n)
        })
        .collect()
}

/// Parse `/proc/net/arp` into IPv4 [`Neighbour`] rows (zero subprocess forks).
pub fn parse_proc_arp(text: &str) -> Vec<Neighbour> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            if cols.len() < 6 {
                return None;
            }
            let address = cols[0].to_string();
            let flags = u32::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let mac = cols[3];
            let dev = cols[5].to_string();
            let lladdr = (mac != "00:00:00:00:00:00").then(|| mac.to_string());
            let state = if (flags & 0x2) != 0 {
                "REACHABLE".to_string()
            } else {
                "INCOMPLETE".to_string()
            };
            Some(Neighbour {
                address,
                dev,
                lladdr,
                state,
                router: false,
                family: "ipv4",
            })
        })
        .collect()
}

pub async fn get_neighbours() -> Response {
    if let Ok(o) = run_ok("ip", &["neigh", "show"], 10, MIB).await {
        return ok(serde_json::json!({ "neighbours": parse_neigh(&o) }));
    }
    let arp = fs::read_to_string(crate::paths::p("/proc/net/arp")).unwrap_or_default();
    ok(serde_json::json!({ "neighbours": parse_proc_arp(&arp) }))
}

// ── conntrack ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Conn {
    pub family: &'static str,
    pub proto: String,
    pub state: Option<String>,
    pub ttl: u64,
    pub src: String,
    pub dst: String,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub reply_src: String,
    pub bytes: u64,
    pub packets: u64,
    pub assured: bool,
}

/// Parse one line of /proc/net/nf_conntrack (`ipv4 2 tcp 6 …`) or `conntrack -L`
/// (`tcp 6 …`). The first `src=`/`dst=` pair is the original direction; byte and
/// packet counters of both directions are summed.
pub fn parse_conntrack_line(line: &str) -> Option<Conn> {
    let mut toks: Vec<&str> = line.split_whitespace().collect();
    let mut family = "ipv4";
    if matches!(toks.first(), Some(&"ipv4") | Some(&"ipv6")) {
        family = if toks[0] == "ipv6" { "ipv6" } else { "ipv4" };
        toks.drain(..2);
    }
    if toks.len() < 4 {
        return None;
    }
    let proto = toks[0].to_string();
    let ttl: u64 = toks[2].parse().ok()?;
    let mut state = None;
    let (mut src, mut dst, mut reply_src) = (None, None, None);
    let (mut sport, mut dport) = (None, None);
    let (mut bytes, mut packets) = (0u64, 0u64);
    let mut assured = false;
    let mut src_seen = 0;
    for t in &toks[3..] {
        if let Some((k, v)) = t.split_once('=') {
            match k {
                "src" => {
                    src_seen += 1;
                    if src_seen == 1 {
                        src = Some(v.to_string());
                    } else if src_seen == 2 {
                        reply_src = Some(v.to_string());
                    }
                }
                "dst" if dst.is_none() => dst = Some(v.to_string()),
                "sport" if sport.is_none() => sport = v.parse().ok(),
                "dport" if dport.is_none() => dport = v.parse().ok(),
                "bytes" => bytes += v.parse::<u64>().unwrap_or(0),
                "packets" => packets += v.parse::<u64>().unwrap_or(0),
                _ => {}
            }
        } else if *t == "[ASSURED]" {
            assured = true;
        } else if t.chars().all(|c| c.is_ascii_uppercase() || c == '_') && state.is_none() && src.is_none() {
            state = Some(t.to_string());
        }
    }
    let src = src?;
    if src.contains(':') {
        family = "ipv6";
    }
    Some(Conn {
        family,
        proto,
        state,
        ttl,
        src: compress_v6(&src),
        dst: compress_v6(&dst.unwrap_or_default()),
        sport,
        dport,
        reply_src: compress_v6(&reply_src.unwrap_or_default()),
        bytes,
        packets,
        assured,
    })
}

/// /proc/net/nf_conntrack prints IPv6 fully expanded; normalise it.
fn compress_v6(s: &str) -> String {
    if s.contains(':') {
        s.parse::<std::net::Ipv6Addr>().map(|a| a.to_string()).unwrap_or_else(|_| s.to_string())
    } else {
        s.to_string()
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Talker {
    pub address: String,
    pub flows: usize,
    pub bytes: u64,
}

fn rank_talkers(m: HashMap<String, (usize, u64)>, n: usize) -> Vec<Talker> {
    let mut v: Vec<Talker> = m.into_iter().map(|(address, (flows, bytes))| Talker { address, flows, bytes }).collect();
    v.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(b.flows.cmp(&a.flows)).then(a.address.cmp(&b.address)));
    v.truncate(n);
    v
}

#[cfg(test)]
pub fn top_talkers(conns: &[Conn], n: usize) -> Vec<Talker> {
    let mut m: HashMap<String, (usize, u64)> = HashMap::new();
    for c in conns {
        let e = m.entry(c.src.clone()).or_default();
        e.0 += 1;
        e.1 += c.bytes;
    }
    rank_talkers(m, n)
}

/// One pass over a conntrack table.
#[derive(Debug, Default)]
pub struct ConntrackSummary {
    /// Entries parsed (all of them count towards `by_proto` and `talkers`).
    pub parsed: usize,
    pub by_proto: HashMap<String, usize>,
    pub talkers: Vec<Talker>,
    /// The `max_rows` largest entries by bytes.
    pub top: Vec<Conn>,
    pub accounting: bool,
    /// The table was larger than the read cap: totals cover only the part that was read.
    pub truncated: bool,
}

/// Stream a conntrack table line by line, keeping running aggregates and only the
/// largest `max_rows` entries, so memory stays bounded however large the table is.
/// Reading stops after `max_bytes`; a line cut off by the cap is discarded.
pub fn summarize_conntrack<R: std::io::BufRead>(
    reader: R,
    max_bytes: usize,
    max_rows: usize,
    n_talkers: usize,
) -> ConntrackSummary {
    use std::io::BufRead;
    let mut out = ConntrackSummary::default();
    let mut talkers: HashMap<String, (usize, u64)> = HashMap::new();
    let mut limited = reader.take(max_bytes as u64);
    let mut line = Vec::with_capacity(512);
    let mut consumed = 0usize;
    let prune = |rows: &mut Vec<Conn>| {
        rows.sort_by_key(|c| std::cmp::Reverse(c.bytes));
        rows.truncate(max_rows);
    };
    loop {
        line.clear();
        let n = match limited.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        consumed += n;
        if line.last() != Some(&b'\n') && consumed >= max_bytes {
            out.truncated = true;
            break;
        }
        let Some(conn) = parse_conntrack_line(String::from_utf8_lossy(&line).trim_end()) else {
            continue;
        };
        out.parsed += 1;
        *out.by_proto.entry(conn.proto.clone()).or_default() += 1;
        let t = talkers.entry(conn.src.clone()).or_default();
        t.0 += 1;
        t.1 += conn.bytes;
        out.accounting |= conn.bytes > 0;
        out.top.push(conn);
        if out.top.len() >= max_rows.saturating_mul(2).max(64) {
            prune(&mut out.top);
        }
    }
    if consumed >= max_bytes {
        out.truncated = true;
    }
    prune(&mut out.top);
    out.talkers = rank_talkers(talkers, n_talkers);
    out
}

fn read_proc_u64(path: &str) -> Option<u64> {
    std::fs::read_to_string(crate::paths::p(path)).ok().and_then(|s| s.trim().parse::<u64>().ok())
}

pub async fn get_connections() -> Response {
    // /proc/net/nf_conntrack can be megabytes and the kernel formats it under a lock:
    // read it on the blocking pool, never on an async worker.
    let from_proc = crate::paths::spawn_blocking(|| {
        let f = std::fs::File::open(crate::paths::p("/proc/net/nf_conntrack")).ok()?;
        let summary = summarize_conntrack(
            std::io::BufReader::with_capacity(64 * 1024, f),
            MAX_CONNTRACK_BYTES,
            MAX_CONN_ROWS,
            10,
        );
        Some((
            summary,
            read_proc_u64("/proc/sys/net/netfilter/nf_conntrack_count"),
            read_proc_u64("/proc/sys/net/netfilter/nf_conntrack_max"),
        ))
    })
    .await
    .ok()
    .flatten();
    let (summary, count, max) = match from_proc {
        Some(v) => v,
        None => match run("conntrack", &["-L"], ExecOpts::new(15, MAX_CONNTRACK_BYTES)).await {
            Ok(o) => {
                let text = o.stdout_str();
                (
                    summarize_conntrack(text.as_bytes(), MAX_CONNTRACK_BYTES, MAX_CONN_ROWS, 10),
                    read_proc_u64("/proc/sys/net/netfilter/nf_conntrack_count"),
                    read_proc_u64("/proc/sys/net/netfilter/nf_conntrack_max"),
                )
            }
            Err(e) => return server(e),
        },
    };
    ok(serde_json::json!({
        "count": count.unwrap_or(summary.parsed as u64),
        "max": max,
        "parsed": summary.parsed,
        "truncated": summary.truncated,
        "byProto": summary.by_proto,
        "topTalkers": summary.talkers,
        "connections": summary.top,
        "accounting": summary.accounting,
    }))
}

// ── static routes (`/etc/cellcore/network.json` + `AF_NETLINK`) + interface actions ──

const NETWORK_JSON_PATH: &str = "/etc/cellcore/network.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StaticRoute {
    pub id: String,
    pub family: String,
    pub interface: String,
    pub target: String,
    pub netmask: Option<String>,
    pub gateway: Option<String>,
    pub metric: Option<u32>,
    pub table: Option<u32>,
    pub disabled: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct StaticRouteReq {
    pub id: Option<String>,
    pub family: String,
    pub interface: String,
    pub target: String,
    pub netmask: Option<String>,
    pub gateway: Option<String>,
    pub metric: Option<u32>,
    pub table: Option<u32>,
    pub disabled: bool,
    pub confirm: Option<String>,
}

fn is_default_target(family: &str, target: &str, netmask: &str) -> bool {
    if family == "ipv6" {
        matches!(target, "::/0" | "::")
    } else {
        target == "0.0.0.0/0" || (target == "0.0.0.0" && (netmask.is_empty() || netmask == "0.0.0.0"))
    }
}

fn mask_to_prefix(mask: &str) -> u8 {
    mask.parse::<Ipv4Addr>()
        .map(|ip| u32::from(ip).leading_ones() as u8)
        .unwrap_or(32)
}

fn read_network_json() -> Value {
    fs::read_to_string(crate::paths::p(NETWORK_JSON_PATH))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .unwrap_or_else(|| serde_json::json!({ "staticRoutes": [] }))
}

fn write_network_json(v: &Value) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(v).map_err(|e| format!("serialize network.json: {e}"))?;
    let path = crate::paths::p(NETWORK_JSON_PATH);
    crate::state::atomic_write(Path::new(&path), &bytes, 0o600)
}

fn static_routes_from_network_json(doc: &Value) -> Vec<StaticRoute> {
    doc.get("staticRoutes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| {
                    let target = x.get("target")?.as_str()?.to_string();
                    let family = if target.contains(':') { "ipv6" } else { "ipv4" }.to_string();
                    Some(StaticRoute {
                        id: x.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
                        family,
                        interface: x.get("interface").and_then(Value::as_str).unwrap_or("").to_string(),
                        target,
                        netmask: None,
                        gateway: x.get("gateway").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string),
                        metric: x.get("metric").and_then(Value::as_u64).map(|m| m as u32),
                        table: Some(netlink::TABLE_MAIN),
                        disabled: !x.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn validate_static_route_req(
    r: &StaticRouteReq,
    ifaces: &[String],
) -> Result<(String, bool), String> {
    let fam = r.family.trim();
    if !matches!(fam, "ipv4" | "ipv6") {
        return Err("Family must be ipv4 or ipv6".into());
    }
    let iface = r.interface.trim();
    if !is_safe_name(iface, 32) {
        return Err("Invalid interface name".into());
    }
    if !ifaces.is_empty() && !ifaces.iter().any(|i| i == iface) {
        return Err(format!("Unknown interface '{iface}'"));
    }
    let target = r.target.trim();
    let nm = r.netmask.as_deref().unwrap_or("").trim();
    let gw = r.gateway.as_deref().unwrap_or("").trim();

    let canonical_target = if fam == "ipv4" {
        if !is_ipv4_cidr(target) {
            return Err("Target must be an IPv4 address or CIDR (e.g. 10.0.0.0/24)".into());
        }
        if !nm.is_empty() {
            if target.contains('/') {
                return Err("Cannot specify both a CIDR prefix on target and a separate netmask".into());
            }
            if parse_ipv4(nm).is_none() {
                return Err("Netmask must be an IPv4 mask like 255.255.255.0".into());
            }
        }
        if !gw.is_empty() && parse_ipv4(gw).is_none() {
            return Err("Gateway must be a valid IPv4 address".into());
        }
        if target.contains('/') {
            target.to_string()
        } else if !nm.is_empty() {
            format!("{target}/{}", mask_to_prefix(nm))
        } else {
            format!("{target}/32")
        }
    } else {
        if !target.contains(':') || !is_ip_or_cidr(target) {
            return Err("Target must be an IPv6 address or CIDR (e.g. fd00::/64)".into());
        }
        if !nm.is_empty() {
            return Err("IPv6 routes encode the prefix length in target CIDR, not netmask".into());
        }
        if !gw.is_empty() && gw.parse::<Ipv6Addr>().is_err() {
            return Err("Gateway must be a valid IPv6 address".into());
        }
        if target.contains('/') {
            target.to_string()
        } else {
            format!("{target}/128")
        }
    };

    if let Some(m) = r.metric
        && m > 65535
    {
        return Err("Metric must be between 0 and 65535".into());
    }
    if let Some(t) = r.table
        && (!(1..=65535).contains(&t) || t == 255 || t == 51820)
    {
        return Err("Route table must be 1..65535 (excluding reserved tables 255 and 51820)".into());
    }
    Ok((canonical_target, is_default_target(fam, target, nm)))
}

pub async fn get_static_routes() -> Response {
    let doc = read_network_json();
    ok(serde_json::json!({ "routes": static_routes_from_network_json(&doc) }))
}

pub async fn post_static_route(State(ctx): State<HttpCtx>, Json(req): Json<StaticRouteReq>) -> Response {
    let _g = mutate_lock().await;
    let links = tokio::task::spawn_blocking(netlink::list_links)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let ifaces: Vec<String> = links.iter().map(|l| l.name.clone()).collect();
    let (canonical_target, is_default) = match validate_static_route_req(&req, &ifaces) {
        Ok(x) => x,
        Err(e) => return bad(e),
    };
    if is_default
        && let Err(r) = require_confirm(
            req.confirm.as_deref(),
            "DEFAULT ROUTE",
            "Adding or modifying a default route (0.0.0.0/0 or ::/0) can redirect or drop gateway traffic. Type DEFAULT ROUTE to apply.",
        )
    {
        return r;
    }

    let id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("rt-{}", crate::auth::now_secs()));
    let oif = links.iter().find(|l| l.name == req.interface.trim()).map(|l| l.ifindex);
    let table = req.table.unwrap_or(netlink::TABLE_MAIN);

    if !req.disabled {
        let apply_res = if req.family.trim() == "ipv6" {
            let (ip_s, p_s) = canonical_target.split_once('/').unwrap_or((&canonical_target, "128"));
            let dst = ip_s.parse::<Ipv6Addr>().map_err(|_| "invalid IPv6 target".to_string());
            let plen = p_s.parse::<u8>().unwrap_or(128);
            let gw = req.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()).and_then(|s| s.parse::<Ipv6Addr>().ok());
            dst.and_then(|d| netlink::replace_static_route_v6(d, plen, gw, oif, table, req.metric))
        } else {
            let (ip_s, p_s) = canonical_target.split_once('/').unwrap_or((&canonical_target, "32"));
            let dst = ip_s.parse::<Ipv4Addr>().map_err(|_| "invalid IPv4 target".to_string());
            let plen = p_s.parse::<u8>().unwrap_or(32);
            let gw = req.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()).and_then(|s| s.parse::<Ipv4Addr>().ok());
            dst.and_then(|d| netlink::replace_static_route_v4(d, plen, gw, oif, table, req.metric))
        };
        if let Err(e) = apply_res {
            return server(format!("netlink route apply failed: {e}"));
        }
    }

    let mut doc = read_network_json();
    let entry = serde_json::json!({
        "id": id,
        "name": format!("Static {canonical_target}"),
        "target": canonical_target,
        "gateway": req.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        "interface": req.interface.trim(),
        "metric": req.metric,
        "enabled": !req.disabled,
    });
    if let Some(arr) = doc.get_mut("staticRoutes").and_then(Value::as_array_mut) {
        if let Some(slot) = arr.iter_mut().find(|x| x.get("id").and_then(Value::as_str) == Some(id.as_str())) {
            *slot = entry;
        } else {
            arr.push(entry);
        }
    } else if let Some(obj) = doc.as_object_mut() {
        obj.insert("staticRoutes".into(), Value::Array(vec![entry]));
    }
    if let Err(e) = write_network_json(&doc) {
        return server(e);
    }
    audit(
        &ctx,
        format!(
            "static route saved {} dev {} -> {}",
            canonical_target,
            req.interface.trim(),
            req.gateway.as_deref().unwrap_or("-").trim()
        ),
    );
    ok(serde_json::json!({ "status": "ok", "id": id, "note": Value::Null }))
}

#[derive(Deserialize)]
pub struct DeleteRouteReq {
    id: String,
    #[serde(default)]
    confirm: Option<String>,
}

pub async fn delete_static_route(State(ctx): State<HttpCtx>, Json(req): Json<DeleteRouteReq>) -> Response {
    let _g = mutate_lock().await;
    let mut doc = read_network_json();
    let routes = static_routes_from_network_json(&doc);
    let Some(existing) = routes.into_iter().find(|r| r.id == req.id) else {
        return bad("No such static route");
    };
    let is_def = is_default_target(&existing.family, &existing.target, "");
    if is_def
        && let Err(r) = require_confirm(
            req.confirm.as_deref(),
            "DELETE",
            "Deleting a default route can drop internet connectivity. Type DELETE to remove.",
        )
    {
        return r;
    }

    let links = tokio::task::spawn_blocking(netlink::list_links)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let oif = links.iter().find(|l| l.name == existing.interface).map(|l| l.ifindex);
    if existing.family == "ipv6" {
        if let Some((ip_s, p_s)) = existing.target.split_once('/')
            && let Ok(dst) = ip_s.parse::<Ipv6Addr>()
        {
            let plen = p_s.parse::<u8>().unwrap_or(128);
            let gw = existing.gateway.as_deref().and_then(|s| s.parse::<Ipv6Addr>().ok());
            let _ = netlink::del_static_route_v6(dst, plen, gw, oif, netlink::TABLE_MAIN, existing.metric);
        }
    } else if let Some((ip_s, p_s)) = existing.target.split_once('/')
        && let Ok(dst) = ip_s.parse::<Ipv4Addr>()
    {
        let plen = p_s.parse::<u8>().unwrap_or(32);
        let gw = existing.gateway.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok());
        let _ = netlink::del_static_route_v4(dst, plen, gw, oif, netlink::TABLE_MAIN, existing.metric);
    }

    if let Some(arr) = doc.get_mut("staticRoutes").and_then(Value::as_array_mut) {
        arr.retain(|x| x.get("id").and_then(Value::as_str) != Some(req.id.as_str()));
    }
    if let Err(e) = write_network_json(&doc) {
        return server(e);
    }
    audit(&ctx, format!("static route deleted {} ({})", existing.target, existing.interface));
    ok(serde_json::json!({ "status": "ok", "note": Value::Null }))
}

pub fn interface_action_gate(name: &str, action: &str) -> Result<bool, &'static str> {
    if action == "down" && matches!(name, "lan" | "br-lan" | "eth0" | "lo" | "loopback") {
        return Err("Taking the LAN or loopback interface down is blocked to prevent losing access");
    }
    Ok(action == "down" || matches!(name, "lan" | "br-lan" | "eth0"))
}

#[derive(Deserialize)]
pub struct IfaceActionReq {
    name: String,
    action: String,
    #[serde(default)]
    confirm: Option<String>,
}

pub async fn post_interface_action(State(ctx): State<HttpCtx>, Json(req): Json<IfaceActionReq>) -> Response {
    let name = req.name.trim().to_string();
    let action = req.action.trim().to_string();
    if !is_safe_name(&name, 32) {
        return bad("Invalid interface name");
    }
    if !matches!(action.as_str(), "up" | "down" | "renew") {
        return bad("Action must be up, down, or renew");
    }
    let needs_confirm = match interface_action_gate(&name, &action) {
        Ok(c) => c,
        Err(why) => return forbidden(why),
    };
    let links = match tokio::task::spawn_blocking(netlink::list_links).await {
        Ok(Ok(l)) => l,
        Ok(Err(e)) => return server(e),
        Err(e) => return server(format!("netlink list_links: {e}")),
    };
    let Some(link) = links.into_iter().find(|l| l.name == name) else {
        return bad(format!("No such network interface '{name}'"));
    };
    if needs_confirm
        && let Err(r) = require_confirm(
            req.confirm.as_deref(),
            &name,
            &format!("Running '{action}' on interface '{name}' can interrupt connectivity. Type {name} to continue."),
        )
    {
        return r;
    }
    let _g = mutate_lock().await;
    let up = action != "down";
    let res = if netlink::is_cellular_iface_name(&name) {
        netlink::set_link_up(&name, link.ifindex, up)
    } else {
        netlink::set_lan_link_up(&name, link.ifindex, up)
    };
    match res {
        Ok(()) => {
            audit(&ctx, format!("interface {name} {action}"));
            ok(serde_json::json!({ "status": "ok" }))
        }
        Err(e) => server(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_interface_dump() {
        let v = parse_iface_dump(include_str!("fixtures/iface_dump.json"));
        assert!(v.len() >= 10);
        let wan = v.iter().find(|i| i.name == "wan").unwrap();
        assert!(wan.up);
        assert_eq!(wan.proto, "rmnet");
        assert_eq!(wan.l3_device, "rmnet_data1");
        assert_eq!(wan.ipv4, vec!["192.0.0.2/27"]);
        assert_eq!(wan.dns, vec!["192.0.0.30"]);
        let ecm = v.iter().find(|i| i.name == "ecm").unwrap();
        assert_eq!(ecm.ipv4, vec!["169.254.21.1/24"]);
        assert_eq!(ecm.uptime, 46949);
        assert!(parse_iface_dump("{}").is_empty());
    }

    #[test]
    fn parses_real_routes() {
        let v4 = parse_routes(include_str!("fixtures/ip4_routes.txt"));
        assert_eq!(v4.len(), 26);
        let d = &v4[0];
        assert_eq!(d.dst, "default");
        assert_eq!(d.via.as_deref(), Some("192.0.0.1"));
        assert_eq!(d.dev.as_deref(), Some("rmnet_data1"));
        assert_eq!(d.table, "5");
        assert_eq!(d.metric, Some(256));
        assert_eq!(d.mtu.as_deref(), Some("1472 (locked)"));
        let linkdown = v4.iter().find(|r| r.flags.contains(&"linkdown".to_string())).unwrap();
        assert_eq!(linkdown.dev.as_deref(), Some("ecm0"));
        let main_default = v4.iter().find(|r| r.dst == "default" && r.table == "main").unwrap();
        assert_eq!(main_default.src.as_deref(), Some("192.0.0.2"));
        let local = v4.iter().find(|r| r.kind == "local").unwrap();
        assert_eq!(local.table, "local");
        assert_eq!(local.scope.as_deref(), Some("host"));

        let v6 = parse_routes(include_str!("fixtures/ip6_routes.txt"));
        assert_eq!(v6.len(), 29);
        assert!(v6.iter().any(|r| r.kind == "anycast"));
        assert!(v6.iter().any(|r| r.kind == "multicast" && r.dst == "ff00::/8"));
        let d6 = v6.iter().find(|r| r.dst == "default" && r.table == "main").unwrap();
        assert_eq!(d6.via.as_deref(), Some("fe80::1"));
        assert_eq!(d6.metric, Some(1024));
    }

    #[test]
    fn parses_neighbours() {
        let n = parse_neigh(include_str!("fixtures/ip_neigh.txt"));
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].address, "192.168.224.2");
        assert_eq!(n[0].dev, "br-lan");
        assert_eq!(n[0].lladdr.as_deref(), Some("02:00:00:00:00:01"));
        assert_eq!(n[0].state, "REACHABLE");
        let v6 = parse_neigh("fe80::1 dev rmnet_data1 lladdr 02:00:00:00:00:02 router STALE\n192.168.1.9 dev br-lan FAILED\n");
        assert!(v6[0].router);
        assert_eq!(v6[0].family, "ipv6");
        assert_eq!(v6[1].state, "FAILED");
        assert!(v6[1].lladdr.is_none());
    }

    #[test]
    fn parses_real_conntrack() {
        let proc: Vec<Conn> = include_str!("fixtures/nf_conntrack.txt").lines().filter_map(parse_conntrack_line).collect();
        assert_eq!(proc.len(), 60);
        let v6: Vec<Conn> = include_str!("fixtures/nf_conntrack_v6.txt").lines().filter_map(parse_conntrack_line).collect();
        assert_eq!(v6.len(), 40);
        let udp6 = v6.iter().find(|c| c.family == "ipv6" && c.proto == "udp").unwrap();
        // /proc prints IPv6 fully expanded; it must come back compressed.
        assert_eq!(udp6.dst, "fd00:976a::10");
        assert_eq!(udp6.dport, Some(53));
        assert!(udp6.bytes > 0 && udp6.packets >= 2);
        let icmp = proc.iter().find(|c| c.proto == "icmp").unwrap();
        assert_eq!(icmp.family, "ipv4");
        assert_eq!(icmp.src, "192.168.224.2");
        assert!(icmp.sport.is_none());

        let cli: Vec<Conn> = include_str!("fixtures/conntrack_list.txt").lines().filter_map(parse_conntrack_line).collect();
        assert_eq!(cli.len(), 20);
        assert_eq!(cli[0].family, "ipv6");
        assert_eq!(cli[2].reply_src, "1.0.0.1");

        let tcp = parse_conntrack_line("ipv4     2 tcp      6 7440 ESTABLISHED src=192.168.224.2 dst=1.1.1.1 sport=5000 dport=443 packets=3 bytes=300 src=1.1.1.1 dst=192.0.0.2 sport=443 dport=5000 packets=2 bytes=200 [ASSURED] mark=0 use=1").unwrap();
        assert_eq!(tcp.state.as_deref(), Some("ESTABLISHED"));
        assert!(tcp.assured);
        assert_eq!(tcp.ttl, 7440);
        assert_eq!(tcp.bytes, 500);
        assert!(parse_conntrack_line("garbage").is_none());

        let top = top_talkers(&proc, 3);
        assert_eq!(top[0].address, "192.168.224.2");
        assert!(top[0].flows > 1);
    }

    #[test]
    fn static_routes_and_interface_action_gates() {
        let doc = serde_json::json!({
            "staticRoutes": [
                { "id": "r1", "target": "198.51.100.0/24", "gateway": "192.168.100.254", "interface": "br-lan", "metric": 10, "enabled": true },
                { "id": "r2", "target": "fd00:1::/64", "interface": "rmnet_data0", "enabled": false }
            ]
        });
        let parsed = static_routes_from_network_json(&doc);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].family, "ipv4");
        assert_eq!(parsed[0].metric, Some(10));
        assert_eq!(parsed[1].family, "ipv6");
        assert!(parsed[1].disabled);

        let ifaces = vec!["br-lan".to_string(), "rmnet_data0".to_string()];
        let good = StaticRouteReq {
            family: "ipv4".into(),
            interface: "br-lan".into(),
            target: "198.51.100.42/32".into(),
            gateway: Some("192.168.100.2".into()),
            ..Default::default()
        };
        let (target, is_def) = validate_static_route_req(&good, &ifaces).unwrap();
        assert_eq!(target, "198.51.100.42/32");
        assert!(!is_def);

        let def_v4 = StaticRouteReq { target: "0.0.0.0/0".into(), ..good.clone() };
        assert!(validate_static_route_req(&def_v4, &ifaces).unwrap().1);
        let def_v6 = StaticRouteReq {
            family: "ipv6".into(),
            interface: "rmnet_data0".into(),
            target: "::/0".into(),
            ..Default::default()
        };
        assert!(validate_static_route_req(&def_v6, &ifaces).unwrap().1);

        // Forbidden table 51820, bad target, unknown interface
        assert!(validate_static_route_req(&StaticRouteReq { table: Some(51820), ..good.clone() }, &ifaces).is_err());
        assert!(validate_static_route_req(&StaticRouteReq { table: Some(255), ..good.clone() }, &ifaces).is_err());
        assert!(validate_static_route_req(&StaticRouteReq { target: "not-an-ip".into(), ..good.clone() }, &ifaces).is_err());
        assert!(validate_static_route_req(&StaticRouteReq { interface: "nope".into(), ..good }, &ifaces).is_err());

        assert!(interface_action_gate("lan", "down").is_err());
        assert!(interface_action_gate("br-lan", "down").is_err());
        assert!(interface_action_gate("loopback", "down").is_err());
        assert_eq!(interface_action_gate("br-lan", "renew"), Ok(true));
        assert_eq!(interface_action_gate("rmnet_data0", "down"), Ok(true));
        assert_eq!(interface_action_gate("rmnet_data0", "renew"), Ok(false));
    }
    #[test]
    fn conntrack_summary_streams_with_bounded_rows_and_flags_truncation() {
        let fixture = include_str!("fixtures/nf_conntrack.txt");
        let all: Vec<Conn> = fixture.lines().filter_map(parse_conntrack_line).collect();

        // Whole table: aggregates cover every entry even though only 5 rows are kept.
        let full = summarize_conntrack(fixture.as_bytes(), 4 * MIB, 5, 3);
        assert!(!full.truncated);
        assert_eq!(full.parsed, all.len());
        assert_eq!(full.by_proto.values().sum::<usize>(), all.len());
        assert_eq!(full.talkers, top_talkers(&all, 3));
        assert_eq!(full.top.len(), 5);
        let mut by_bytes = all.clone();
        by_bytes.sort_by_key(|c| std::cmp::Reverse(c.bytes));
        assert_eq!(full.top, by_bytes[..5].to_vec());
        assert_eq!(full.accounting, all.iter().any(|c| c.bytes > 0));

        // Cap in the middle of a line: that line is dropped and the result says so.
        let first_two: usize = fixture.split_inclusive('\n').take(2).map(str::len).sum();
        let cut = summarize_conntrack(fixture.as_bytes(), first_two + 20, 300, 10);
        assert!(cut.truncated, "a capped read must be reported");
        assert_eq!(cut.parsed, 2);
        assert_eq!(cut.top.len(), 2);

        // Many more entries than rows kept: memory stays bounded, the largest win.
        let mut big = String::new();
        for i in 0..5000u32 {
            big.push_str(&format!(
                "ipv4     2 udp      17 30 src=10.0.{}.{} dst=1.1.1.1 sport=5000 dport=53 packets=1 bytes={} src=1.1.1.1 dst=192.0.0.2 sport=53 dport=5000 packets=0 bytes=0 mark=0 use=1\n",
                i / 250,
                i % 250,
                i + 1
            ));
        }
        let s = summarize_conntrack(big.as_bytes(), 4 * MIB, 300, 10);
        assert!(!s.truncated);
        assert_eq!(s.parsed, 5000);
        assert_eq!(s.by_proto.get("udp"), Some(&5000));
        assert_eq!(s.top.len(), 300);
        assert_eq!(s.top[0].bytes, 5000);
        assert_eq!(s.top[299].bytes, 4701);
        assert_eq!(s.talkers.len(), 10);
    }

    #[test]
    fn wire_contracts_netstat_structs_and_requests() {
        let contracts: Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/wire-contracts.json"))
                .expect("valid tests/fixtures/wire-contracts.json");

        // Verify request fixtures deserialize & validate cleanly
        for sample in contracts["requests"]["POST /api/v1/admin/network/interfaces/action"]["samples"]
            .as_array()
            .unwrap()
        {
            let req: IfaceActionReq = serde_json::from_value(sample.clone())
                .unwrap_or_else(|e| panic!("IfaceActionReq failed on {sample}: {e}"));
            assert!(is_safe_name(req.name.trim(), 32));
            assert!(matches!(req.action.trim(), "up" | "down" | "renew"));
        }
        let ifaces = vec!["br-lan".to_string(), "rmnet_data0".to_string()];
        for sample in contracts["requests"]["POST /api/v1/admin/network/static-route"]["samples"]
            .as_array()
            .unwrap()
        {
            let req: StaticRouteReq = serde_json::from_value(sample.clone())
                .unwrap_or_else(|e| panic!("StaticRouteReq failed on {sample}: {e}"));
            validate_static_route_req(&req, &ifaces)
                .unwrap_or_else(|e| panic!("validate_static_route_req failed on {sample}: {e}"));
        }
        for sample in contracts["requests"]["DELETE /api/v1/admin/network/static-route"]["samples"]
            .as_array()
            .unwrap()
        {
            let req: DeleteRouteReq = serde_json::from_value(sample.clone())
                .unwrap_or_else(|e| panic!("DeleteRouteReq failed on {sample}: {e}"));
            assert!(!req.id.is_empty());
        }

        // Verify serialized struct keys match wire-contracts.json nestedKeys
        let iface_json = serde_json::to_value(Iface {
            name: "br-lan".into(),
            up: true,
            proto: "static".into(),
            device: "br-lan".into(),
            l3_device: "br-lan".into(),
            uptime: 0,
            ipv4: vec![],
            ipv6: vec![],
            dns: vec![],
            rx_bytes: None,
            tx_bytes: None,
            rx_packets: None,
            tx_packets: None,
        })
        .unwrap();
        for k in contracts["responses"]["GET /api/v1/admin/network/interfaces"]["nestedKeys"]["interfaces[]"]
            .as_array()
            .unwrap()
        {
            assert!(iface_json.get(k.as_str().unwrap()).is_some(), "Iface missing {k}");
        }

        let route_json = serde_json::to_value(Route::default()).unwrap();
        for path in ["ipv4[]", "ipv6[]"] {
            for k in contracts["responses"]["GET /api/v1/admin/network/routes"]["nestedKeys"][path]
                .as_array()
                .unwrap()
            {
                assert!(route_json.get(k.as_str().unwrap()).is_some(), "Route missing {k}");
            }
        }

        let static_json = serde_json::to_value(StaticRoute {
            id: "rt-1".into(),
            family: "ipv4".into(),
            interface: "br-lan".into(),
            target: "10.20.0.0/16".into(),
            netmask: None,
            gateway: Some("192.168.100.2".into()),
            metric: None,
            table: Some(254),
            disabled: false,
        })
        .unwrap();
        for k in contracts["responses"]["GET /api/v1/admin/network/static-routes"]["nestedKeys"]["routes[]"]
            .as_array()
            .unwrap()
        {
            assert!(static_json.get(k.as_str().unwrap()).is_some(), "StaticRoute missing {k}");
        }
    }

}
