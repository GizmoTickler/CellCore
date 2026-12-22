//! Hands LAN DHCP over from the system's `dnsmasq` to `dhcp_lan` and back.
//!
//! The decision is made on the configuration `dnsmasq` really runs with (the
//! file its init script generates). Anything in there that `dhcp_lan` cannot
//! reproduce keeps `dnsmasq` in place, and the console says what it is.

use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::Mutex,
};

use super::dhcp_lan::{self, DhcpLease, DhcpReservation, NetworkConfig};
use crate::admin::{
    exec::{ExecOpts, KIB, run},
    validate::{is_host_label, is_mac},
};

pub(super) const DNSMASQ_INIT: &str = "/etc/init.d/dnsmasq";
/// Present while `dnsmasq` is off because of us, so it can be given back.
const DNSMASQ_MARKER: &str = "/etc/cellcore/dnsmasq-replaced";
/// Scripts the vendor firmware hooks up for its own connection manager.
const VENDOR_SCRIPTS: [&str; 1] = ["/etc/data/dnsmasq_script.sh"];

/// Why `dnsmasq` keeps serving the LAN; empty when nothing stands in the way.
static BLOCKERS: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub(super) fn blockers() -> Vec<String> {
    BLOCKERS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn set_blockers(v: Vec<String>) {
    let mut cur = BLOCKERS.lock().unwrap_or_else(|e| e.into_inner());
    if *cur != v && !v.is_empty() {
        eprintln!("cellcored: dhcp: dnsmasq keeps serving the LAN: {}", v.join("; "));
    }
    *cur = v;
}

pub(super) fn is_replaced() -> bool {
    Path::new(&crate::paths::p(DNSMASQ_MARKER)).exists()
}

pub(super) fn is_installed() -> bool {
    Path::new(&crate::paths::p(DNSMASQ_INIT)).exists()
}

fn starts_at_boot() -> bool {
    fs::read_dir(crate::paths::p("/etc/rc.d"))
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().strip_prefix('S').is_some_and(|n| n.ends_with("dnsmasq")))
}

/// Stop `dnsmasq` and keep it off while `dhcp_lan` serves the LAN.
pub(super) async fn stop_system_dnsmasq() -> bool {
    if !is_installed() {
        return false;
    }
    let running = run(DNSMASQ_INIT, &["running"], ExecOpts::new(5, 4 * KIB)).await.is_ok_and(|o| o.ok());
    if !running && !starts_at_boot() {
        return false;
    }
    // Written first: a crash in between must not leave it off for good.
    if crate::state::atomic_write(Path::new(&crate::paths::p(DNSMASQ_MARKER)), b"1\n", 0o600).is_err() {
        eprintln!("cellcored: dhcp: could not record that dnsmasq is being replaced");
    }
    let _ = run(DNSMASQ_INIT, &["disable"], ExecOpts::new(10, 8 * KIB)).await;
    let _ = run(DNSMASQ_INIT, &["stop"], ExecOpts::new(10, 8 * KIB)).await;
    true
}

/// Put `dnsmasq` back as it was before [`stop_system_dnsmasq`].
pub(super) async fn restore_system_dnsmasq() -> bool {
    if !is_replaced() {
        return false;
    }
    let _ = run(DNSMASQ_INIT, &["enable"], ExecOpts::new(10, 8 * KIB)).await;
    let _ = run(DNSMASQ_INIT, &["start"], ExecOpts::new(10, 8 * KIB)).await;
    fs::remove_file(crate::paths::p(DNSMASQ_MARKER)).is_ok()
}

fn generated_conf() -> String {
    dir_files("/var/etc")
        .iter()
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("dnsmasq.conf")))
        .filter_map(|p| fs::read_to_string(p).ok())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The leases `dnsmasq` has given out. Vendor scripts start it for a moment at
/// every boot, so this matters each time it is stopped, not only once.
pub(super) fn current_leases(now: u64, lease_secs: u32) -> Vec<DhcpLease> {
    generated_conf()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("dhcp-leasefile="))
        .filter_map(|f| fs::read_to_string(crate::paths::p(f.trim())).ok())
        .flat_map(|t| parse_lease_file(&t, now, lease_secs))
        .collect()
}

/// What `dnsmasq` serves today, in our own terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Plan {
    start: Ipv4Addr,
    end: Ipv4Addr,
    lease_secs: u32,
    domain: String,
    dns: Vec<String>,
    reservations: Vec<DhcpReservation>,
}

fn parse_lease_time(s: &str) -> Option<u32> {
    if s == "infinite" {
        return Some(u32::MAX);
    }
    let (num, mult) = match s.as_bytes().last()? {
        b'm' => (&s[..s.len() - 1], 60),
        b'h' => (&s[..s.len() - 1], 3_600),
        b'd' => (&s[..s.len() - 1], 86_400),
        b'w' => (&s[..s.len() - 1], 604_800),
        _ => (s, 1),
    };
    num.parse::<u32>().ok()?.checked_mul(mult).filter(|&v| v >= 60)
}

/// `dhcp-range=set:lan,<first>,<last>,<mask>[,<broadcast>],<lease>`
fn parse_range(v: &str) -> Option<(Ipv4Addr, Ipv4Addr, u32)> {
    let mut ips = Vec::new();
    let mut lease = 3_600;
    for t in v.split(',').map(str::trim) {
        if t.starts_with("set:") {
            continue;
        }
        if let Ok(ip) = t.parse::<Ipv4Addr>() {
            ips.push(ip);
        } else {
            lease = parse_lease_time(t)?;
        }
    }
    (ips.len() >= 2).then(|| (ips[0], ips[1], lease))
}

/// `dhcp-host=<mac>[,<mac>...],<ip>[,<name>]`
fn parse_host(v: &str) -> Option<Vec<DhcpReservation>> {
    let (mut macs, mut ip, mut name) = (Vec::new(), None, String::new());
    for t in v.split(',').map(str::trim) {
        if is_mac(t) {
            macs.push(t.to_ascii_lowercase());
        } else if let Ok(a) = t.parse::<Ipv4Addr>() {
            ip = Some(a);
        } else if name.is_empty() && is_host_label(t) && parse_lease_time(t).is_none() {
            name = t.to_string();
        } else {
            return None;
        }
    }
    let ip = ip?.to_string();
    (!macs.is_empty()).then(|| {
        macs.into_iter()
            .map(|mac| DhcpReservation {
                id: format!("res-{}", mac.replace(':', "")),
                mac,
                ip: ip.clone(),
                hostname: name.clone(),
            })
            .collect()
    })
}

/// DNS servers from `dhcp-option=[tag:lan,]6,<ip>...`; the gateway itself as
/// router is what we send anyway.
fn parse_option(v: &str, lan_ip: Ipv4Addr) -> Option<Vec<String>> {
    let mut it = v.split(',').map(str::trim).skip_while(|t| matches!(*t, "lan" | "tag:lan"));
    let code = it.next()?;
    let ips: Option<Vec<Ipv4Addr>> = it.map(|t| t.parse().ok()).collect();
    match (code, ips?) {
        ("6" | "option:dns-server", ips) if !ips.is_empty() => {
            Some(ips.iter().filter(|&&ip| ip != lan_ip).map(ToString::to_string).collect())
        }
        ("3" | "option:router", ips) if ips == [lan_ip] => Some(Vec::new()),
        _ => None,
    }
}

/// Settings that only tune DNS answering or repeat what `dhcp_lan` does anyway.
fn is_covered(key: &str, val: &str, lan_iface: &str) -> bool {
    match key {
        "dhcp-authoritative" | "domain-needed" | "localise-queries" | "read-ethers" | "enable-ubus" | "expand-hosts"
        | "bind-dynamic" | "bind-interfaces" | "local-service" | "edns-packet-max" | "except-interface"
        | "no-dhcp-interface" | "addn-hosts" | "script-arp" | "resolv-file" | "no-resolv" | "stop-dns-rebind"
        | "rebind-localhost-ok" | "rebind-domain-ok" | "dhcp-ignore-names" | "bogus-priv" | "cache-size" | "no-negcache"
        | "user" | "group" | "all-servers" | "strict-order" | "dns-forward-max" | "min-cache-ttl" | "max-cache-ttl"
        | "log-queries" | "log-facility" | "log-dhcp" | "quiet-dhcp" | "filterwin2k" | "dhcp-lease-max" | "port"
        | "dhcp-script" | "dhcp-leasefile" | "conf-dir" => true,
        "local" => !val.trim_matches('/').contains('/'),
        "dhcp-broadcast" => val == "tag:needs-broadcast",
        "conf-file" => val == "/etc/dnsmasq.conf" || val.starts_with("/usr/share/dnsmasq/"),
        "interface" => val == lan_iface,
        _ => false,
    }
}

/// Read a generated `dnsmasq` configuration. `Err` lists what we cannot take over.
pub(super) fn plan_from_conf(conf: &str, lan_ip: Ipv4Addr, lan_iface: &str) -> Result<Plan, Vec<String>> {
    let mut why = Vec::new();
    let mut ranges = Vec::new();
    let (mut domain, mut dns, mut reservations) = (String::new(), Vec::new(), Vec::new());
    let (mut forwards, mut offered) = (Vec::new(), Vec::new());
    for line in conf.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (key, val) = line.split_once('=').map_or((line, ""), |(k, v)| (k.trim(), v.trim()));
        match key {
            "dhcp-range" => match parse_range(val) {
                Some(r) => ranges.push(r),
                None => why.push(format!("address range {val}")),
            },
            "dhcp-host" => match parse_host(val) {
                Some(r) => reservations.extend(r),
                None => why.push(format!("special device rule {val}")),
            },
            "dhcp-option" | "dhcp-option-force" => match parse_option(val, lan_ip) {
                Some(d) => offered.extend(d),
                None => why.push(format!("custom DHCP option {val}")),
            },
            "server" => match val.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => forwards.push(ip.to_string()),
                Ok(IpAddr::V6(_)) => {}
                Err(_) => why.push(format!("DNS forwarding rule {val}")),
            },
            "domain" if !val.contains(',') => domain = val.to_string(),
            _ if is_covered(key, val, lan_iface) => {}
            _ => why.push(line.to_string()),
        }
    }
    dns.extend(if offered.is_empty() { forwards } else { offered });
    dns.dedup();
    match ranges.as_slice() {
        [(start, end, lease_secs)] if why.is_empty() => Ok(Plan {
            start: *start,
            end: *end,
            lease_secs: *lease_secs,
            domain,
            dns,
            reservations,
        }),
        [_] => Err(why),
        // Serves names only: nothing for us to take over.
        [] => {
            why.push("it does not hand out addresses".into());
            Err(why)
        }
        _ => {
            why.push("it serves more than one network".into());
            Err(why)
        }
    }
}

fn effective_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn dir_files(dir: &str) -> Vec<std::path::PathBuf> {
    let mut v: Vec<_> = fs::read_dir(crate::paths::p(dir)).into_iter().flatten().flatten().map(|e| e.path()).collect();
    v.sort();
    v
}

/// Settings outside the generated file.
fn side_file_blockers(plan: Option<&Plan>, lan_ip: Ipv4Addr) -> Vec<String> {
    let mut why = Vec::new();
    let file = |p: &str| effective_lines(Path::new(&crate::paths::p(p)));
    if !file("/etc/dnsmasq.conf").is_empty() {
        why.push("own settings in /etc/dnsmasq.conf".to_string());
    }
    if !file("/etc/ethers").is_empty() {
        why.push("devices listed in /etc/ethers".to_string());
    }
    for f in dir_files("/tmp/dnsmasq.d") {
        if !super::IPPT_DNSMASQ_CONF_PATH.ends_with(&*f.file_name().unwrap_or_default().to_string_lossy())
            && !effective_lines(&f).is_empty()
        {
            why.push(format!("extra settings in {}", f.file_name().unwrap_or_default().to_string_lossy()));
        }
    }
    // Names it answers for that are not just the gateway or reserved devices.
    let known = |ip: &str| ip.parse() == Ok(lan_ip) || plan.is_none_or(|p| p.reservations.iter().any(|r| r.ip == ip));
    let local = |ip: &str| ip.parse::<IpAddr>().map_or(true, |a| a.is_loopback() || a.is_multicast() || a.is_unspecified());
    let mut names = file("/etc/hosts");
    for f in dir_files("/tmp/hosts") {
        if f.file_name().is_some_and(|n| n.to_string_lossy().starts_with("dhcp.")) {
            names.extend(effective_lines(&f));
        }
    }
    for l in names {
        let mut t = l.split_whitespace();
        if let (Some(ip), Some(name)) = (t.next(), t.next())
            && !local(ip)
            && !known(ip)
        {
            why.push(format!("local DNS name {name}"));
        }
    }
    if file("/etc/resolv.conf").iter().any(|l| {
        l.strip_prefix("nameserver")
            .is_some_and(|s| s.trim().parse::<IpAddr>().is_ok_and(|a| a.is_loopback()))
    }) {
        why.push("the gateway itself uses it for DNS".into());
    }
    let uci = fs::read_to_string(crate::paths::p("/etc/config/dhcp")).unwrap_or_default();
    for b in crate::legacy_uci_import::parse_uci_file(&uci) {
        if b.stype == "dnsmasq"
            && let Some(s) = b.opts.get("dhcpscript")
            && !VENDOR_SCRIPTS.contains(&s.as_str())
        {
            why.push(format!("own DHCP script {s}"));
        }
    }
    why
}

/// Leases `dnsmasq` gave out: `<expiry> <mac> <ip> <name> <client id>`. The
/// modem's clock is wrong until it has a network, so an expiry in the past
/// still means the device has the address.
pub(super) fn parse_lease_file(text: &str, now: u64, lease_secs: u32) -> Vec<DhcpLease> {
    text.lines()
        .filter_map(|l| {
            let mut t = l.split_whitespace();
            let (exp, mac, ip, name) = (t.next()?.parse::<u64>().ok()?, t.next()?, t.next()?, t.next()?);
            if !is_mac(mac) || ip.parse::<Ipv4Addr>().is_err() {
                return None;
            }
            let latest = now.saturating_add(u64::from(lease_secs));
            Some(DhcpLease {
                mac: mac.to_ascii_lowercase(),
                ip: ip.to_string(),
                hostname: if name == "*" { String::new() } else { dhcp_lan::clean_hostname(name) },
                expires_at: exp.clamp(now.saturating_add(600).min(latest), latest),
                ippt: false,
            })
        })
        .collect()
}

pub(super) fn apply_plan(cfg: &NetworkConfig, plan: &Plan) -> NetworkConfig {
    let mut out = cfg.clone();
    out.dhcp.enabled = true;
    out.dhcp.keep_dnsmasq = false;
    out.dhcp.start_ip = plan.start.to_string();
    out.dhcp.end_ip = plan.end.to_string();
    out.dhcp.lease_secs = plan.lease_secs;
    if !plan.domain.is_empty() {
        out.dhcp.domain.clone_from(&plan.domain);
    }
    if !plan.dns.is_empty() && plan.dns != out.dns_servers {
        out.dhcp.dns_servers.clone_from(&plan.dns);
    }
    // What dnsmasq does today wins over an earlier import of the same device.
    for r in &plan.reservations {
        match out.dhcp.reservations.iter_mut().find(|o| o.mac.eq_ignore_ascii_case(&r.mac)) {
            Some(o) => {
                o.ip.clone_from(&r.ip);
                if !r.hostname.is_empty() {
                    o.hostname.clone_from(&r.hostname);
                }
            }
            None => out.dhcp.reservations.push(r.clone()),
        }
    }
    out
}

/// Take LAN DHCP over from a running `dnsmasq` if we can do the same job.
/// Only settings are written here; the DHCP task then stops `dnsmasq`.
pub(super) fn try_take_over(cfg: &NetworkConfig) -> bool {
    let Ok(lan_ip) = cfg.lan_ip.trim().parse::<Ipv4Addr>() else { return false };
    if !is_installed() || !starts_at_boot() {
        set_blockers(Vec::new());
        return false;
    }
    let conf = generated_conf();
    if conf.is_empty() {
        return false; // Not started yet.
    }
    let plan = plan_from_conf(&conf, lan_ip, &cfg.lan_iface);
    let mut why = side_file_blockers(plan.as_ref().ok(), lan_ip);
    let plan = match plan {
        Ok(p) => Some(p),
        Err(w) => {
            why.splice(0..0, w);
            None
        }
    };
    let next = plan.as_ref().map(|p| apply_plan(cfg, p));
    if let Some(n) = &next
        && let Err(e) = dhcp_lan::validate_network_config(n)
    {
        why.push(e);
    }
    let (true, Some(next)) = (why.is_empty(), next) else {
        set_blockers(why);
        return false;
    };
    set_blockers(Vec::new());
    if let Err(e) = dhcp_lan::save_network_config(&next) {
        eprintln!("cellcored: dhcp: could not save the settings taken over from dnsmasq: {e}");
        return false;
    }
    eprintln!(
        "cellcored: dhcp: taking LAN DHCP over from dnsmasq ({}-{}, {} reservations)",
        next.dhcp.start_ip,
        next.dhcp.end_ip,
        next.dhcp.reservations.len()
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAN: Ipv4Addr = Ipv4Addr::new(192, 168, 224, 1);
    /// Generated by the RM551E-GL vendor firmware.
    const CONF: &str = "# auto-generated\nconf-file=/etc/dnsmasq.conf\ndhcp-authoritative\ndomain-needed\nlocalise-queries\nread-ethers\nenable-ubus=dnsmasq\nexpand-hosts\nbind-dynamic\nlocal-service\nedns-packet-max=1232\ndomain=lan\nlocal=/lan/\ninterface=br-lan\nexcept-interface=lo\naddn-hosts=/tmp/hosts\ndhcp-leasefile=/tmp/data/dhcp.leases.lan\ndhcp-script=/usr/lib/dnsmasq/dhcp-script.sh\nscript-arp\nresolv-file=/tmp/resolv.conf.d/resolv.conf.lan.auto\nstop-dns-rebind\nrebind-localhost-ok\ndhcp-broadcast=tag:needs-broadcast\nconf-dir=/tmp/dnsmasq.d\nuser=dnsmasq\ngroup=dnsmasq\ndhcp-host=02:AA:BB:CC:DD:01,192.168.224.2,gateway0\ndhcp-ignore-names=tag:dhcp_bogus_hostname\nconf-file=/usr/share/dnsmasq/dhcpbogushostname.conf\nbogus-priv\nconf-file=/usr/share/dnsmasq/rfc6761.conf\ndhcp-range=set:lan,192.168.224.2,192.168.224.3,255.255.252.0,12h\n";

    fn lan_cfg() -> NetworkConfig {
        NetworkConfig { lan_ip: LAN.to_string(), lan_prefix: 22, ..Default::default() }
    }

    #[test]
    fn the_vendor_configuration_is_understood() {
        let p = plan_from_conf(CONF, LAN, "br-lan").unwrap();
        assert_eq!((p.start, p.end, p.lease_secs), (Ipv4Addr::new(192, 168, 224, 2), Ipv4Addr::new(192, 168, 224, 3), 43_200));
        assert_eq!((p.domain.as_str(), p.dns.len()), ("lan", 0));
        assert_eq!((p.reservations[0].mac.as_str(), p.reservations[0].hostname.as_str()), ("02:aa:bb:cc:dd:01", "gateway0"));
        let with_dns = plan_from_conf(&format!("{CONF}server=10.53.53.53\nserver=10.53.53.54\n"), LAN, "br-lan").unwrap();
        assert_eq!(with_dns.dns, ["10.53.53.53", "10.53.53.54"]);
        // What the devices are told beats where dnsmasq forwards to.
        let offered = plan_from_conf(&format!("{CONF}server=10.53.53.53\ndhcp-option=lan,6,9.9.9.9\ndhcp-option=lan,3,{LAN}\n"), LAN, "br-lan").unwrap();
        assert_eq!(offered.dns, ["9.9.9.9"]);
    }

    #[test]
    fn anything_we_cannot_do_keeps_dnsmasq() {
        for (line, part) in [
            ("address=/nas.lan/192.168.224.9", "address=/nas.lan"),
            ("cname=a.lan,b.lan", "cname="),
            ("server=/corp.example/10.0.0.1", "DNS forwarding rule"),
            ("dhcp-option=lan,66,192.168.224.9", "custom DHCP option"),
            ("dhcp-option=lan,3,192.168.224.9", "custom DHCP option"),
            ("dhcp-option=tag:kids,6,192.168.224.9", "custom DHCP option"),
            ("dhcp-boot=pxe.0", "dhcp-boot"),
            ("enable-tftp", "enable-tftp"),
            ("interface=br-guest", "interface=br-guest"),
            ("dhcp-range=set:guest,10.1.0.10,10.1.0.20,255.255.255.0,1h", "more than one network"),
            ("dhcp-range=::,constructor:br-lan,static", "address range"),
            ("dhcp-host=02:aa:bb:cc:dd:02,ignore,1h", "special device rule"),
            ("dhcp-host=02:aa:bb:cc:dd:02,192.168.224.9,x,1h", "special device rule"),
        ] {
            let why = plan_from_conf(&format!("{CONF}{line}\n"), LAN, "br-lan").unwrap_err();
            assert!(why.iter().any(|w| w.contains(part)), "{line}: {why:?}");
        }
        assert!(plan_from_conf("domain=lan\n", LAN, "br-lan").unwrap_err()[0].contains("does not hand out"));
    }

    #[test]
    fn leases_survive_a_clock_that_was_wrong() {
        let now = 1_797_961_644;
        let got = parse_lease_file(
            "1797062963 02:AA:BB:CC:DD:01 192.168.228.2 sc01 *\n9999999999 02:aa:bb:cc:dd:02 192.168.228.9 * *\nduid 00:01\n",
            now,
            43_200,
        );
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].mac.as_str(), got[0].expires_at), ("02:aa:bb:cc:dd:01", now + 600));
        assert_eq!((got[1].hostname.as_str(), got[1].expires_at), ("", now + 43_200));
    }

    fn sandbox(tag: &str) -> (crate::paths::TestSandbox, std::path::PathBuf) {
        let sbx = crate::paths::TestSandbox::new(tag);
        let log = sbx.root.join("calls.log");
        sbx.write_exec(
            DNSMASQ_INIT,
            &format!(
                "#!/bin/sh\necho $1 >> {log}\n[ $1 = disable ] && rm -f {rc}\n[ $1 = enable ] && : > {rc}\n[ $1 = running ] && [ ! -e {rc} ] && exit 1\nexit 0\n",
                log = log.display(),
                rc = sbx.root.join("etc/rc.d/S19dnsmasq").display()
            ),
        );
        sbx.write("/etc/rc.d/S19dnsmasq", "");
        sbx.write("/var/etc/dnsmasq.conf.lan_dns", CONF);
        sbx.write("/etc/hosts", "127.0.0.1 localhost OpenWrt\n\n::1 localhost\nff02::1 ip6-allnodes\n");
        sbx.write("/tmp/hosts/dhcp.lan_dns", "# auto-generated\n192.168.224.2 gateway0.lan\n192.168.224.1 mgateway1\n");
        (sbx, log)
    }

    #[test]
    fn a_take_over_writes_our_settings_and_blockers_prevent_it() {
        let (sbx, _) = sandbox("dp_dnsmasq_plan");
        let cfg = lan_cfg();
        for (file, text, part) in [
            ("/etc/dnsmasq.conf", "address=/x/1.2.3.4\n", "/etc/dnsmasq.conf"),
            ("/etc/ethers", "02:aa:bb:cc:dd:09 192.168.224.3\n", "/etc/ethers"),
            ("/tmp/dnsmasq.d/ads.conf", "address=/ads/0.0.0.0\n", "ads.conf"),
            ("/tmp/hosts/dhcp.lan_dns", "192.168.224.9 nas.lan nas\n", "nas.lan"),
            ("/etc/resolv.conf", "nameserver 127.0.0.1\n", "itself"),
            ("/etc/config/dhcp", "config dnsmasq\n\toption dhcpscript '/root/x.sh'\n", "/root/x.sh"),
        ] {
            let before = fs::read_to_string(sbx.root.join(file.trim_start_matches('/'))).unwrap_or_default();
            sbx.write(file, text);
            assert!(!try_take_over(&cfg), "{file}");
            assert!(blockers().iter().any(|b| b.contains(part)), "{file}: {:?}", blockers());
            sbx.write(file, &before);
        }
        assert!(!sbx.root.join("etc/cellcore/network.json").exists());
        assert!(try_take_over(&cfg), "{:?}", blockers());
        assert!(blockers().is_empty());
        let saved = dhcp_lan::load_network_config();
        assert!(saved.dhcp.enabled);
        assert_eq!((saved.dhcp.start_ip.as_str(), saved.dhcp.end_ip.as_str()), ("192.168.224.2", "192.168.224.3"));
        assert_eq!(saved.dhcp.reservations.len(), 1);
        assert!(current_leases(1_000, 43_200).is_empty());
        sbx.write("/tmp/data/dhcp.leases.lan", "5000 02:aa:bb:cc:dd:01 192.168.224.2 gateway0 *\n");
        assert_eq!(current_leases(1_000, 43_200)[0].expires_at, 5_000);
    }

    #[tokio::test]
    async fn dnsmasq_is_stopped_once_and_given_back() {
        let (sbx, log) = sandbox("dp_dnsmasq_swap");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                assert!(!restore_system_dnsmasq().await, "never switched off by us");
                assert!(stop_system_dnsmasq().await && is_replaced());
                assert!(!stop_system_dnsmasq().await, "already off");
                assert!(restore_system_dnsmasq().await && !is_replaced());
                assert_eq!(fs::read_to_string(&log).unwrap(), "running\ndisable\nstop\nrunning\nenable\nstart\n");
            })
            .await;
    }
}
