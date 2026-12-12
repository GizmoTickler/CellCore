use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    time::Duration,
};

use crate::{
    admin::exec::{ExecOpts, KIB, run},
    qmi::wds::WdsRuntimeSettings,
    state::atomic_write_tmpfs,
};

use super::*;

pub(super) const IPPT_DNSMASQ_CONF_PATH: &str = "/tmp/dnsmasq.d/99-cellcore-ippt.conf";


pub(crate) fn mask_ipv6_prefix(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let len = prefix_len.min(128);
    let bits = u128::from(addr);
    let mask = if len == 0 {
        0u128
    } else {
        u128::MAX << (128 - u32::from(len))
    };
    Ipv6Addr::from(bits & mask)
}

/// Construct a standards-compliant RFC 4861 / RFC 9096 ICMPv6 Router Advertisement
/// deprecating an old IPv6 prefix (`preferred_lifetime = 0`, `valid_lifetime = 300 s`,
/// `L=1, A=1`, router lifetime `1800 s`). Checksum bytes are zeroed so the Linux kernel
/// fills the ICMPv6 checksum on `AF_INET6`/`SOCK_RAW`/`IPPROTO_ICMPV6`.
pub(crate) fn build_rfc9096_deprecate_ra(old_prefix: Ipv6Addr, prefix_len: u8) -> Vec<u8> {
    let plen = prefix_len.min(128);
    let masked = mask_ipv6_prefix(old_prefix, plen);
    let mut pkt = Vec::with_capacity(48);
    // ICMPv6 Router Advertisement header (16 bytes)
    pkt.push(134); // Type = 134 (Router Advertisement)
    pkt.push(0); // Code = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Checksum (computed by kernel)
    pkt.push(64); // Cur Hop Limit
    pkt.push(0); // Flags (M=0, O=0)
    pkt.extend_from_slice(&1800u16.to_be_bytes()); // Router Lifetime = 1800 s
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reachable Time
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Retrans Timer
    // Prefix Information Option (PIO, 32 bytes, Type=3, Length=4 -> 32 bytes)
    pkt.push(3); // Type = 3 (Prefix Information)
    pkt.push(4); // Length = 4 (in 8-octet units = 32 bytes)
    pkt.push(plen); // Prefix Length
    pkt.push(0xC0); // Flags: L=1 (0x80) | A=1 (0x40)
    pkt.extend_from_slice(&300u32.to_be_bytes()); // Valid Lifetime = 300 s
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Preferred Lifetime = 0 s (deprecated)
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reserved2
    pkt.extend_from_slice(&masked.octets()); // Prefix (16 bytes)
    pkt
}

pub(super) async fn send_rfc9096_deprecate_ra_on_lan(old_prefix: Ipv6Addr) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let ifindex = unsafe { libc::if_nametoindex(c"br-lan".as_ptr()) };
        if ifindex == 0 {
            return Err("br-lan interface not found".to_string());
        }
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_INET6,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::IPPROTO_ICMPV6,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "ICMPv6 raw socket failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let hops: libc::c_int = 255;
        let rc_hops = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_HOPS,
                (&hops as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc_hops < 0 {
            return Err(format!(
                "IPV6_MULTICAST_HOPS failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mif: libc::c_uint = ifindex;
        let rc_if = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_IF,
                (&mif as *const libc::c_uint).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
        if rc_if < 0 {
            return Err(format!(
                "IPV6_MULTICAST_IF(br-lan) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut dst: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        dst.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        dst.sin6_addr.s6_addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).octets();
        dst.sin6_scope_id = ifindex;
        let ra = build_rfc9096_deprecate_ra(old_prefix, 64);
        for i in 0..2 {
            let sent = unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    ra.as_ptr().cast::<libc::c_void>(),
                    ra.len(),
                    0,
                    (&dst as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                return Err(format!(
                    "sendto(ff02::1) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if i == 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("RFC 9096 RA task panicked: {e}"))?
}


pub(crate) fn ipv6_upper64_prefix(addr: &str) -> Option<String> {
    let v6: Ipv6Addr = addr.trim().parse().ok()?;
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || v6.is_unicast_link_local() {
        return None;
    }
    let s = v6.segments();
    Some(format!("{:04x}:{:04x}:{:04x}:{:04x}", s[0], s[1], s[2], s[3]))
}

/// Stable identity for an IPv6 cellular bearer.
/// Qualcomm QMI `WDS_GET_RUNTIME_SETTINGS` can return a freshly randomized lower-64
/// privacy IID on every poll while the assigned `/64` prefix is unchanged; comparing
/// `(upper64_prefix, prefix_len)` avoids 15-second address/route/NAT teardown churn.
pub(crate) fn ipv6_bearer_key(rt: &WdsRuntimeSettings) -> Option<(String, u8)> {
    let addr = rt.ipv6_addr.as_deref()?;
    let plen = rt.ipv6_prefix_len.unwrap_or(64);
    let key = ipv6_upper64_prefix(addr).unwrap_or_else(|| addr.trim().to_string());
    Some((key, plen))
}

pub(crate) fn ipv6_bearer_changed(
    v6_rt: Option<&WdsRuntimeSettings>,
    last_v6_key: Option<&(String, u8)>,
) -> bool {
    v6_rt.and_then(ipv6_bearer_key).as_ref() != last_v6_key
}


pub(crate) fn collect_runtime_dns(
    v4: Option<&WdsRuntimeSettings>,
    v6: Option<&WdsRuntimeSettings>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_if_ip = |opt: Option<&String>| {
        if let Some(raw) = opt
            && let Ok(ip) = raw.trim().parse::<IpAddr>()
        {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    };
    if let Some(r4) = v4 {
        push_if_ip(r4.ipv4_dns1.as_ref());
        push_if_ip(r4.ipv4_dns2.as_ref());
    }
    if let Some(r6) = v6 {
        push_if_ip(r6.ipv6_dns1.as_ref());
        push_if_ip(r6.ipv6_dns2.as_ref());
    }
    out
}

pub(super) const RESOLV_PATHS: [&str; 2] = [
    "/tmp/resolv.conf.d/resolv.conf.auto",
    "/tmp/resolv.conf.d/resolv.conf.lan.auto",
];

pub(crate) type SavedResolvSnapshot = Vec<(String, Option<Vec<u8>>)>;

pub(super) async fn reload_dnsmasq_if_present() {
    let init = "/etc/init.d/dnsmasq";
    if Path::new(&crate::paths::p(init)).exists() {
        let _ = run(init, &["reload"], ExecOpts::new(15, 16 * KIB)).await;
    }
}

/// Reload `odhcpd` when present so LAN SLAAC/DHCPv6 immediately advertises a newly
/// attached or rotated `Native` IPv6 prefix (including on initial attach).
pub(crate) async fn reload_odhcpd_if_present() -> bool {
    let odhcpd = "/etc/init.d/odhcpd";
    if !Path::new(&crate::paths::p(odhcpd)).exists() {
        return false;
    }
    run(odhcpd, &["reload"], ExecOpts::new(5, 16 * KIB))
        .await
        .is_ok_and(|out| out.ok())
}

pub(crate) async fn apply_native_dns(
    saved_resolv: &mut Option<SavedResolvSnapshot>,
    dns: &[String],
) -> Result<bool, String> {
    if dns.is_empty() {
        return Ok(false);
    }
    let need_snap = saved_resolv.is_none();
    let mut body = String::from("# Managed by cellcored native dataplane\n");
    for s in dns {
        body.push_str("nameserver ");
        body.push_str(s);
        body.push('\n');
    }
    let snap_out = crate::paths::spawn_blocking(move || -> Result<Option<SavedResolvSnapshot>, String> {
        let snap = if need_snap {
            let mut s = Vec::with_capacity(RESOLV_PATHS.len());
            for &rel in &RESOLV_PATHS {
                s.push((rel.to_string(), fs::read(crate::paths::p(rel)).ok()));
            }
            Some(s)
        } else {
            None
        };
        for &rel in &RESOLV_PATHS {
            atomic_write_tmpfs(Path::new(&crate::paths::p(rel)), body.as_bytes(), 0o644)?;
        }
        Ok(snap)
    })
    .await
    .map_err(|e| format!("apply_native_dns task panicked: {e}"))??;
    if let Some(snap) = snap_out {
        *saved_resolv = Some(snap);
    }
    reload_dnsmasq_if_present().await;
    Ok(true)
}

pub(crate) async fn restore_native_dns(
    saved_resolv: &mut Option<SavedResolvSnapshot>,
) -> Result<(), String> {
    let Some(entries) = saved_resolv.take() else {
        return Ok(());
    };
    crate::paths::spawn_blocking(move || -> Result<(), String> {
        for (rel, orig) in entries {
            let real = crate::paths::p(&rel);
            match orig {
                Some(bytes) => atomic_write_tmpfs(Path::new(&real), &bytes, 0o644)?,
                None => {
                    let _ = fs::remove_file(&real);
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("restore_native_dns task panicked: {e}"))??;
    reload_dnsmasq_if_present().await;
    Ok(())
}

pub(crate) fn build_ippt_dnsmasq_conf(
    mac: &str,
    ip: Ipv4Addr,
    gw: Option<Ipv4Addr>,
) -> Result<String, String> {
    let norm_mac = validate_unicast_mac(mac)?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return Err(format!("invalid IPPT lease IPv4 address {ip}"));
    }
    let mut out = format!(
        "# Managed by cellcored native dataplane IPPT\n\
         dhcp-host={norm_mac},set:cellcore_ippt,{ip},120s\n\
         dhcp-option=tag:cellcore_ippt,option:netmask,255.255.255.255\n"
    );
    if let Some(gw_ip) = gw
        && !gw_ip.is_unspecified()
        && !gw_ip.is_loopback()
        && !gw_ip.is_multicast()
        && gw_ip != ip
    {
        out.push_str(&format!(
            "dhcp-option=tag:cellcore_ippt,option:router,{gw_ip}\n"
        ));
    }
    Ok(out)
}

pub(crate) async fn write_ippt_dnsmasq_conf(
    mac: &str,
    ip: Ipv4Addr,
    gw: Option<Ipv4Addr>,
) -> Result<(), String> {
    let body = build_ippt_dnsmasq_conf(mac, ip, gw)?;
    crate::paths::spawn_blocking(move || {
        atomic_write_tmpfs(Path::new(&crate::paths::p(IPPT_DNSMASQ_CONF_PATH)), body.as_bytes(), 0o644)
    })
    .await
    .map_err(|e| format!("write_ippt_dnsmasq_conf task panicked: {e}"))??;
    reload_dnsmasq_if_present().await;
    Ok(())
}

pub(crate) async fn remove_ippt_dnsmasq_conf() -> Result<bool, String> {
    let real = crate::paths::p(IPPT_DNSMASQ_CONF_PATH);
    if !Path::new(&real).exists() {
        return Ok(false);
    }
    fs::remove_file(&real).map_err(|e| format!("remove {IPPT_DNSMASQ_CONF_PATH}: {e}"))?;
    reload_dnsmasq_if_present().await;
    Ok(true)
}


/// Resolve dual-stack cellular link MTU using `.min()` across valid reported `mtu4` / `mtu6`
/// (`1280..=1500`), defaulting to `1500` only when neither family reports a valid MTU.
pub(crate) fn resolve_dual_stack_link_mtu(mtu4: Option<u32>, mtu6: Option<u32>) -> u32 {
    [mtu4, mtu6]
        .into_iter()
        .flatten()
        .filter(|m| (1280..=1500).contains(m))
        .min()
        .unwrap_or(1500)
}

// ── RFC 7278 IPv6 `/64` LAN Prefix Sharing (Pure-Rust RA + Proxy NDP) ────────

/// All-nodes link-local multicast address (`ff02::1`) for Router Advertisements.
pub const IPV6_ALL_NODES_MULTICAST: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// Configuration for an RFC 4861 / RFC 7278 / RFC 8106 ICMPv6 Router Advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct Rfc7278RaConfig {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub router_lifetime_secs: u16,
    pub valid_lifetime_secs: u32,
    pub preferred_lifetime_secs: u32,
    pub rdnss: Vec<Ipv6Addr>,
    pub rdnss_lifetime_secs: u32,
    pub mtu: Option<u32>,
}

impl Rfc7278RaConfig {
    #[allow(dead_code)]
    pub fn for_prefix64(prefix: Ipv6Addr, rdnss: Vec<Ipv6Addr>, mtu: Option<u32>) -> Self {
        Self {
            prefix: mask_ipv6_prefix(prefix, 64),
            prefix_len: 64,
            router_lifetime_secs: 1800,
            valid_lifetime_secs: 3600,
            preferred_lifetime_secs: 1800,
            rdnss,
            rdnss_lifetime_secs: 1800,
            mtu,
        }
    }
}

/// Compute RFC 4443 / RFC 8200 ICMPv6 checksum over IPv6 pseudo-header + ICMPv6 payload
/// (with checksum field at bytes `2..4` treated as zero).
#[allow(dead_code)]
pub fn compute_icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmpv6: &[u8]) -> u16 {
    let mut sum = 0u32;
    let add_slice = |s: &mut u32, data: &[u8]| {
        let (chunks, rem) = data.as_chunks::<2>();
        for c in chunks {
            *s += u32::from(u16::from_be_bytes(*c));
        }
        if let Some(&b) = rem.first() {
            *s += u32::from(u16::from_be_bytes([b, 0]));
        }
    };
    add_slice(&mut sum, &src.octets());
    add_slice(&mut sum, &dst.octets());
    let len = icmpv6.len() as u32;
    sum += (len >> 16) + (len & 0xFFFF);
    sum += 58u32; // IPPROTO_ICMPV6

    // Sum ICMPv6 bytes while zeroing the checksum slot (bytes 2..4).
    let mut idx = 0usize;
    while idx < icmpv6.len() {
        let hi = if idx == 2 || idx == 3 { 0 } else { icmpv6[idx] };
        let lo = if idx + 1 >= icmpv6.len() || idx + 1 == 2 || idx + 1 == 3 {
            0
        } else {
            icmpv6[idx + 1]
        };
        sum += u32::from(u16::from_be_bytes([hi, lo]));
        idx += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an RFC 7278 / RFC 4861 / RFC 8106 ICMPv6 Router Advertisement packet:
/// - Type `134`, Code `0`, Cur Hop Limit `64`, Flags `M=0, O=1` (`0x40`)
/// - Prefix Information Option (Type `3`, `/64`, `L=1, A=1` = `0xC0`)
/// - Optional MTU Option (Type `5`)
/// - Optional RDNSS Option (Type `25`, up to 4 IPv6 recursive DNS servers)
///
/// Checksum bytes `2..4` are zeroed so the Linux kernel fills the ICMPv6 checksum on
/// `AF_INET6` / `SOCK_RAW` / `IPPROTO_ICMPV6`.
#[allow(dead_code)]
pub fn build_rfc7278_ra(cfg: &Rfc7278RaConfig) -> Vec<u8> {
    let plen = cfg.prefix_len.min(128);
    let masked = mask_ipv6_prefix(cfg.prefix, plen);
    let rdnss_capped: &[Ipv6Addr] = &cfg.rdnss[..cfg.rdnss.len().min(4)];

    let mut pkt = Vec::with_capacity(48 + 8 + 8 + rdnss_capped.len() * 16);
    // 1. ICMPv6 RA header (16 bytes)
    pkt.push(134); // Type = Router Advertisement
    pkt.push(0); // Code = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Checksum (kernel-filled)
    pkt.push(64); // Cur Hop Limit
    pkt.push(0x40); // Flags: M=0 (0x80 off), O=1 (0x40 on)
    pkt.extend_from_slice(&cfg.router_lifetime_secs.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reachable Time
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Retrans Timer

    // 2. Prefix Information Option (Type 3, Length 4 = 32 bytes)
    pkt.push(3);
    pkt.push(4);
    pkt.push(plen);
    pkt.push(0xC0); // L=1 (0x80) | A=1 (0x40)
    pkt.extend_from_slice(&cfg.valid_lifetime_secs.to_be_bytes());
    pkt.extend_from_slice(&cfg.preferred_lifetime_secs.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reserved2
    pkt.extend_from_slice(&masked.octets());

    // 3. Optional MTU Option (Type 5, Length 1 = 8 bytes)
    if let Some(mtu) = cfg.mtu.filter(|m| (1280..=9216).contains(m)) {
        pkt.push(5);
        pkt.push(1);
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&mtu.to_be_bytes());
    }

    // 4. Optional RDNSS Option (RFC 8106, Type 25, Length = 1 + 2 * N)
    if !rdnss_capped.is_empty() {
        pkt.push(25);
        pkt.push((1 + 2 * rdnss_capped.len()) as u8);
        pkt.extend_from_slice(&0u16.to_be_bytes()); // Reserved
        pkt.extend_from_slice(&cfg.rdnss_lifetime_secs.to_be_bytes());
        for dns in rdnss_capped {
            pkt.extend_from_slice(&dns.octets());
        }
    }
    pkt
}

/// Build an RFC 7278 RA packet with an explicit ICMPv6 checksum filled for `src -> ff02::1`.
#[allow(dead_code)]
pub fn build_rfc7278_ra_with_checksum(src: Ipv6Addr, cfg: &Rfc7278RaConfig) -> Vec<u8> {
    let mut pkt = build_rfc7278_ra(cfg);
    let ck = compute_icmpv6_checksum(src, IPV6_ALL_NODES_MULTICAST, &pkt);
    pkt[2..4].copy_from_slice(&ck.to_be_bytes());
    pkt
}

/// Multicast an RFC 7278 Router Advertisement to `ff02::1` on `lan_iface` (typically `"br-lan"`)
/// via raw `AF_INET6`/`SOCK_RAW`/`IPPROTO_ICMPV6` (zero external binaries).
#[allow(dead_code)]
pub async fn send_rfc7278_ra_on_lan(
    lan_iface: &str,
    cfg: Rfc7278RaConfig,
) -> Result<(), String> {
    netlink::validate_lan_iface(lan_iface)?;
    let iface = lan_iface.to_string();
    tokio::task::spawn_blocking(move || {
        let c_iface = std::ffi::CString::new(iface.as_str())
            .map_err(|_| format!("invalid LAN interface {iface:?}"))?;
        let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if ifindex == 0 {
            return Err(format!("LAN interface {iface} not found"));
        }
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_INET6,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::IPPROTO_ICMPV6,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "ICMPv6 raw socket failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let hops: libc::c_int = 255;
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_HOPS,
                (&hops as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(format!(
                "IPV6_MULTICAST_HOPS failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mif: libc::c_uint = ifindex;
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_IF,
                (&mif as *const libc::c_uint).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(format!(
                "IPV6_MULTICAST_IF({iface}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut dst: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        dst.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        dst.sin6_addr.s6_addr = IPV6_ALL_NODES_MULTICAST.octets();
        dst.sin6_scope_id = ifindex;
        let ra = build_rfc7278_ra(&cfg);
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                ra.as_ptr().cast::<libc::c_void>(),
                ra.len(),
                0,
                (&dst as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(format!(
                "sendto(ff02::1 on {iface}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("RFC 7278 RA task panicked: {e}"))?
}

/// Toggle `net.ipv6.conf.<wan_iface>.proxy_ndp` via procfs (zero external binaries).
#[allow(dead_code)]
pub fn enable_proxy_ndp(wan_iface: &str, enabled: bool) -> Result<(), String> {
    netlink::validate_managed_iface(wan_iface)?;
    let path = crate::paths::p(&format!("/proc/sys/net/ipv6/conf/{wan_iface}/proxy_ndp"));
    fs::write(&path, if enabled { "1\n" } else { "0\n" })
        .map_err(|e| format!("write {path}: {e}"))
}

/// Register a LAN IPv6 client `/128` for RFC 7278 `/64` prefix sharing (zero NAT66):
/// enables `proxy_ndp=1` on WAN, installs an `NTF_PROXY` neighbor on `wan_ifindex`,
/// and adds a `/128` host route via `lan_ifindex` in `TABLE_MAIN`.
#[allow(dead_code)]
pub fn register_lan_ipv6_client(
    wan_iface: &str,
    wan_ifindex: i32,
    lan_ifindex: i32,
    client_addr: Ipv6Addr,
) -> Result<(), String> {
    if client_addr.is_unspecified()
        || client_addr.is_loopback()
        || client_addr.is_multicast()
        || client_addr.is_unicast_link_local()
    {
        return Err(format!("refusing non-global IPv6 client address {client_addr}"));
    }
    enable_proxy_ndp(wan_iface, true)?;
    netlink::add_proxy_ndp_neigh(wan_ifindex, client_addr)?;
    netlink::replace_static_route_v6(
        client_addr,
        128,
        None,
        Some(lan_ifindex),
        netlink::TABLE_MAIN,
        Some(256),
    )
}

/// Remove a previously registered LAN IPv6 client `/128` from WAN proxy NDP and LAN routing.
#[allow(dead_code)]
pub fn unregister_lan_ipv6_client(
    wan_ifindex: i32,
    lan_ifindex: i32,
    client_addr: Ipv6Addr,
) -> Result<(), String> {
    let _ = netlink::del_proxy_ndp_neigh(wan_ifindex, client_addr);
    netlink::del_static_route_v6(
        client_addr,
        128,
        None,
        Some(lan_ifindex),
        netlink::TABLE_MAIN,
        Some(256),
    )
}

#[cfg(test)]
mod rfc7278_tests {
    use super::*;

    #[test]
    fn encodes_rfc7278_ra_with_flags_pio_mtu_rdnss_and_valid_checksum() {
        let pfx: Ipv6Addr = "2607:fb90:1234:5678::dead".parse().unwrap();
        let dns1: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let dns2: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        let cfg = Rfc7278RaConfig::for_prefix64(pfx, vec![dns1, dns2], Some(1428));
        let ra = build_rfc7278_ra(&cfg);

        // Header (16) + PIO (32) + MTU (8) + RDNSS (8 + 2*16 = 40) = 96 bytes
        assert_eq!(ra.len(), 96);
        assert_eq!(ra[0], 134); // Type 134 (RA)
        assert_eq!(ra[1], 0); // Code 0
        assert_eq!(&ra[2..4], &[0, 0]); // Zeroed for kernel fill
        assert_eq!(ra[4], 64); // Cur Hop Limit
        assert_eq!(ra[5], 0x40); // M=0, O=1
        assert_eq!(u16::from_be_bytes([ra[6], ra[7]]), 1800);

        // PIO at offset 16 (32 bytes)
        assert_eq!(ra[16], 3); // Type 3 (PIO)
        assert_eq!(ra[17], 4); // Length 4 * 8 = 32
        assert_eq!(ra[18], 64); // /64
        assert_eq!(ra[19], 0xC0); // L=1 | A=1
        assert_eq!(u32::from_be_bytes(ra[20..24].try_into().unwrap()), 3600);
        assert_eq!(u32::from_be_bytes(ra[24..28].try_into().unwrap()), 1800);
        let wire_pfx = Ipv6Addr::from(<[u8; 16]>::try_from(&ra[32..48]).unwrap());
        assert_eq!(wire_pfx, "2607:fb90:1234:5678::".parse::<Ipv6Addr>().unwrap());

        // MTU at offset 48 (8 bytes)
        assert_eq!(ra[48], 5);
        assert_eq!(ra[49], 1);
        assert_eq!(u32::from_be_bytes(ra[52..56].try_into().unwrap()), 1428);

        // RDNSS at offset 56 (40 bytes)
        assert_eq!(ra[56], 25); // Type 25 (RDNSS)
        assert_eq!(ra[57], 5); // Length = 1 + 2*2 = 5 (* 8 = 40 bytes)
        assert_eq!(u32::from_be_bytes(ra[60..64].try_into().unwrap()), 1800);
        assert_eq!(&ra[64..80], &dns1.octets());
        assert_eq!(&ra[80..96], &dns2.octets());

        // Verify ICMPv6 checksum calculation
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let with_ck = build_rfc7278_ra_with_checksum(src, &cfg);
        assert_ne!(&with_ck[2..4], &[0, 0]);
        // Recomputing over packet including checksum must yield 0xFFFF complement -> sum fold == 0xFFFF.
        let mut sum = 0u32;
        for slice in [src.octets().as_slice(), IPV6_ALL_NODES_MULTICAST.octets().as_slice(), with_ck.as_slice()] {
            for c in slice.as_chunks::<2>().0 {
                sum += u32::from(u16::from_be_bytes(*c));
            }
        }
        sum += with_ck.len() as u32 + 58;
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        assert_eq!(sum as u16, 0xFFFF, "ICMPv6 RA checksum failed verification");
    }

    #[test]
    fn enable_proxy_ndp_writes_procfs_and_guards_ifaces() {
        let sbx = crate::paths::TestSandbox::new("ipv6-proxy-ndp");
        sbx.write("/proc/sys/net/ipv6/conf/rmnet_data0/proxy_ndp", "0\n");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert!(enable_proxy_ndp("eth0", true).is_err());
            enable_proxy_ndp("rmnet_data0", true).unwrap();
            assert_eq!(
                fs::read_to_string(crate::paths::p("/proc/sys/net/ipv6/conf/rmnet_data0/proxy_ndp"))
                    .unwrap()
                    .trim(),
                "1"
            );
            enable_proxy_ndp("rmnet_data0", false).unwrap();
            assert_eq!(
                fs::read_to_string(crate::paths::p("/proc/sys/net/ipv6/conf/rmnet_data0/proxy_ndp"))
                    .unwrap()
                    .trim(),
                "0"
            );
        });
    }
}

