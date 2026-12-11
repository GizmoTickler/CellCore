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

