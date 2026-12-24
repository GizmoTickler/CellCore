//! Pure-Rust Linux `AF_NETLINK` (`NETLINK_ROUTE`) link, address, and route
//! management with zero subprocess forks (`ip`/`ifconfig` are never spawned).

use std::{
    io, mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use serde::Serialize;

pub const TABLE_MAIN: u32 = 254;
pub const TABLE_LOCAL: u32 = 255;
pub const TABLE_WARP: u32 = crate::vpn::policy::DEFAULT_TABLE;

const NLMSG_ERR_TYPE: u16 = 2;
const NLMSG_DONE_TYPE: u16 = 3;

const NLM_F_REQUEST_BIT: u16 = 0x0001;
const NLM_F_MULTI_BIT: u16 = 0x0002;
const NLM_F_ACK_BIT: u16 = 0x0004;
const NLM_F_ROOT_BIT: u16 = 0x0100;
const NLM_F_MATCH_BIT: u16 = 0x0200;
const NLM_F_REPLACE_BIT: u16 = 0x0100;
const NLM_F_EXCL_BIT: u16 = 0x0200;
const NLM_F_CREATE_BIT: u16 = 0x0400;
const NLM_F_DUMP_BITS: u16 = NLM_F_REQUEST_BIT | NLM_F_ROOT_BIT | NLM_F_MATCH_BIT;
/// Set by the kernel on dump parts when the table changed while it was being dumped.
const NLM_F_DUMP_INTR_BIT: u16 = 0x0010;
const NLA_F_NESTED_BIT: u16 = 0x8000;

const RTM_NEWLINK_OP: u16 = 16;
const RTM_DELLINK_OP: u16 = 17;
const RTM_GETLINK_OP: u16 = 18;
const RTM_NEWADDR_OP: u16 = 20;
const RTM_DELADDR_OP: u16 = 21;
const RTM_GETADDR_OP: u16 = 22;
const RTM_NEWROUTE_OP: u16 = 24;
const RTM_DELROUTE_OP: u16 = 25;
const RTM_GETROUTE_OP: u16 = 26;
const RTM_NEWNEIGH_OP: u16 = 28;
const RTM_DELNEIGH_OP: u16 = 29;
const RTM_NEWRULE_OP: u16 = 32;
const RTM_DELRULE_OP: u16 = 33;
const RTM_GETRULE_OP: u16 = 34;
const RTM_NEWQDISC_OP: u16 = 36;
const RTM_DELQDISC_OP: u16 = 37;
const RTM_GETQDISC_OP: u16 = 38;

const NDA_DST_ATTR: u16 = 1;
const NDA_LLADDR_ATTR: u16 = 2;
const NUD_REACHABLE_VAL: u16 = 0x02;
const NUD_PERMANENT_VAL: u16 = 0x80;
const NTF_PROXY_VAL: u8 = 0x08;

const IFLA_IFNAME_ATTR: u16 = 3;
const IFLA_MTU_ATTR: u16 = 4;
const IFLA_LINK_ATTR: u16 = 5;
const IFLA_MASTER_ATTR: u16 = 10;
const IFLA_LINKINFO_ATTR: u16 = 18;
const IFLA_NUM_TX_QUEUES_ATTR: u16 = 31;
/// Qualcomm `stmfd` expects multi-TX-queue `rmnet_data*` devices (vendor `rmnet_data15/16`
/// use `numtxqueues 31`). Leaving the kernel default of 1 triggers `rmnet_core: invalid txqueue`
/// netlink retries at ~6 Hz (60 syslog lines/s from `qms` + `LOWI`).
pub const RMNET_DEFAULT_TX_QUEUES: u32 = 31;
const IFLA_INFO_KIND_ATTR: u16 = 1;
const IFLA_INFO_DATA_ATTR: u16 = 2;
const IFLA_RMNET_MUX_ID_ATTR: u16 = 1;
#[cfg_attr(not(test), allow(dead_code))]
const IFLA_RMNET_FLAGS_ATTR: u16 = 2;
const IFLA_VLAN_ID_ATTR: u16 = 1;
const VETH_INFO_PEER_ATTR: u16 = 1;

// Traffic control (qdisc) constants from `<linux/rtnetlink.h>`, `<linux/pkt_sched.h>`, `<linux/gen_stats.h>`.
#[allow(dead_code)]
pub const TC_H_UNSPEC: u32 = 0;
pub const TC_H_ROOT: u32 = 0xFFFF_FFFF;

const TCA_KIND_ATTR: u16 = 1;
const TCA_OPTIONS_ATTR: u16 = 2;
const TCA_STATS_ATTR: u16 = 3;
const TCA_STATS2_ATTR: u16 = 7;

const TCA_STATS_BASIC_ATTR: u16 = 1;
const TCA_STATS_QUEUE_ATTR: u16 = 3;
const TCA_STATS_PKT64_ATTR: u16 = 8;

const TC_LINKLAYER_ETHERNET: u8 = 1;

const TCA_TBF_PARMS_ATTR: u16 = 1;
const TCA_TBF_RATE64_ATTR: u16 = 4;
const TCA_TBF_BURST_ATTR: u16 = 6;

const TCA_FQ_CODEL_TARGET_ATTR: u16 = 1;
const TCA_FQ_CODEL_LIMIT_ATTR: u16 = 2;
const TCA_FQ_CODEL_INTERVAL_ATTR: u16 = 3;
const TCA_FQ_CODEL_ECN_ATTR: u16 = 4;
const TCA_FQ_CODEL_QUANTUM_ATTR: u16 = 6;

const TCA_CAKE_BASE_RATE64_ATTR: u16 = 2;
const TCA_CAKE_DIFFSERV_MODE_ATTR: u16 = 3;
const TCA_CAKE_OVERHEAD_ATTR: u16 = 6;
const TCA_CAKE_RTT_ATTR: u16 = 7;
const TCA_CAKE_NAT_ATTR: u16 = 11;
const CAKE_DIFFSERV_DIFFSERV4: u32 = 1;

// Policy routing rules (`<linux/fib_rules.h>`).
const FR_ACT_TO_TBL_VAL: u8 = 1;
const FRA_SRC_ATTR: u16 = 2;
const FRA_IIFNAME_ATTR: u16 = 3;
const FRA_FWMARK_ATTR: u16 = 10;
const FRA_OIFNAME_ATTR: u16 = 17;
const FRA_PRIORITY_ATTR: u16 = 6;
const FRA_TABLE_ATTR: u16 = 15;

/// Linux `uapi/linux/if_link.h` `RMNET_FLAGS_*` offload/aggregation bits.
#[cfg_attr(not(test), allow(dead_code))]
pub const RMNET_FLAGS_INGRESS_DEAGGREGATION: u32 = 1 << 0;
#[cfg_attr(not(test), allow(dead_code))]
pub const RMNET_FLAGS_INGRESS_MAP_CKSUMV5: u32 = 1 << 4;
#[cfg_attr(not(test), allow(dead_code))]
pub const RMNET_FLAGS_EGRESS_MAP_CKSUMV5: u32 = 1 << 5;
#[cfg_attr(not(test), allow(dead_code))]
pub const RMNET_FLAGS_QMAPV5_DEFAULT: u32 =
    RMNET_FLAGS_INGRESS_DEAGGREGATION | RMNET_FLAGS_INGRESS_MAP_CKSUMV5 | RMNET_FLAGS_EGRESS_MAP_CKSUMV5;

const IFA_ADDRESS_ATTR: u16 = 1;
const IFA_LOCAL_ATTR: u16 = 2;

const RTA_DST_ATTR: u16 = 1;
const RTA_OIF_ATTR: u16 = 4;
const RTA_GATEWAY_ATTR: u16 = 5;
const RTA_PRIORITY_ATTR: u16 = 6;
const RTA_PREFSRC_ATTR: u16 = 7;
const RTA_METRICS_ATTR: u16 = 8;
const RTA_TABLE_ATTR: u16 = 15;

const RTAX_LOCK_ATTR: u16 = 1;
const RTAX_MTU_ATTR: u16 = 2;
const RTAX_LOCK_MTU_BIT: u32 = 1 << 2;

const RTPROT_BOOT_VAL: u8 = 3;
const RTPROT_STATIC_VAL: u8 = 4;
const RT_SCOPE_UNIVERSE_VAL: u8 = 0;
const RT_SCOPE_LINK_VAL: u8 = 253;
const RT_SCOPE_NOWHERE_VAL: u8 = 255;
const RTN_UNICAST_VAL: u8 = 1;
const RTN_LOCAL_VAL: u8 = 2;
const RT_TABLE_COMPAT_VAL: u8 = 252;

const IFF_UP_BIT: u32 = 1 << 0;
const IFF_RUNNING_BIT: u32 = 1 << 6;
const IFF_LOWER_UP_BIT: u32 = 1 << 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetlinkLink {
    pub ifindex: i32,
    pub name: String,
    pub up: bool,
    pub lower_up: bool,
    pub mtu: u32,
    pub kind: Option<String>,
    pub rmnet_mux_id: Option<u16>,
    pub master_index: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetlinkAddr {
    pub ifindex: i32,
    pub family: u8,
    pub address: String,
    pub prefix_len: u8,
    pub scope: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetlinkRoute {
    pub family: u8,
    pub dst: String,
    pub dst_len: u8,
    pub gateway: Option<String>,
    pub oif: Option<i32>,
    pub table: u32,
    pub priority: Option<u32>,
    /// Who added it (`RTPROT_*`) and how far it reaches (`RT_SCOPE_*`).
    pub protocol: u8,
    pub scope: u8,
    pub src: Option<String>,
    pub mtu: Option<u32>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfInfoMsg {
    ifi_family: u8,
    _pad: u8,
    ifi_type: u16,
    ifi_index: i32,
    ifi_flags: u32,
    ifi_change: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfAddrMsg {
    ifa_family: u8,
    ifa_prefixlen: u8,
    ifa_flags: u8,
    ifa_scope: u8,
    ifa_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtMsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtAttrHdr {
    rta_len: u16,
    rta_type: u16,
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Hard safety guard: native data-plane mutations only ever touch `rmnet_data*` or `wwan*`
/// interfaces, NEVER `lo`, `eth0`, `br-lan`, or `rmnet_ipa0`.
pub fn validate_managed_iface(name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 15 {
        return Err(format!("invalid interface name {name:?}"));
    }
    if !n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
        return Err(format!("invalid interface characters in {name:?}"));
    }
    if matches!(n, "lo" | "eth0" | "br-lan" | "rmnet_ipa0") {
        return Err(format!("refusing to mutate protected interface {n}"));
    }
    if !n.starts_with("rmnet_data") && !n.starts_with("wwan") {
        return Err(format!(
            "interface {n} is not a cellular data interface (expected rmnet_data* or wwan*)"
        ));
    }
    Ok(())
}

/// Hard safety guard: never touch local (`255`), unspec (`0`), or WARP routing table (`51820`).
pub fn validate_managed_table(table: u32) -> Result<(), String> {
    if table == 0 || table == TABLE_LOCAL || table == TABLE_WARP {
        return Err(format!("refusing protected routing table {table}"));
    }
    Ok(())
}

/// Allowlist for IPPT passthrough downstream `/32` host routes: `br-lan` or `br-lan<digits>`.
pub fn validate_passthrough_bridge(name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 15 {
        return Err(format!("invalid passthrough bridge {name:?}"));
    }
    if let Some(rest) = n.strip_prefix("br-lan")
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return Ok(());
    }
    Err(format!("refusing passthrough route on non-LAN bridge {n}"))
}

/// Allowlist for LAN management interfaces (`br-lan`, `br-lan<digits>`, `eth0`..`eth2`, `lan*`,
/// and 802.1Q VLAN slice interfaces `<eth0|eth1|eth2|br-lan>.<1..=4094>`).
/// Refuses loopback and cellular interfaces.
pub fn validate_lan_iface(name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 15 {
        return Err(format!("invalid LAN interface {name:?}"));
    }
    if !n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
        return Err(format!("invalid characters in LAN interface {name:?}"));
    }
    if matches!(n, "lo" | "rmnet_ipa0") || is_cellular_iface_name(n) {
        return Err(format!("refusing LAN operation on non-LAN interface {n}"));
    }
    if let Some((base, vid)) = n.split_once('.') {
        if matches!(base, "eth0" | "eth1" | "eth2" | "br-lan")
            && !vid.is_empty()
            && vid.bytes().all(|b| b.is_ascii_digit())
            && vid.parse::<u16>().is_ok_and(|v| (1..=4094).contains(&v))
        {
            return Ok(());
        }
        return Err(format!("unsupported LAN VLAN interface {n}"));
    }
    if matches!(n, "eth0" | "eth1" | "eth2") || n.starts_with("br-lan") || n.starts_with("lan") {
        return Ok(());
    }
    Err(format!("unsupported LAN interface {n}"))
}

pub fn resolve_rmnet_link<'a>(
    links: &'a [NetlinkLink],
    iface: &str,
    mux_id: u8,
) -> Option<&'a NetlinkLink> {
    links
        .iter()
        .find(|l| l.name == iface)
        .or_else(|| {
            (mux_id > 0)
                .then(|| links.iter().find(|l| l.rmnet_mux_id == Some(u16::from(mux_id))))
                .flatten()
        })
}

fn push_attr_bytes(buf: &mut Vec<u8>, rta_type: u16, val: &[u8]) {
    let rta_len = (mem::size_of::<RtAttrHdr>() + val.len()) as u16;
    let hdr = RtAttrHdr { rta_len, rta_type };
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(&hdr as *const RtAttrHdr as *const u8, mem::size_of::<RtAttrHdr>())
    };
    buf.extend_from_slice(hdr_bytes);
    buf.extend_from_slice(val);
    let aligned = align4(buf.len());
    buf.resize(aligned, 0);
}

pub(crate) fn encode_metrics_mtu(mtu: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((mem::size_of::<RtAttrHdr>() + 4) * 2);
    push_attr_bytes(&mut out, RTAX_LOCK_ATTR, &RTAX_LOCK_MTU_BIT.to_ne_bytes());
    push_attr_bytes(&mut out, RTAX_MTU_ATTR, &mtu.to_ne_bytes());
    out
}

pub(crate) struct NlBuilder {
    buf: Vec<u8>,
}

impl NlBuilder {
    pub fn new(nlmsg_type: u16, nlmsg_flags: u16, seq: u32, payload: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(64);
        let hdr = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type,
            nlmsg_flags,
            nlmsg_seq: seq,
            nlmsg_pid: 0,
        };
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts(&hdr as *const NlMsgHdr as *const u8, mem::size_of::<NlMsgHdr>())
        };
        buf.extend_from_slice(hdr_bytes);
        buf.extend_from_slice(payload);
        let aligned = align4(buf.len());
        buf.resize(aligned, 0);
        Self { buf }
    }

    pub fn push_attr(&mut self, rta_type: u16, val: &[u8]) -> &mut Self {
        push_attr_bytes(&mut self.buf, rta_type, val);
        self
    }

    pub fn push_u32(&mut self, rta_type: u16, v: u32) -> &mut Self {
        self.push_attr(rta_type, &v.to_ne_bytes())
    }

    pub fn push_i32(&mut self, rta_type: u16, v: i32) -> &mut Self {
        self.push_attr(rta_type, &v.to_ne_bytes())
    }

    pub fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

fn parse_attrs(mut slice: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let hdr_len = mem::size_of::<RtAttrHdr>();
    while slice.len() >= hdr_len {
        let rta_len = u16::from_ne_bytes([slice[0], slice[1]]) as usize;
        let rta_type = u16::from_ne_bytes([slice[2], slice[3]]) & 0x7FFF;
        if rta_len < hdr_len || rta_len > slice.len() {
            break;
        }
        out.push((rta_type, &slice[hdr_len..rta_len]));
        let step = align4(rta_len);
        if step >= slice.len() {
            break;
        }
        slice = &slice[step..];
    }
    out
}

fn open_netlink_route() -> Result<OwnedFd, String> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(format!("socket(AF_NETLINK): {}", io::Error::last_os_error()));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!("bind(AF_NETLINK): {}", io::Error::last_os_error()));
    }
    Ok(fd)
}

type NlFrames = Vec<(u16, Vec<u8>)>;
type NlErrno = (Option<i32>, String);

fn send_recv_netlink(req: &[u8]) -> Result<NlFrames, String> {
    send_recv_netlink_errno(req).map_err(|(_, msg)| msg)
}

struct NetlinkSocketPool {
    fd: Option<OwnedFd>,
    buf: Vec<u8>,
}

static NL_POOL: Mutex<NetlinkSocketPool> = Mutex::new(NetlinkSocketPool {
    fd: None,
    buf: Vec::new(),
});

const NL_RECV_BUF_LEN: usize = 32768;

fn send_recv_netlink_once(
    raw_fd: libc::c_int,
    buf: &mut [u8],
    req: &[u8],
    interrupted: &mut bool,
) -> Result<NlFrames, (bool /* transport_broken */, NlErrno)> {
    let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            raw_fd,
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        let e = io::Error::last_os_error();
        return Err((true, (e.raw_os_error(), format!("sendto(AF_NETLINK): {e}"))));
    }

    let hdr_len = mem::size_of::<NlMsgHdr>();
    let mut frames = Vec::new();
    *interrupted = false;
    loop {
        let n = unsafe {
            libc::recv(
                raw_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err((true, (e.raw_os_error(), format!("recv(AF_NETLINK): {e}"))));
        }
        if n == 0 {
            break;
        }
        let mut slice = &buf[..n as usize];
        let mut saw_done = false;
        let mut saw_multi = false;
        while slice.len() >= hdr_len {
            let nlmsg_len = u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
            let nlmsg_type = u16::from_ne_bytes([slice[4], slice[5]]);
            let nlmsg_flags = u16::from_ne_bytes([slice[6], slice[7]]);
            if nlmsg_len < hdr_len || nlmsg_len > slice.len() {
                return Err((true, (None, "malformed netlink message length".into())));
            }
            if (nlmsg_flags & NLM_F_MULTI_BIT) != 0 {
                saw_multi = true;
            }
            if (nlmsg_flags & NLM_F_DUMP_INTR_BIT) != 0 {
                *interrupted = true;
            }
            let payload = &slice[hdr_len..nlmsg_len];
            match nlmsg_type {
                NLMSG_DONE_TYPE => {
                    saw_done = true;
                    break;
                }
                NLMSG_ERR_TYPE => {
                    if payload.len() < 4 {
                        return Err((true, (None, "truncated NLMSG_ERROR".into())));
                    }
                    let err_code = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if err_code == 0 {
                        saw_done = true;
                        break;
                    }
                    let raw = -err_code;
                    return Err((false, (Some(raw), io::Error::from_raw_os_error(raw).to_string())));
                }
                other => {
                    frames.push((other, payload.to_vec()));
                }
            }
            let step = align4(nlmsg_len);
            if step >= slice.len() {
                break;
            }
            slice = &slice[step..];
        }
        if saw_done || !saw_multi {
            break;
        }
    }
    Ok(frames)
}

fn send_recv_netlink_errno(req: &[u8]) -> Result<NlFrames, NlErrno> {
    let mut pool = NL_POOL.lock().unwrap_or_else(|e| e.into_inner());
    if pool.buf.len() < NL_RECV_BUF_LEN {
        pool.buf.resize(NL_RECV_BUF_LEN, 0);
    }
    // A dump the kernel flags as interrupted (table changed underneath it) can be
    // missing or repeating entries: redo it, and only settle for the last attempt.
    let mut intr_retries = 0;
    let mut attempt = 0;
    loop {
        let reopened = pool.fd.is_none();
        if reopened {
            let fd = open_netlink_route().map_err(|e| (None, e))?;
            pool.fd = Some(fd);
        }
        let raw_fd = pool.fd.as_ref().expect("netlink fd initialized").as_raw_fd();
        let mut interrupted = false;
        match send_recv_netlink_once(raw_fd, &mut pool.buf, req, &mut interrupted) {
            Ok(frames) => {
                if interrupted && intr_retries < 2 {
                    intr_retries += 1;
                    continue;
                }
                return Ok(frames);
            }
            Err((true, err)) => {
                // Socket may be stale/broken (EBADF, ENOBUFS, partial stream); drop and
                // transparently recreate once if this came from a reused socket.
                pool.fd = None;
                if attempt == 0 && !reopened {
                    attempt += 1;
                    continue;
                }
                return Err(err);
            }
            Err((false, err)) => return Err(err),
        }
    }
}

pub(crate) fn parse_link_payload(payload: &[u8]) -> Option<NetlinkLink> {
    let hdr_len = mem::size_of::<IfInfoMsg>();
    if payload.len() < hdr_len {
        return None;
    }
    let ifindex = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let flags = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
    let attrs = parse_attrs(&payload[hdr_len..]);

    let mut name = String::new();
    let mut mtu = 0u32;
    let mut master_index = None;
    let mut kind = None;
    let mut rmnet_mux_id = None;

    for (t, v) in attrs {
        match t {
            IFLA_IFNAME_ATTR => {
                name = String::from_utf8_lossy(v).trim_end_matches('\0').to_string();
            }
            IFLA_MTU_ATTR if v.len() >= 4 => {
                mtu = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            IFLA_MASTER_ATTR if v.len() >= 4 => {
                master_index = Some(i32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
            }
            IFLA_LINKINFO_ATTR => {
                for (it, iv) in parse_attrs(v) {
                    if it == IFLA_INFO_KIND_ATTR {
                        let k = String::from_utf8_lossy(iv).trim_end_matches('\0').to_string();
                        if !k.is_empty() {
                            kind = Some(k);
                        }
                    } else if it == IFLA_INFO_DATA_ATTR && kind.as_deref() == Some("rmnet") {
                        for (dt, dv) in parse_attrs(iv) {
                            if dt == IFLA_RMNET_MUX_ID_ATTR && dv.len() >= 2 {
                                rmnet_mux_id = Some(u16::from_ne_bytes([dv[0], dv[1]]));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if name.is_empty() {
        return None;
    }
    Some(NetlinkLink {
        ifindex,
        name,
        up: (flags & IFF_UP_BIT) != 0,
        lower_up: (flags & IFF_LOWER_UP_BIT) != 0 || (flags & IFF_RUNNING_BIT) != 0,
        mtu,
        kind,
        rmnet_mux_id,
        master_index,
    })
}

pub(crate) fn parse_addr_payload(payload: &[u8]) -> Option<NetlinkAddr> {
    let hdr_len = mem::size_of::<IfAddrMsg>();
    if payload.len() < hdr_len {
        return None;
    }
    let family = payload[0];
    let prefix_len = payload[1];
    let scope = payload[3];
    let ifindex = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let attrs = parse_attrs(&payload[hdr_len..]);

    let raw = attrs
        .iter()
        .find(|(t, _)| *t == IFA_LOCAL_ATTR)
        .or_else(|| attrs.iter().find(|(t, _)| *t == IFA_ADDRESS_ATTR))
        .map(|(_, v)| *v)?;
    let addr: IpAddr = match family as i32 {
        libc::AF_INET if raw.len() >= 4 => {
            IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
        }
        libc::AF_INET6 if raw.len() >= 16 => {
            let arr: [u8; 16] = raw[..16].try_into().ok()?;
            IpAddr::V6(Ipv6Addr::from(arr))
        }
        _ => return None,
    };
    Some(NetlinkAddr {
        ifindex,
        family,
        address: addr.to_string(),
        prefix_len,
        scope,
    })
}

pub(crate) fn parse_route_payload(payload: &[u8]) -> Option<NetlinkRoute> {
    let hdr_len = mem::size_of::<RtMsg>();
    if payload.len() < hdr_len {
        return None;
    }
    let family = payload[0];
    let dst_len = payload[1];
    let rtm_table = payload[4] as u32;
    let rtm_type = payload[7];
    if rtm_type != RTN_UNICAST_VAL {
        return None;
    }
    let attrs = parse_attrs(&payload[hdr_len..]);
    let mut dst: Option<IpAddr> = None;
    let mut gateway: Option<String> = None;
    let mut oif: Option<i32> = None;
    let mut table = rtm_table;
    let mut priority = None;
    let mut src = None;
    let mut mtu = None;

    let decode_ip = |v: &[u8]| -> Option<IpAddr> {
        match family as i32 {
            libc::AF_INET if v.len() >= 4 => Some(IpAddr::V4(Ipv4Addr::new(v[0], v[1], v[2], v[3]))),
            libc::AF_INET6 if v.len() >= 16 => {
                let arr: [u8; 16] = v[..16].try_into().ok()?;
                Some(IpAddr::V6(Ipv6Addr::from(arr)))
            }
            _ => None,
        }
    };

    for (t, v) in attrs {
        match t {
            RTA_DST_ATTR => dst = decode_ip(v),
            RTA_GATEWAY_ATTR => gateway = decode_ip(v).map(|ip| ip.to_string()),
            RTA_PREFSRC_ATTR => src = decode_ip(v).map(|ip| ip.to_string()),
            RTA_METRICS_ATTR => {
                mtu = parse_attrs(v)
                    .into_iter()
                    .find(|(t, v)| *t == RTAX_MTU_ATTR && v.len() >= 4)
                    .map(|(_, v)| u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
            }
            RTA_OIF_ATTR if v.len() >= 4 => {
                oif = Some(i32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
            }
            RTA_TABLE_ATTR if v.len() >= 4 => {
                table = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            RTA_PRIORITY_ATTR if v.len() >= 4 => {
                priority = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
            }
            _ => {}
        }
    }

    let dst_str = match (dst, dst_len, family as i32) {
        (Some(ip), _, _) => format!("{ip}/{dst_len}"),
        (None, 0, libc::AF_INET) => "0.0.0.0/0".into(),
        (None, 0, libc::AF_INET6) => "::/0".into(),
        _ => return None,
    };
    Some(NetlinkRoute {
        family,
        dst: dst_str,
        dst_len,
        gateway,
        oif,
        table,
        priority,
        protocol: payload[5],
        scope: payload[6],
        src,
        mtu,
    })
}

/// The policy routing rules of both families, as `ip rule` words them.
pub fn list_rules() -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let mut hdr = [0u8; mem::size_of::<RtMsg>()];
        hdr[0] = family;
        let req = NlBuilder::new(RTM_GETRULE_OP, NLM_F_DUMP_BITS, 4, &hdr).finish();
        out.extend(send_recv_netlink(&req)?.iter().filter(|(t, _)| *t == RTM_NEWRULE_OP).filter_map(|(_, p)| rule_text(p)));
    }
    Ok(out)
}

fn rule_text(payload: &[u8]) -> Option<String> {
    let hdr = mem::size_of::<RtMsg>();
    if payload.len() < hdr {
        return None;
    }
    let (family, src_len, action) = (i32::from(payload[0]), payload[2], payload[7]);
    let u32_of = |v: &[u8]| v.get(..4).map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
    let name_of = |v: &[u8]| String::from_utf8_lossy(v).trim_end_matches('\0').to_string();
    let (mut from, mut priority, mut table) = ("all".to_string(), 0, u32::from(payload[4]));
    let mut extra = String::new();
    for (t, v) in parse_attrs(&payload[hdr..]) {
        match t {
            FRA_SRC_ATTR if family == libc::AF_INET && v.len() >= 4 => from = format!("{}/{src_len}", Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            FRA_SRC_ATTR if v.len() >= 16 => from = format!("{}/{src_len}", Ipv6Addr::from(<[u8; 16]>::try_from(&v[..16]).ok()?)),
            FRA_IIFNAME_ATTR => extra.push_str(&format!(" iif {}", name_of(v))),
            FRA_OIFNAME_ATTR => extra.push_str(&format!(" oif {}", name_of(v))),
            FRA_FWMARK_ATTR => extra.push_str(&u32_of(v).filter(|m| *m != 0).map(|m| format!(" fwmark {m:#x}")).unwrap_or_default()),
            FRA_PRIORITY_ATTR => priority = u32_of(v)?,
            FRA_TABLE_ATTR => table = u32_of(v)?,
            _ => {}
        }
    }
    let to = match action {
        1 => format!("lookup {}", match table { 255 => "local".into(), 254 => "main".into(), 253 => "default".into(), t => t.to_string() }),
        6 => "blackhole".into(),
        7 => "unreachable".into(),
        8 => "prohibit".into(),
        12 => "failed policy".into(),
        a => format!("action {a}"),
    };
    let v6 = if family == libc::AF_INET6 { "IPv6 " } else { "" };
    Some(format!("{v6}{priority}: from {from}{extra} {to}"))
}

pub fn list_links() -> Result<Vec<NetlinkLink>, String> {
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: 0,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let req = NlBuilder::new(RTM_GETLINK_OP, NLM_F_DUMP_BITS, 1, bytes).finish();
    let frames = send_recv_netlink(&req)?;
    Ok(frames
        .into_iter()
        .filter_map(|(t, p)| (t == RTM_NEWLINK_OP).then(|| parse_link_payload(&p)).flatten())
        .collect())
}

pub fn list_addrs() -> Result<Vec<NetlinkAddr>, String> {
    let msg = IfAddrMsg {
        ifa_family: libc::AF_UNSPEC as u8,
        ifa_prefixlen: 0,
        ifa_flags: 0,
        ifa_scope: 0,
        ifa_index: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfAddrMsg as *const u8, mem::size_of::<IfAddrMsg>())
    };
    let req = NlBuilder::new(RTM_GETADDR_OP, NLM_F_DUMP_BITS, 2, bytes).finish();
    let frames = send_recv_netlink(&req)?;
    Ok(frames
        .into_iter()
        .filter_map(|(t, p)| (t == RTM_NEWADDR_OP).then(|| parse_addr_payload(&p)).flatten())
        .collect())
}

pub fn list_routes(table_filter: Option<u32>) -> Result<Vec<NetlinkRoute>, String> {
    let msg = RtMsg {
        rtm_family: libc::AF_UNSPEC as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: 0,
        rtm_protocol: 0,
        rtm_scope: 0,
        rtm_type: 0,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let req = NlBuilder::new(RTM_GETROUTE_OP, NLM_F_DUMP_BITS, 3, bytes).finish();
    let frames = send_recv_netlink(&req)?;
    Ok(frames
        .into_iter()
        .filter_map(|(t, p)| (t == RTM_NEWROUTE_OP).then(|| parse_route_payload(&p)).flatten())
        .filter(|r| table_filter.is_none_or(|t| r.table == t))
        .collect())
}

/// Fast, fork-free native lookup of `name`'s primary global IPv4 address (e.g. `br-lan`).
pub fn get_iface_ipv4(name: &str) -> Option<Ipv4Addr> {
    let links = list_links().ok()?;
    let ifindex = links.into_iter().find(|l| l.name == name)?.ifindex;
    let addrs = list_addrs().ok()?;
    addrs
        .into_iter()
        .filter(|a| a.ifindex == ifindex && a.family as i32 == libc::AF_INET && a.scope < 254)
        .find_map(|a| a.address.parse::<Ipv4Addr>().ok())
}

/// Build a pure-Rust `RTM_NEWLINK` message creating `<iface>@<parent>` with `kind="rmnet"`,
/// `mux_id`, and `RMNET_FLAGS_QMAPV5_DEFAULT` (`INGRESS_DEAGGREGATION | INGRESS_MAP_CKSUMV5 | EGRESS_MAP_CKSUMV5`)
/// so cold boots never run unaggregated.
pub(crate) fn build_create_rmnet_link_msg(parent_ifindex: i32, iface: &str, mux_id: u16) -> Vec<u8> {
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: 0,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWLINK_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_EXCL_BIT,
        21,
        bytes,
    );
    b.push_u32(IFLA_LINK_ATTR, parent_ifindex as u32);
    let mut ifname = Vec::with_capacity(iface.len() + 1);
    ifname.extend_from_slice(iface.as_bytes());
    ifname.push(0);
    b.push_attr(IFLA_IFNAME_ATTR, &ifname);
    b.push_u32(IFLA_NUM_TX_QUEUES_ATTR, RMNET_DEFAULT_TX_QUEUES);

    // Preserve factory rmnet_ipa0 hardware QMAPv5 flags untouched (never inject
    // software IFLA_RMNET_FLAGS on embedded rmnet_ipa0 children).
    let mut info_data = Vec::new();
    push_attr_bytes(&mut info_data, IFLA_RMNET_MUX_ID_ATTR, &mux_id.to_ne_bytes());

    let mut link_info = Vec::new();
    push_attr_bytes(&mut link_info, IFLA_INFO_KIND_ATTR, b"rmnet\0");
    push_attr_bytes(&mut link_info, IFLA_INFO_DATA_ATTR | NLA_F_NESTED_BIT, &info_data);

    b.push_attr(IFLA_LINKINFO_ATTR | NLA_F_NESTED_BIT, &link_info);
    b.finish()
}

/// Build a pure-Rust `RTM_NEWLINK` message updating `IFLA_RMNET_FLAGS` (`flags`, `mask`) on an
/// existing `rmnet_data*` interface.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn build_update_rmnet_flags_msg(ifindex: i32, flags: u32, mask: u32) -> Vec<u8> {
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: ifindex,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let mut b = NlBuilder::new(RTM_NEWLINK_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 23, bytes);

    let mut rmnet_flags = [0u8; 8];
    rmnet_flags[..4].copy_from_slice(&flags.to_ne_bytes());
    rmnet_flags[4..].copy_from_slice(&mask.to_ne_bytes());

    let mut info_data = Vec::new();
    push_attr_bytes(&mut info_data, IFLA_RMNET_FLAGS_ATTR, &rmnet_flags);

    let mut link_info = Vec::new();
    push_attr_bytes(&mut link_info, IFLA_INFO_KIND_ATTR, b"rmnet\0");
    push_attr_bytes(&mut link_info, IFLA_INFO_DATA_ATTR | NLA_F_NESTED_BIT, &info_data);

    b.push_attr(IFLA_LINKINFO_ATTR | NLA_F_NESTED_BIT, &link_info);
    b.finish()
}

/// Update `IFLA_RMNET_FLAGS` on an existing `rmnet_data*` / `wwan*` link via `RTNETLINK`.
#[allow(dead_code)]
pub fn set_rmnet_flags(iface: &str, ifindex: i32, flags: u32, mask: u32) -> Result<(), String> {
    validate_managed_iface(iface)?;
    let req = build_update_rmnet_flags_msg(ifindex, flags, mask);
    send_recv_netlink(&req).map(|_| ())
}

/// Build a pure-Rust `RTM_DELLINK` message for `ifindex`.
pub(crate) fn build_delete_link_msg(ifindex: i32) -> Vec<u8> {
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: ifindex,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    NlBuilder::new(RTM_DELLINK_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 22, bytes).finish()
}

/// Create `iface` (`rmnet_data*` or `wwan*`) over `rmnet_ipa0` with `mux_id` if not already present.
/// Returns `(link, created)` where `created == true` only if this call created the kernel link.
pub fn create_rmnet_link(parent_iface: &str, iface: &str, mux_id: u16) -> Result<(NetlinkLink, bool), String> {
    if parent_iface != "rmnet_ipa0" {
        return Err(format!(
            "refusing rmnet parent {parent_iface:?} (expected rmnet_ipa0)"
        ));
    }
    validate_managed_iface(iface)?;
    if !(1..=254).contains(&mux_id) {
        return Err(format!("invalid rmnet mux_id {mux_id} (expected 1..=254)"));
    }
    let links = list_links()?;
    if let Some(existing) = links.iter().find(|l| l.name == iface).cloned() {
        return Ok((existing, false));
    }
    let parent = links
        .iter()
        .find(|l| l.name == parent_iface)
        .ok_or_else(|| format!("parent interface {parent_iface} not present in kernel netlink"))?;
    let req = build_create_rmnet_link_msg(parent.ifindex, iface, mux_id);
    let created = match send_recv_netlink_errno(&req) {
        Ok(_) => true,
        Err((Some(libc::EEXIST), _)) => false,
        Err((_, msg)) => {
            return Err(format!(
                "create rmnet link {iface} (mux_id={mux_id}) on {parent_iface}: {msg}"
            ));
        }
    };
    let refreshed = list_links()?;
    let link = refreshed
        .into_iter()
        .find(|l| l.name == iface)
        .ok_or_else(|| format!("rmnet link {iface} missing after RTM_NEWLINK"))?;
    Ok((link, created))
}

/// Delete a daemon-created cellular `rmnet` interface via `RTM_DELLINK`.
pub fn delete_rmnet_link(iface: &str) -> Result<(), String> {
    validate_managed_iface(iface)?;
    let links = list_links()?;
    let Some(link) = links.into_iter().find(|l| l.name == iface) else {
        return Ok(());
    };
    if link.kind.as_deref() != Some("rmnet") {
        return Err(format!("refusing to delete non-rmnet link {iface}"));
    }
    let req = build_delete_link_msg(link.ifindex);
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::ENODEV), _)) => Ok(()),
        Err((_, msg)) => Err(format!("delete rmnet link {iface}: {msg}")),
    }
}

/// True for non-link-local, non-loopback, non-unspecified addresses that indicate an active WAN bearer.
pub fn is_routable_wan_addr(a: &NetlinkAddr) -> bool {
    if a.scope >= 253 {
        return false;
    }
    match a.address.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            !v4.is_unspecified() && !v4.is_loopback() && !v4.is_link_local() && !v4.is_multicast()
        }
        Ok(IpAddr::V6(v6)) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_unicast_link_local()
                && !v6.is_multicast()
        }
        Err(_) => false,
    }
}

/// Return the first `rmnet_data*` link that is `UP + LOWER_UP` with at least one routable WAN address.
pub fn detect_active_rmnet_wan(links: &[NetlinkLink], addrs: &[NetlinkAddr]) -> Option<String> {
    let mut candidates: Vec<&NetlinkLink> = links
        .iter()
        .filter(|l| l.name.starts_with("rmnet_data") && l.up && l.lower_up)
        .collect();
    candidates.sort_by(|a, b| a.name.cmp(&b.name));
    candidates.into_iter().find_map(|link| {
        addrs
            .iter()
            .any(|a| a.ifindex == link.ifindex && is_routable_wan_addr(a))
            .then(|| link.name.clone())
    })
}

/// Live kernel netlink check for an active cellular WAN bearer (`rmnet_data*` UP+LOWER_UP + routable IP).
///
/// While the event monitor is running the answer is reused until the kernel reports a
/// link/address/route change (or it is `ACTIVE_WAN_CACHE_MAX_AGE_MS` old), so the several
/// per-second callers share one pair of dumps. Without the monitor every call dumps.
pub fn detect_active_rmnet_wan_live() -> Option<String> {
    let monitored = EVENT_MONITOR_ACTIVE.load(Ordering::Acquire);
    let generation = event_generation();
    let now = crate::state::mono_ms();
    if monitored {
        let cache = ACTIVE_WAN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_gen, at, ref val)) = *cache
            && cached_gen == generation
            && now.saturating_sub(at) < ACTIVE_WAN_CACHE_MAX_AGE_MS
        {
            return val.clone();
        }
    }
    let links = list_links().ok()?;
    let addrs = list_addrs().ok()?;
    let val = detect_active_rmnet_wan(&links, &addrs);
    if monitored {
        *ACTIVE_WAN_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((generation, now, val.clone()));
    }
    val
}

// ── kernel event subscription ───────────────────────────────────────────────

const RTMGRP_LINK_BIT: u32 = 0x0001;
const RTMGRP_IPV4_IFADDR_BIT: u32 = 0x0010;
const RTMGRP_IPV4_ROUTE_BIT: u32 = 0x0040;
const RTMGRP_IPV6_IFADDR_BIT: u32 = 0x0100;
const RTMGRP_IPV6_ROUTE_BIT: u32 = 0x0400;
const EVENT_GROUPS: u32 = RTMGRP_LINK_BIT
    | RTMGRP_IPV4_IFADDR_BIT
    | RTMGRP_IPV4_ROUTE_BIT
    | RTMGRP_IPV6_IFADDR_BIT
    | RTMGRP_IPV6_ROUTE_BIT;
const ACTIVE_WAN_CACHE_MAX_AGE_MS: u64 = 15_000;

static EVENT_MONITOR_ACTIVE: AtomicBool = AtomicBool::new(false);
static EVENT_GENERATION: AtomicU64 = AtomicU64::new(0);
static ACTIVE_WAN_CACHE: Mutex<Option<(u64, u64, Option<String>)>> = Mutex::new(None);

/// True while the kernel event subscription is delivering link/address/route changes.
/// When false, callers must fall back to periodic dumps.
pub fn event_monitor_active() -> bool {
    EVENT_MONITOR_ACTIVE.load(Ordering::Acquire)
}

/// Bumped for every link/address/route change the kernel reports (any interface).
pub fn event_generation() -> u64 {
    EVENT_GENERATION.load(Ordering::Acquire)
}

pub fn is_cellular_iface_name(name: &str) -> bool {
    name.starts_with("rmnet_data") || name.starts_with("wwan")
}

/// One kernel notification from the `RTMGRP_*` multicast groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetlinkEvent {
    Link { ifindex: i32, name: String, deleted: bool },
    Addr { ifindex: i32, deleted: bool },
    Route { oif: Option<i32>, deleted: bool },
    /// The socket buffer overflowed (`ENOBUFS`): events were lost, state must be re-dumped.
    Overflow,
}

/// Decode one datagram read from the event socket.
pub(crate) fn parse_event_datagram(mut slice: &[u8]) -> Vec<NetlinkEvent> {
    let hdr_len = mem::size_of::<NlMsgHdr>();
    let mut out = Vec::new();
    while slice.len() >= hdr_len {
        let nlmsg_len = u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([slice[4], slice[5]]);
        if nlmsg_len < hdr_len || nlmsg_len > slice.len() {
            break;
        }
        let payload = &slice[hdr_len..nlmsg_len];
        match nlmsg_type {
            RTM_NEWLINK_OP | RTM_DELLINK_OP => {
                if let Some(l) = parse_link_payload(payload) {
                    out.push(NetlinkEvent::Link {
                        ifindex: l.ifindex,
                        name: l.name,
                        deleted: nlmsg_type == RTM_DELLINK_OP,
                    });
                }
            }
            RTM_NEWADDR_OP | RTM_DELADDR_OP if payload.len() >= mem::size_of::<IfAddrMsg>() => {
                out.push(NetlinkEvent::Addr {
                    ifindex: i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]),
                    deleted: nlmsg_type == RTM_DELADDR_OP,
                });
            }
            RTM_NEWROUTE_OP | RTM_DELROUTE_OP if payload.len() >= mem::size_of::<RtMsg>() => {
                let oif = parse_attrs(&payload[mem::size_of::<RtMsg>()..])
                    .into_iter()
                    .find(|(t, v)| *t == RTA_OIF_ATTR && v.len() >= 4)
                    .map(|(_, v)| i32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
                out.push(NetlinkEvent::Route {
                    oif,
                    deleted: nlmsg_type == RTM_DELROUTE_OP,
                });
            }
            _ => {}
        }
        let step = align4(nlmsg_len);
        if step >= slice.len() {
            break;
        }
        slice = &slice[step..];
    }
    out
}

/// Tracks which ifindexes are cellular data interfaces so address/route events
/// (which carry only an ifindex) can be attributed.
#[derive(Debug, Default)]
pub(crate) struct CellularIfaceTracker {
    ifindexes: std::collections::HashSet<i32>,
}

impl CellularIfaceTracker {
    pub(crate) fn seed(&mut self, links: &[NetlinkLink]) {
        self.ifindexes = links
            .iter()
            .filter(|l| is_cellular_iface_name(&l.name))
            .map(|l| l.ifindex)
            .collect();
    }

    /// Apply `ev` and report whether it concerns a cellular data interface.
    pub(crate) fn observe(&mut self, ev: &NetlinkEvent) -> bool {
        match ev {
            NetlinkEvent::Link { ifindex, name, deleted } => {
                let cellular = is_cellular_iface_name(name);
                let known = self.ifindexes.contains(ifindex);
                if *deleted || !cellular {
                    // A rename away from a cellular name also drops it.
                    self.ifindexes.remove(ifindex);
                } else {
                    self.ifindexes.insert(*ifindex);
                }
                cellular || known
            }
            NetlinkEvent::Addr { ifindex, .. } => self.ifindexes.contains(ifindex),
            NetlinkEvent::Route { oif, .. } => oif.is_some_and(|i| self.ifindexes.contains(&i)),
            NetlinkEvent::Overflow => true,
        }
    }
}

fn open_netlink_event_socket() -> Result<OwnedFd, String> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(format!("socket(AF_NETLINK events): {}", io::Error::last_os_error()));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_groups = EVENT_GROUPS;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!("bind(AF_NETLINK events): {}", io::Error::last_os_error()));
    }
    Ok(fd)
}

struct EventMonitorGuard;

impl Drop for EventMonitorGuard {
    fn drop(&mut self) {
        EVENT_MONITOR_ACTIVE.store(false, Ordering::Release);
    }
}

/// Subscribe to kernel link/address/route notifications and call `on_cellular_change`
/// whenever one concerns a cellular data interface (or events were lost).
///
/// Returns once the subscription is live. If the socket cannot be opened, or later
/// fails, `event_monitor_active()` is false and callers keep their polling fallback.
pub async fn spawn_event_monitor<F>(on_cellular_change: F) -> Result<tokio::task::JoinHandle<()>, String>
where
    F: Fn() + Send + 'static,
{
    let fd = open_netlink_event_socket()?;
    // SAFETY: `fd` is an open, non-blocking netlink socket that the AsyncFd owns from here on.
    let afd = unsafe { tokio::io::unix::AsyncFd::register(fd) }
        .map_err(|e| format!("AsyncFd(netlink events): {e}"))?;
    // Subscribe first, then seed: a link created in between is seen as an event.
    let mut tracker = CellularIfaceTracker::default();
    if let Ok(Ok(links)) = tokio::task::spawn_blocking(list_links).await {
        tracker.seed(&links);
    }
    EVENT_MONITOR_ACTIVE.store(true, Ordering::Release);
    // Owned by the task's future, so the flag clears on exit, abort or runtime shutdown.
    let guard = EventMonitorGuard;
    Ok(tokio::spawn(async move {
        let _guard = guard;
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let Ok(mut ready) = afd.readable().await else {
                return;
            };
            let mut relevant = false;
            let mut any = false;
            loop {
                let n = unsafe {
                    libc::recv(
                        afd.get_ref().as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    match e.raw_os_error() {
                        Some(libc::EAGAIN) => {
                            ready.clear_ready();
                            break;
                        }
                        Some(libc::EINTR) => continue,
                        Some(libc::ENOBUFS) => {
                            any = true;
                            relevant |= tracker.observe(&NetlinkEvent::Overflow);
                            if let Ok(Ok(links)) = tokio::task::spawn_blocking(list_links).await {
                                tracker.seed(&links);
                            }
                            continue;
                        }
                        _ => return,
                    }
                }
                if n == 0 {
                    return;
                }
                for ev in parse_event_datagram(&buf[..n as usize]) {
                    any = true;
                    relevant |= tracker.observe(&ev);
                }
            }
            if any {
                EVENT_GENERATION.fetch_add(1, Ordering::AcqRel);
            }
            if relevant {
                on_cellular_change();
            }
        }
    }))
}

pub fn set_link_up(iface: &str, ifindex: i32, up: bool) -> Result<(), String> {
    validate_managed_iface(iface)?;
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: ifindex,
        ifi_flags: if up { IFF_UP_BIT } else { 0 },
        ifi_change: IFF_UP_BIT,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let req = NlBuilder::new(RTM_NEWLINK_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 10, bytes).finish();
    send_recv_netlink(&req).map(|_| ())
}

pub fn set_link_mtu(iface: &str, ifindex: i32, mtu: u32) -> Result<(), String> {
    validate_managed_iface(iface)?;
    if !(576..=9216).contains(&mtu) {
        return Err(format!("invalid MTU {mtu}"));
    }
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: ifindex,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let mut b = NlBuilder::new(RTM_NEWLINK_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 11, bytes);
    b.push_u32(IFLA_MTU_ATTR, mtu);
    send_recv_netlink(&b.finish()).map(|_| ())
}

pub fn replace_addr(iface: &str, ifindex: i32, ip: IpAddr, prefix_len: u8) -> Result<(), String> {
    validate_managed_iface(iface)?;
    let (family, max_prefix, octets): (u8, u8, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (libc::AF_INET as u8, 32, v4.octets().to_vec()),
        IpAddr::V6(v6) => (libc::AF_INET6 as u8, 128, v6.octets().to_vec()),
    };
    let msg = IfAddrMsg {
        ifa_family: family,
        ifa_prefixlen: prefix_len.min(max_prefix),
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE_VAL,
        ifa_index: ifindex as u32,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfAddrMsg as *const u8, mem::size_of::<IfAddrMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWADDR_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        12,
        bytes,
    );
    b.push_attr(IFA_LOCAL_ATTR, &octets);
    b.push_attr(IFA_ADDRESS_ATTR, &octets);
    send_recv_netlink(&b.finish()).map(|_| ())
}

/// Take one IPv4 address off a cellular interface.
pub fn del_addr_v4(iface: &str, ifindex: i32, ip: Ipv4Addr, prefix_len: u8) -> Result<(), String> {
    validate_managed_iface(iface)?;
    let msg = IfAddrMsg {
        ifa_family: libc::AF_INET as u8,
        ifa_prefixlen: prefix_len.min(32),
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE_VAL,
        ifa_index: ifindex as u32,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfAddrMsg as *const u8, mem::size_of::<IfAddrMsg>())
    };
    let mut b = NlBuilder::new(RTM_DELADDR_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 13, bytes);
    b.push_attr(IFA_LOCAL_ATTR, &ip.octets());
    match send_recv_netlink_errno(&b.finish()) {
        Ok(_) | Err((Some(libc::EADDRNOTAVAIL), _)) => Ok(()),
        Err((_, e)) => Err(e),
    }
}

/// Make the kernel stop taking traffic to `ip` for its own, though a cellular interface has it.
pub fn del_local_route_v4(iface: &str, ifindex: i32, ip: Ipv4Addr) -> Result<(), String> {
    validate_managed_iface(iface)?;
    match send_recv_netlink_errno(&build_del_local_route_v4_msg(ifindex, ip)) {
        Ok(_) | Err((Some(libc::ESRCH | libc::ENOENT), _)) => Ok(()),
        Err((_, e)) => Err(e),
    }
}

pub(crate) fn build_del_local_route_v4_msg(ifindex: i32, ip: Ipv4Addr) -> Vec<u8> {
    let msg = RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: 32,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: TABLE_LOCAL as u8,
        rtm_protocol: 0,
        rtm_scope: RT_SCOPE_NOWHERE_VAL,
        rtm_type: RTN_LOCAL_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(RTM_DELROUTE_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 20, bytes);
    b.push_u32(RTA_TABLE_ATTR, TABLE_LOCAL);
    b.push_attr(RTA_DST_ATTR, &ip.octets());
    b.push_i32(RTA_OIF_ATTR, ifindex);
    b.finish()
}

pub fn flush_iface_addrs(iface: &str, ifindex: i32, family: Option<u8>) -> Result<(), String> {
    validate_managed_iface(iface)?;
    let addrs = list_addrs()?;
    for a in addrs {
        if a.ifindex != ifindex || a.scope >= 253 {
            continue;
        }
        if family.is_some_and(|f| a.family != f) {
            continue;
        }
        let Ok(ip) = a.address.parse::<IpAddr>() else { continue };
        let octets: Vec<u8> = match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        let msg = IfAddrMsg {
            ifa_family: a.family,
            ifa_prefixlen: a.prefix_len,
            ifa_flags: 0,
            ifa_scope: a.scope,
            ifa_index: ifindex as u32,
        };
        let bytes = unsafe {
            std::slice::from_raw_parts(&msg as *const IfAddrMsg as *const u8, mem::size_of::<IfAddrMsg>())
        };
        let mut b = NlBuilder::new(RTM_DELADDR_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 13, bytes);
        b.push_attr(IFA_LOCAL_ATTR, &octets);
        b.push_attr(IFA_ADDRESS_ATTR, &octets);
        let _ = send_recv_netlink(&b.finish());
    }
    Ok(())
}

pub fn replace_default_route_v4(
    iface: &str,
    ifindex: i32,
    gateway: Option<Ipv4Addr>,
    table: u32,
    metric: Option<u32>,
    mtu: Option<u32>,
) -> Result<(), String> {
    validate_managed_iface(iface)?;
    validate_managed_table(table)?;
    let msg = RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: RTPROT_STATIC_VAL,
        rtm_scope: if gateway.is_some() { RT_SCOPE_UNIVERSE_VAL } else { RT_SCOPE_LINK_VAL },
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWROUTE_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        14,
        bytes,
    );
    b.push_u32(RTA_TABLE_ATTR, table);
    b.push_i32(RTA_OIF_ATTR, ifindex);
    if let Some(gw) = gateway {
        b.push_attr(RTA_GATEWAY_ATTR, &gw.octets());
    }
    if let Some(m) = metric {
        b.push_u32(RTA_PRIORITY_ATTR, m);
    }
    if let Some(m) = mtu.filter(|&v| (576..=9216).contains(&v)) {
        b.push_attr(RTA_METRICS_ATTR, &encode_metrics_mtu(m));
    }
    send_recv_netlink(&b.finish()).map(|_| ())
}

pub fn replace_default_route_v6(
    iface: &str,
    ifindex: i32,
    table: u32,
    metric: Option<u32>,
    mtu: Option<u32>,
) -> Result<(), String> {
    validate_managed_iface(iface)?;
    validate_managed_table(table)?;
    // Device-only IPv6 default route (no gateway nexthop attribute — Raw-IP rmnet points straight out of dev)
    let msg = RtMsg {
        rtm_family: libc::AF_INET6 as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: RTPROT_BOOT_VAL,
        rtm_scope: RT_SCOPE_UNIVERSE_VAL,
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWROUTE_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        15,
        bytes,
    );
    b.push_u32(RTA_TABLE_ATTR, table);
    b.push_i32(RTA_OIF_ATTR, ifindex);
    if let Some(m) = metric {
        b.push_u32(RTA_PRIORITY_ATTR, m);
    }
    if let Some(m) = mtu.filter(|&v| (576..=9216).contains(&v)) {
        b.push_attr(RTA_METRICS_ATTR, &encode_metrics_mtu(m));
    }
    send_recv_netlink(&b.finish()).map(|_| ())
}

pub fn replace_host_route_v6(
    iface: &str,
    ifindex: i32,
    dst: Ipv6Addr,
    table: u32,
    metric: Option<u32>,
) -> Result<(), String> {
    validate_managed_iface(iface)?;
    validate_managed_table(table)?;
    let msg = RtMsg {
        rtm_family: libc::AF_INET6 as u8,
        rtm_dst_len: 128,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: RTPROT_STATIC_VAL,
        rtm_scope: RT_SCOPE_UNIVERSE_VAL,
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWROUTE_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        17,
        bytes,
    );
    b.push_u32(RTA_TABLE_ATTR, table);
    b.push_attr(RTA_DST_ATTR, &dst.octets());
    b.push_i32(RTA_OIF_ATTR, ifindex);
    if let Some(m) = metric {
        b.push_u32(RTA_PRIORITY_ATTR, m);
    }
    send_recv_netlink(&b.finish()).map(|_| ())
}

pub fn del_host_route_v6(iface: &str, ifindex: i32, dst: Ipv6Addr, table: u32) -> Result<(), String> {
    validate_managed_iface(iface)?;
    validate_managed_table(table)?;
    let msg = RtMsg {
        rtm_family: libc::AF_INET6 as u8,
        rtm_dst_len: 128,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: 0,
        rtm_scope: 0,
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(RTM_DELROUTE_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 18, bytes);
    b.push_u32(RTA_TABLE_ATTR, table);
    b.push_attr(RTA_DST_ATTR, &dst.octets());
    b.push_i32(RTA_OIF_ATTR, ifindex);
    let _ = send_recv_netlink(&b.finish());
    Ok(())
}

pub fn replace_passthrough_host_route_v4(
    br_iface: &str,
    br_ifindex: i32,
    ip: Ipv4Addr,
    table: u32,
) -> Result<(), String> {
    validate_passthrough_bridge(br_iface)?;
    validate_managed_table(table)?;
    let msg = RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: 32,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: RTPROT_STATIC_VAL,
        rtm_scope: RT_SCOPE_LINK_VAL,
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWROUTE_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        19,
        bytes,
    );
    b.push_u32(RTA_TABLE_ATTR, table);
    b.push_attr(RTA_DST_ATTR, &ip.octets());
    b.push_i32(RTA_OIF_ATTR, br_ifindex);
    send_recv_netlink(&b.finish()).map(|_| ())
}

pub fn del_passthrough_host_route_v4(
    br_iface: &str,
    br_ifindex: i32,
    ip: Ipv4Addr,
    table: u32,
) -> Result<(), String> {
    validate_passthrough_bridge(br_iface)?;
    validate_managed_table(table)?;
    let msg = RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: 32,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: 0,
        rtm_scope: 0,
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(RTM_DELROUTE_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 20, bytes);
    b.push_u32(RTA_TABLE_ATTR, table);
    b.push_attr(RTA_DST_ATTR, &ip.octets());
    b.push_i32(RTA_OIF_ATTR, br_ifindex);
    let _ = send_recv_netlink(&b.finish());
    Ok(())
}

/// Install or replace a `/32` link-scoped IPv4 host route (`<ip>/32 dev <iface> table <table>`)
/// on a validated LAN or VLAN slice interface (`eth0.<vid>`, `br-lan`, etc.).
pub fn replace_host_route_v4_in_table(
    iface: &str,
    ip: Ipv4Addr,
    table: u32,
) -> Result<(), String> {
    validate_lan_iface(iface)?;
    validate_managed_table(table)?;
    let link = list_links()?
        .into_iter()
        .find(|l| l.name == iface.trim())
        .ok_or_else(|| format!("interface {iface} not found in kernel netlink"))?;
    replace_static_route_v4(ip, 32, None, Some(link.ifindex), table, None)
}

/// Flush all unicast IPv4 and IPv6 routes from a dedicated slice routing table (`table >= 260`).
/// Refuses `TABLE_MAIN`, `TABLE_LOCAL`, `TABLE_WARP`, and any table `< 260`.
pub fn flush_table_routes(table: u32) -> Result<(), String> {
    validate_managed_table(table)?;
    if table < 260 {
        return Err(format!(
            "refusing to flush non-slice routing table {table} (expected >= 260)"
        ));
    }
    let routes = list_routes(Some(table))?;
    let mut first_err: Option<String> = None;
    for r in routes {
        let Some((ip_str, _)) = r.dst.split_once('/') else {
            continue;
        };
        let res = match r.family as i32 {
            libc::AF_INET => match ip_str.parse::<Ipv4Addr>() {
                Ok(dst) => {
                    let gw = r.gateway.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok());
                    del_static_route_v4(dst, r.dst_len, gw, r.oif, table, r.priority)
                }
                Err(_) => Ok(()),
            },
            libc::AF_INET6 => match ip_str.parse::<Ipv6Addr>() {
                Ok(dst) => {
                    let gw = r.gateway.as_deref().and_then(|s| s.parse::<Ipv6Addr>().ok());
                    del_static_route_v6(dst, r.dst_len, gw, r.oif, table, r.priority)
                }
                Err(_) => Ok(()),
            },
            _ => Ok(()),
        };
        if let Err(e) = res
            && first_err.is_none()
        {
            first_err = Some(e);
        }
    }
    match first_err {
        Some(e) => Err(format!("flush_table_routes({table}): {e}")),
        None => Ok(()),
    }
}

pub(crate) fn build_del_default_route_msg(family: u8, ifindex: i32, table: u32) -> Vec<u8> {
    let msg = RtMsg {
        rtm_family: family,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: 0,
        rtm_scope: 0,
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(RTM_DELROUTE_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 16, bytes);
    b.push_u32(RTA_TABLE_ATTR, table);
    b.push_i32(RTA_OIF_ATTR, ifindex);
    b.finish()
}

pub fn del_default_routes_family(
    iface: &str,
    ifindex: i32,
    table: u32,
    family: Option<u8>,
) -> Result<(), String> {
    validate_managed_iface(iface)?;
    validate_managed_table(table)?;
    let families: &[u8] = match family {
        Some(f) if f == libc::AF_INET as u8 => &[libc::AF_INET as u8],
        Some(f) if f == libc::AF_INET6 as u8 => &[libc::AF_INET6 as u8],
        Some(other) => return Err(format!("unsupported address family {other}")),
        None => &[libc::AF_INET as u8, libc::AF_INET6 as u8],
    };
    for &fam in families {
        let req = build_del_default_route_msg(fam, ifindex, table);
        // Loop so multiple residual default routes (e.g. differing metrics/protocols)
        // on the same interface/table are all evicted until kernel reports ESRCH/ENOENT.
        for _ in 0..16 {
            match send_recv_netlink_errno(&req) {
                Ok(_) => continue,
                Err((Some(libc::ESRCH | libc::ENOENT | libc::ENODEV), _)) => break,
                Err(_) => break,
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub fn del_default_routes(iface: &str, ifindex: i32, table: u32) -> Result<(), String> {
    del_default_routes_family(iface, ifindex, table, None)
}

// ── LAN-safe diff-only address, static route & neighbour helpers ─────────────

#[repr(C)]
#[derive(Clone, Copy)]
struct NdMsg {
    ndm_family: u8,
    _pad1: u8,
    _pad2: u16,
    ndm_ifindex: i32,
    ndm_state: u16,
    ndm_flags: u8,
    ndm_type: u8,
}

/// Diff-only LAN IPv4 address reconciler: adds `ip/prefix_len` on `iface` ONLY if
/// not already present. NEVER flushes existing LAN addresses or static routes.
pub fn ensure_lan_addr_v4(
    iface: &str,
    ifindex: i32,
    ip: Ipv4Addr,
    prefix_len: u8,
) -> Result<bool, String> {
    validate_lan_iface(iface)?;
    if prefix_len == 0 || prefix_len > 32 {
        return Err(format!("invalid IPv4 prefix length /{prefix_len}"));
    }
    let addrs = list_addrs()?;
    let target = ip.to_string();
    if addrs
        .iter()
        .any(|a| a.ifindex == ifindex && a.family as i32 == libc::AF_INET && a.address == target && a.prefix_len == prefix_len)
    {
        return Ok(false);
    }
    let msg = IfAddrMsg {
        ifa_family: libc::AF_INET as u8,
        ifa_prefixlen: prefix_len,
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE_VAL,
        ifa_index: ifindex as u32,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfAddrMsg as *const u8, mem::size_of::<IfAddrMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWADDR_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        30,
        bytes,
    );
    b.push_attr(IFA_LOCAL_ATTR, &ip.octets());
    b.push_attr(IFA_ADDRESS_ATTR, &ip.octets());
    match send_recv_netlink_errno(&b.finish()) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => Ok(true),
        Err((_, e)) => Err(format!("ensure_lan_addr_v4({iface}, {ip}/{prefix_len}): {e}")),
    }
}

fn lan_addr_v6_msg(op: u16, flags: u16, seq: u32, ifindex: i32, ip: Ipv6Addr, prefix_len: u8) -> Vec<u8> {
    let msg = IfAddrMsg {
        ifa_family: libc::AF_INET6 as u8,
        ifa_prefixlen: prefix_len,
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE_VAL,
        ifa_index: ifindex as u32,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfAddrMsg as *const u8, mem::size_of::<IfAddrMsg>())
    };
    let mut b = NlBuilder::new(op, flags, seq, bytes);
    b.push_attr(IFA_LOCAL_ATTR, &ip.octets());
    b.push_attr(IFA_ADDRESS_ATTR, &ip.octets());
    b.finish()
}

/// Add a global IPv6 address to a LAN interface; present already is fine.
pub fn ensure_lan_addr_v6(iface: &str, ifindex: i32, ip: Ipv6Addr, prefix_len: u8) -> Result<(), String> {
    validate_lan_iface(iface)?;
    let req = lan_addr_v6_msg(
        RTM_NEWADDR_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_EXCL_BIT,
        35,
        ifindex,
        ip,
        prefix_len,
    );
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => Ok(()),
        Err((_, e)) => Err(format!("add {ip}/{prefix_len} to {iface}: {e}")),
    }
}

pub fn del_lan_addr_v6(iface: &str, ifindex: i32, ip: Ipv6Addr, prefix_len: u8) -> Result<(), String> {
    validate_lan_iface(iface)?;
    let req = lan_addr_v6_msg(RTM_DELADDR_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 36, ifindex, ip, prefix_len);
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::EADDRNOTAVAIL | libc::ENODEV), _)) => Ok(()),
        Err((_, e)) => Err(format!("remove {ip}/{prefix_len} from {iface}: {e}")),
    }
}

pub fn set_lan_link_up(iface: &str, ifindex: i32, up: bool) -> Result<(), String> {
    validate_lan_iface(iface)?;
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: ifindex,
        ifi_flags: if up { IFF_UP_BIT } else { 0 },
        ifi_change: IFF_UP_BIT,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let req = NlBuilder::new(RTM_NEWLINK_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 31, bytes).finish();
    send_recv_netlink(&req).map(|_| ())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_static_route_v4_msg(
    op: u16,
    flags: u16,
    dst: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
    oif: Option<i32>,
    table: u32,
    metric: Option<u32>,
) -> Vec<u8> {
    let msg = RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: prefix_len.min(32),
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: if op == RTM_NEWROUTE_OP { RTPROT_STATIC_VAL } else { 0 },
        rtm_scope: if op == RTM_NEWROUTE_OP {
            if gateway.is_some() { RT_SCOPE_UNIVERSE_VAL } else { RT_SCOPE_LINK_VAL }
        } else {
            0
        },
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(op, flags, 32, bytes);
    b.push_u32(RTA_TABLE_ATTR, table);
    if prefix_len > 0 {
        b.push_attr(RTA_DST_ATTR, &dst.octets());
    }
    if let Some(gw) = gateway {
        b.push_attr(RTA_GATEWAY_ATTR, &gw.octets());
    }
    if let Some(idx) = oif {
        b.push_i32(RTA_OIF_ATTR, idx);
    }
    if let Some(m) = metric {
        b.push_u32(RTA_PRIORITY_ATTR, m);
    }
    b.finish()
}

pub fn replace_static_route_v4(
    dst: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
    oif: Option<i32>,
    table: u32,
    metric: Option<u32>,
) -> Result<(), String> {
    validate_managed_table(table)?;
    let req = build_static_route_v4_msg(
        RTM_NEWROUTE_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        dst,
        prefix_len,
        gateway,
        oif,
        table,
        metric,
    );
    send_recv_netlink(&req).map(|_| ())
}

pub fn del_static_route_v4(
    dst: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
    oif: Option<i32>,
    table: u32,
    metric: Option<u32>,
) -> Result<(), String> {
    validate_managed_table(table)?;
    let req = build_static_route_v4_msg(
        RTM_DELROUTE_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT,
        dst,
        prefix_len,
        gateway,
        oif,
        table,
        metric,
    );
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::ESRCH | libc::ENOENT | libc::ENODEV), _)) => Ok(()),
        Err((_, e)) => Err(e),
    }
}

pub fn replace_static_route_v6(
    dst: Ipv6Addr,
    prefix_len: u8,
    gateway: Option<Ipv6Addr>,
    oif: Option<i32>,
    table: u32,
    metric: Option<u32>,
) -> Result<(), String> {
    validate_managed_table(table)?;
    let msg = RtMsg {
        rtm_family: libc::AF_INET6 as u8,
        rtm_dst_len: prefix_len.min(128),
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: RTPROT_STATIC_VAL,
        rtm_scope: RT_SCOPE_UNIVERSE_VAL,
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWROUTE_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        33,
        bytes,
    );
    b.push_u32(RTA_TABLE_ATTR, table);
    if prefix_len > 0 {
        b.push_attr(RTA_DST_ATTR, &dst.octets());
    }
    if let Some(gw) = gateway {
        b.push_attr(RTA_GATEWAY_ATTR, &gw.octets());
    }
    if let Some(idx) = oif {
        b.push_i32(RTA_OIF_ATTR, idx);
    }
    if let Some(m) = metric {
        b.push_u32(RTA_PRIORITY_ATTR, m);
    }
    send_recv_netlink(&b.finish()).map(|_| ())
}

pub fn del_static_route_v6(
    dst: Ipv6Addr,
    prefix_len: u8,
    gateway: Option<Ipv6Addr>,
    oif: Option<i32>,
    table: u32,
    metric: Option<u32>,
) -> Result<(), String> {
    validate_managed_table(table)?;
    let msg = RtMsg {
        rtm_family: libc::AF_INET6 as u8,
        rtm_dst_len: prefix_len.min(128),
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT_VAL },
        rtm_protocol: 0,
        rtm_scope: 0,
        rtm_type: RTN_UNICAST_VAL,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut b = NlBuilder::new(RTM_DELROUTE_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 34, bytes);
    b.push_u32(RTA_TABLE_ATTR, table);
    if prefix_len > 0 {
        b.push_attr(RTA_DST_ATTR, &dst.octets());
    }
    if let Some(gw) = gateway {
        b.push_attr(RTA_GATEWAY_ATTR, &gw.octets());
    }
    if let Some(idx) = oif {
        b.push_i32(RTA_OIF_ATTR, idx);
    }
    if let Some(m) = metric {
        b.push_u32(RTA_PRIORITY_ATTR, m);
    }
    match send_recv_netlink_errno(&b.finish()) {
        Ok(_) | Err((Some(libc::ESRCH | libc::ENOENT | libc::ENODEV), _)) => Ok(()),
        Err((_, e)) => Err(e),
    }
}

pub(crate) fn build_neigh_v4_msg(ifindex: i32, ip: Ipv4Addr, mac: [u8; 6]) -> Vec<u8> {
    let msg = NdMsg {
        ndm_family: libc::AF_INET as u8,
        _pad1: 0,
        _pad2: 0,
        ndm_ifindex: ifindex,
        ndm_state: NUD_REACHABLE_VAL,
        ndm_flags: 0,
        ndm_type: RTN_UNICAST_VAL,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const NdMsg as *const u8, mem::size_of::<NdMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWNEIGH_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        35,
        bytes,
    );
    b.push_attr(NDA_DST_ATTR, &ip.octets());
    b.push_attr(NDA_LLADDR_ATTR, &mac);
    b.finish()
}

/// Install or refresh a reachable IPv4 ARP neighbour entry on a LAN interface (used for IPPT `/32`).
pub fn replace_neigh_v4(iface: &str, ifindex: i32, ip: Ipv4Addr, mac: [u8; 6]) -> Result<(), String> {
    validate_lan_iface(iface)?;
    let req = build_neigh_v4_msg(ifindex, ip, mac);
    send_recv_netlink(&req).map(|_| ())
}

/// Forget the hardware address of a LAN device.
pub fn del_neigh_v4(iface: &str, ifindex: i32, ip: Ipv4Addr) -> Result<(), String> {
    validate_lan_iface(iface)?;
    let msg = NdMsg {
        ndm_family: libc::AF_INET as u8,
        _pad1: 0,
        _pad2: 0,
        ndm_ifindex: ifindex,
        ndm_state: 0,
        ndm_flags: 0,
        ndm_type: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const NdMsg as *const u8, mem::size_of::<NdMsg>())
    };
    let mut b = NlBuilder::new(RTM_DELNEIGH_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 36, bytes);
    b.push_attr(NDA_DST_ATTR, &ip.octets());
    match send_recv_netlink_errno(&b.finish()) {
        Ok(_) | Err((Some(libc::ENOENT), _)) => Ok(()),
        Err((_, e)) => Err(e),
    }
}

/// Enable or disable `proxy_arp` on a LAN interface via procfs (zero subprocess forks).
pub fn set_proxy_arp(iface: &str, enabled: bool) -> Result<(), String> {
    validate_lan_iface(iface)?;
    let path = crate::paths::p(&format!("/proc/sys/net/ipv4/conf/{iface}/proxy_arp"));
    std::fs::write(&path, if enabled { "1\n" } else { "0\n" })
        .map_err(|e| format!("write {path}: {e}"))
}

// ── Traffic control (qdiscs), VLAN/WireGuard links, FIB rules & Proxy NDP ────

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QdiscInfo {
    pub ifindex: i32,
    pub kind: String,
    pub handle: u32,
    pub parent: u32,
    pub bytes: u64,
    pub packets: u64,
    pub drops: u32,
    pub overlimits: u32,
    pub qlen: u32,
    pub backlog: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TcMsg {
    tcm_family: u8,
    tcm_pad1: u8,
    tcm_pad2: u16,
    tcm_ifindex: i32,
    tcm_handle: u32,
    tcm_parent: u32,
    tcm_info: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TcRatespec {
    cell_log: u8,
    linklayer: u8,
    overhead: u16,
    cell_align: i16,
    mpu: u16,
    rate: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TcTbfQopt {
    rate: TcRatespec,
    peakrate: TcRatespec,
    limit: u32,
    buffer: u32,
    mtu: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FibRuleHdr {
    family: u8,
    dst_len: u8,
    src_len: u8,
    tos: u8,
    table: u8,
    res1: u8,
    res2: u8,
    action: u8,
    flags: u32,
}

/// Parse `ns_per_tick` (column 1 = `PSCHED_TICKS2NS(1)`) from `/proc/net/psched`
/// (`<t2us_hex> <us2t_hex> <clock_res_hex> <ticks_per_sec_hex>`), defaulting to `64`.
pub(crate) fn parse_psched_ns_per_tick(raw: &str) -> u64 {
    let mut parts = raw.split_whitespace();
    let _t2us = parts.next();
    if let Some(col1) = parts.next()
        && let Ok(ns) = u64::from_str_radix(col1.trim(), 16)
        && ns > 0
    {
        return ns;
    }
    64
}

pub(crate) fn read_psched_ns_per_tick() -> u64 {
    std::fs::read_to_string(crate::paths::p("/proc/net/psched"))
        .ok()
        .map(|s| parse_psched_ns_per_tick(&s))
        .unwrap_or(64)
}

/// Convert a TBF `(rate_bytes_per_sec, burst_bytes)` pair into Linux `psched` ticks
/// matching `psched_l2t_ns(&rate, burst) / PSCHED_TICKS2NS(1)`.
pub(crate) fn psched_l2t_ticks(rate_bytes_per_sec: u64, burst_bytes: u32, ns_per_tick: u64) -> u32 {
    let rate = rate_bytes_per_sec.max(1) as u128;
    let burst = burst_bytes.max(1) as u128;
    let ns_tick = ns_per_tick.max(1) as u128;
    let l2t_ns = burst.saturating_mul(1_000_000_000u128) / rate;
    let ticks = (l2t_ns / ns_tick).max(1);
    u32::try_from(ticks).unwrap_or(u32::MAX)
}

pub(crate) fn build_replace_qdisc_cake_msg(
    ifindex: i32,
    handle: u32,
    parent: u32,
    rate_bytes_per_sec: u64,
    overhead: i32,
    rtt_us: u32,
) -> Vec<u8> {
    let msg = TcMsg {
        tcm_family: libc::AF_UNSPEC as u8,
        tcm_pad1: 0,
        tcm_pad2: 0,
        tcm_ifindex: ifindex,
        tcm_handle: handle,
        tcm_parent: parent,
        tcm_info: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const TcMsg as *const u8, mem::size_of::<TcMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWQDISC_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        40,
        bytes,
    );
    b.push_attr(TCA_KIND_ATTR, b"cake\0");

    let mut opts = Vec::new();
    push_attr_bytes(
        &mut opts,
        TCA_CAKE_BASE_RATE64_ATTR,
        &rate_bytes_per_sec.max(1).to_ne_bytes(),
    );
    push_attr_bytes(
        &mut opts,
        TCA_CAKE_DIFFSERV_MODE_ATTR,
        &CAKE_DIFFSERV_DIFFSERV4.to_ne_bytes(),
    );
    push_attr_bytes(&mut opts, TCA_CAKE_OVERHEAD_ATTR, &overhead.to_ne_bytes());
    push_attr_bytes(&mut opts, TCA_CAKE_RTT_ATTR, &rtt_us.max(1000).to_ne_bytes());
    push_attr_bytes(&mut opts, TCA_CAKE_NAT_ATTR, &1u32.to_ne_bytes());

    b.push_attr(TCA_OPTIONS_ATTR | NLA_F_NESTED_BIT, &opts);
    b.finish()
}

/// Replace/attach a `cake` qdisc via `RTM_NEWQDISC`, preserving kernel errno so callers
/// can fall back cleanly on `EOPNOTSUPP` / `ENOENT` when `sch_cake` is absent.
pub fn replace_qdisc_cake_errno(
    ifindex: i32,
    handle: u32,
    parent: u32,
    rate_bytes_per_sec: u64,
    overhead: i32,
    rtt_us: u32,
) -> Result<(), (Option<i32>, String)> {
    let req = build_replace_qdisc_cake_msg(
        ifindex,
        handle,
        parent,
        rate_bytes_per_sec,
        overhead,
        rtt_us,
    );
    send_recv_netlink_errno(&req).map(|_| ())
}

#[allow(dead_code)]
pub fn replace_qdisc_cake(
    ifindex: i32,
    handle: u32,
    parent: u32,
    rate_bytes_per_sec: u64,
    overhead: i32,
    rtt_us: u32,
) -> Result<(), String> {
    replace_qdisc_cake_errno(ifindex, handle, parent, rate_bytes_per_sec, overhead, rtt_us)
        .map_err(|(_, msg)| msg)
}

pub(crate) fn build_replace_qdisc_tbf_msg(
    ifindex: i32,
    handle: u32,
    parent: u32,
    rate_bytes_per_sec: u64,
    burst_bytes: u32,
    limit_bytes: u32,
    ns_per_tick: u64,
) -> Vec<u8> {
    let rate64 = rate_bytes_per_sec.max(128);
    let burst = burst_bytes.max(1600);
    let limit = limit_bytes.max(burst.saturating_mul(2));
    let buffer_ticks = psched_l2t_ticks(rate64, burst, ns_per_tick);

    let qopt = TcTbfQopt {
        rate: TcRatespec {
            cell_log: 0,
            linklayer: TC_LINKLAYER_ETHERNET,
            overhead: 0,
            cell_align: 0,
            mpu: 0,
            rate: u32::try_from(rate64).unwrap_or(u32::MAX),
        },
        peakrate: TcRatespec::default(),
        limit,
        buffer: buffer_ticks,
        mtu: 0,
    };
    let qopt_bytes = unsafe {
        std::slice::from_raw_parts(
            &qopt as *const TcTbfQopt as *const u8,
            mem::size_of::<TcTbfQopt>(),
        )
    };

    let msg = TcMsg {
        tcm_family: libc::AF_UNSPEC as u8,
        tcm_pad1: 0,
        tcm_pad2: 0,
        tcm_ifindex: ifindex,
        tcm_handle: handle,
        tcm_parent: parent,
        tcm_info: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const TcMsg as *const u8, mem::size_of::<TcMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWQDISC_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        41,
        bytes,
    );
    b.push_attr(TCA_KIND_ATTR, b"tbf\0");

    let mut opts = Vec::new();
    push_attr_bytes(&mut opts, TCA_TBF_PARMS_ATTR, qopt_bytes);
    push_attr_bytes(&mut opts, TCA_TBF_RATE64_ATTR, &rate64.to_ne_bytes());
    push_attr_bytes(&mut opts, TCA_TBF_BURST_ATTR, &burst.to_ne_bytes());

    b.push_attr(TCA_OPTIONS_ATTR | NLA_F_NESTED_BIT, &opts);
    b.finish()
}

pub fn replace_qdisc_tbf(
    ifindex: i32,
    handle: u32,
    parent: u32,
    rate_bytes_per_sec: u64,
    burst_bytes: u32,
    limit_bytes: u32,
) -> Result<(), String> {
    let ns_per_tick = read_psched_ns_per_tick();
    let req = build_replace_qdisc_tbf_msg(
        ifindex,
        handle,
        parent,
        rate_bytes_per_sec,
        burst_bytes,
        limit_bytes,
        ns_per_tick,
    );
    send_recv_netlink(&req).map(|_| ())
}

pub(crate) fn build_replace_qdisc_fq_codel_msg(
    ifindex: i32,
    handle: u32,
    parent: u32,
    target_us: u32,
    interval_us: u32,
    ecn: bool,
    quantum: u32,
) -> Vec<u8> {
    let msg = TcMsg {
        tcm_family: libc::AF_UNSPEC as u8,
        tcm_pad1: 0,
        tcm_pad2: 0,
        tcm_ifindex: ifindex,
        tcm_handle: handle,
        tcm_parent: parent,
        tcm_info: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const TcMsg as *const u8, mem::size_of::<TcMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWQDISC_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        42,
        bytes,
    );
    b.push_attr(TCA_KIND_ATTR, b"fq_codel\0");

    let mut opts = Vec::new();
    push_attr_bytes(&mut opts, TCA_FQ_CODEL_TARGET_ATTR, &target_us.max(500).to_ne_bytes());
    push_attr_bytes(&mut opts, TCA_FQ_CODEL_LIMIT_ATTR, &1024u32.to_ne_bytes());
    push_attr_bytes(
        &mut opts,
        TCA_FQ_CODEL_INTERVAL_ATTR,
        &interval_us.max(target_us.saturating_mul(2)).to_ne_bytes(),
    );
    push_attr_bytes(
        &mut opts,
        TCA_FQ_CODEL_ECN_ATTR,
        &(if ecn { 1u32 } else { 0u32 }).to_ne_bytes(),
    );
    if quantum > 0 {
        push_attr_bytes(&mut opts, TCA_FQ_CODEL_QUANTUM_ATTR, &quantum.to_ne_bytes());
    }

    b.push_attr(TCA_OPTIONS_ATTR | NLA_F_NESTED_BIT, &opts);
    b.finish()
}

pub fn replace_qdisc_fq_codel(
    ifindex: i32,
    handle: u32,
    parent: u32,
    target_us: u32,
    interval_us: u32,
    ecn: bool,
    quantum: u32,
) -> Result<(), String> {
    let req = build_replace_qdisc_fq_codel_msg(
        ifindex,
        handle,
        parent,
        target_us,
        interval_us,
        ecn,
        quantum,
    );
    send_recv_netlink(&req).map(|_| ())
}

pub(crate) fn build_del_root_qdisc_msg(ifindex: i32) -> Vec<u8> {
    let msg = TcMsg {
        tcm_family: libc::AF_UNSPEC as u8,
        tcm_pad1: 0,
        tcm_pad2: 0,
        tcm_ifindex: ifindex,
        tcm_handle: 0,
        tcm_parent: TC_H_ROOT,
        tcm_info: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const TcMsg as *const u8, mem::size_of::<TcMsg>())
    };
    NlBuilder::new(RTM_DELQDISC_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 43, bytes).finish()
}

pub fn del_root_qdisc(ifindex: i32) -> Result<(), String> {
    let req = build_del_root_qdisc_msg(ifindex);
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::ENOENT | libc::ENODEV | libc::EINVAL), _)) => Ok(()),
        Err((_, msg)) => Err(format!("del_root_qdisc(ifindex={ifindex}): {msg}")),
    }
}

pub(crate) fn parse_qdisc_payload(payload: &[u8]) -> Option<QdiscInfo> {
    let hdr_len = mem::size_of::<TcMsg>();
    if payload.len() < hdr_len {
        return None;
    }
    let ifindex = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let handle = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
    let parent = u32::from_ne_bytes([payload[12], payload[13], payload[14], payload[15]]);
    let attrs = parse_attrs(&payload[hdr_len..]);

    let mut kind = String::new();
    let mut bytes = 0u64;
    let mut packets = 0u64;
    let mut drops = 0u32;
    let mut overlimits = 0u32;
    let mut qlen = 0u32;
    let mut backlog = 0u32;
    let mut saw_stats2 = false;

    for (t, v) in attrs {
        match t {
            TCA_KIND_ATTR => {
                kind = String::from_utf8_lossy(v).trim_end_matches('\0').to_string();
            }
            TCA_STATS2_ATTR => {
                saw_stats2 = true;
                for (st, sv) in parse_attrs(v) {
                    match st {
                        TCA_STATS_BASIC_ATTR if sv.len() >= 12 => {
                            bytes = u64::from_ne_bytes(sv[0..8].try_into().unwrap_or([0; 8]));
                            if packets == 0 {
                                packets = u64::from(u32::from_ne_bytes(
                                    sv[8..12].try_into().unwrap_or([0; 4]),
                                ));
                            }
                        }
                        TCA_STATS_PKT64_ATTR if sv.len() >= 8 => {
                            packets = u64::from_ne_bytes(sv[0..8].try_into().unwrap_or([0; 8]));
                        }
                        TCA_STATS_QUEUE_ATTR if sv.len() >= 20 => {
                            qlen = u32::from_ne_bytes(sv[0..4].try_into().unwrap_or([0; 4]));
                            backlog = u32::from_ne_bytes(sv[4..8].try_into().unwrap_or([0; 4]));
                            drops = u32::from_ne_bytes(sv[8..12].try_into().unwrap_or([0; 4]));
                            // sv[12..16] = requeues
                            overlimits = u32::from_ne_bytes(sv[16..20].try_into().unwrap_or([0; 4]));
                        }
                        _ => {}
                    }
                }
            }
            TCA_STATS_ATTR if !saw_stats2 && v.len() >= 36 => {
                bytes = u64::from_ne_bytes(v[0..8].try_into().unwrap_or([0; 8]));
                packets = u64::from(u32::from_ne_bytes(v[8..12].try_into().unwrap_or([0; 4])));
                drops = u32::from_ne_bytes(v[12..16].try_into().unwrap_or([0; 4]));
                overlimits = u32::from_ne_bytes(v[16..20].try_into().unwrap_or([0; 4]));
                // v[20..24] = bps, v[24..28] = pps
                qlen = u32::from_ne_bytes(v[28..32].try_into().unwrap_or([0; 4]));
                backlog = u32::from_ne_bytes(v[32..36].try_into().unwrap_or([0; 4]));
            }
            _ => {}
        }
    }
    if kind.is_empty() {
        return None;
    }
    Some(QdiscInfo {
        ifindex,
        kind,
        handle,
        parent,
        bytes,
        packets,
        drops,
        overlimits,
        qlen,
        backlog,
    })
}

pub fn get_qdiscs(ifindex: i32) -> Result<Vec<QdiscInfo>, String> {
    let msg = TcMsg {
        tcm_family: libc::AF_UNSPEC as u8,
        tcm_pad1: 0,
        tcm_pad2: 0,
        tcm_ifindex: ifindex,
        tcm_handle: 0,
        tcm_parent: 0,
        tcm_info: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const TcMsg as *const u8, mem::size_of::<TcMsg>())
    };
    let req = NlBuilder::new(RTM_GETQDISC_OP, NLM_F_DUMP_BITS, 44, bytes).finish();
    let frames = send_recv_netlink(&req)?;
    Ok(frames
        .into_iter()
        .filter_map(|(t, p)| (t == RTM_NEWQDISC_OP).then(|| parse_qdisc_payload(&p)).flatten())
        .filter(|q| ifindex == 0 || q.ifindex == ifindex)
        .collect())
}

// ── 802.1Q VLAN & WireGuard virtual link creation / deletion ─────────────────

fn validate_virtual_ifname(name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 15 {
        return Err(format!("invalid interface name {name:?} (must be 1..=15 chars)"));
    }
    if !n
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!("invalid characters in interface name {name:?}"));
    }
    if matches!(n, "lo" | "eth0" | "br-lan" | "rmnet_ipa0") {
        return Err(format!("refusing to create/delete protected interface {n}"));
    }
    Ok(())
}

pub(crate) fn build_create_vlan_link_msg(parent_ifindex: i32, name: &str, vlan_id: u16) -> Vec<u8> {
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: 0,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWLINK_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_EXCL_BIT,
        45,
        bytes,
    );
    b.push_u32(IFLA_LINK_ATTR, parent_ifindex as u32);
    let mut ifname = Vec::with_capacity(name.len() + 1);
    ifname.extend_from_slice(name.as_bytes());
    ifname.push(0);
    b.push_attr(IFLA_IFNAME_ATTR, &ifname);

    let mut info_data = Vec::new();
    push_attr_bytes(&mut info_data, IFLA_VLAN_ID_ATTR, &vlan_id.to_ne_bytes());

    let mut link_info = Vec::new();
    push_attr_bytes(&mut link_info, IFLA_INFO_KIND_ATTR, b"vlan\0");
    push_attr_bytes(
        &mut link_info,
        IFLA_INFO_DATA_ATTR | NLA_F_NESTED_BIT,
        &info_data,
    );

    b.push_attr(IFLA_LINKINFO_ATTR | NLA_F_NESTED_BIT, &link_info);
    b.finish()
}

/// Create an 802.1Q VLAN interface `<name>` on `parent_ifindex` with `vlan_id` (`1..=4094`).
/// Idempotent if `<name>` already exists.
pub fn create_vlan_link(
    parent_ifindex: i32,
    name: &str,
    vlan_id: u16,
) -> Result<NetlinkLink, String> {
    validate_virtual_ifname(name)?;
    if !(1..=4094).contains(&vlan_id) {
        return Err(format!("invalid VLAN ID {vlan_id} (expected 1..=4094)"));
    }
    if parent_ifindex <= 0 {
        return Err(format!("invalid parent ifindex {parent_ifindex}"));
    }
    let req = build_create_vlan_link_msg(parent_ifindex, name, vlan_id);
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => {}
        Err((_, msg)) => return Err(format!("create_vlan_link({name}, vid={vlan_id}): {msg}")),
    }
    list_links()?
        .into_iter()
        .find(|l| l.name == name)
        .ok_or_else(|| format!("VLAN link {name} missing after RTM_NEWLINK"))
}

#[allow(dead_code)]
pub(crate) fn build_create_wireguard_link_msg(name: &str) -> Vec<u8> {
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: 0,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWLINK_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_EXCL_BIT,
        46,
        bytes,
    );
    let mut ifname = Vec::with_capacity(name.len() + 1);
    ifname.extend_from_slice(name.as_bytes());
    ifname.push(0);
    b.push_attr(IFLA_IFNAME_ATTR, &ifname);

    let mut link_info = Vec::new();
    push_attr_bytes(&mut link_info, IFLA_INFO_KIND_ATTR, b"wireguard\0");
    b.push_attr(IFLA_LINKINFO_ATTR | NLA_F_NESTED_BIT, &link_info);
    b.finish()
}

/// Create a WireGuard interface `<name>` via pure-Rust `RTM_NEWLINK` (`kind="wireguard"`).
#[allow(dead_code)]
pub fn create_wireguard_link(name: &str) -> Result<NetlinkLink, String> {
    validate_virtual_ifname(name)?;
    let req = build_create_wireguard_link_msg(name);
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => {}
        Err((_, msg)) => return Err(format!("create_wireguard_link({name}): {msg}")),
    }
    list_links()?
        .into_iter()
        .find(|l| l.name == name)
        .ok_or_else(|| format!("WireGuard link {name} missing after RTM_NEWLINK"))
}

/// Build a pure-Rust `RTM_NEWLINK` message creating a `veth` pair (`iface_a` <-> `iface_b`).
pub(crate) fn build_create_veth_pair_msg(iface_a: &str, iface_b: &str) -> Vec<u8> {
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: 0,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let if_bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWLINK_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_EXCL_BIT,
        52,
        if_bytes,
    );
    let mut name_a = Vec::with_capacity(iface_a.len() + 1);
    name_a.extend_from_slice(iface_a.as_bytes());
    name_a.push(0);
    b.push_attr(IFLA_IFNAME_ATTR, &name_a);

    let mut peer_payload = Vec::with_capacity(mem::size_of::<IfInfoMsg>() + iface_b.len() + 8);
    peer_payload.extend_from_slice(if_bytes);
    let mut name_b = Vec::with_capacity(iface_b.len() + 1);
    name_b.extend_from_slice(iface_b.as_bytes());
    name_b.push(0);
    push_attr_bytes(&mut peer_payload, IFLA_IFNAME_ATTR, &name_b);

    let mut info_data = Vec::new();
    push_attr_bytes(
        &mut info_data,
        VETH_INFO_PEER_ATTR | NLA_F_NESTED_BIT,
        &peer_payload,
    );

    let mut link_info = Vec::new();
    push_attr_bytes(&mut link_info, IFLA_INFO_KIND_ATTR, b"veth\0");
    push_attr_bytes(
        &mut link_info,
        IFLA_INFO_DATA_ATTR | NLA_F_NESTED_BIT,
        &info_data,
    );

    b.push_attr(IFLA_LINKINFO_ATTR | NLA_F_NESTED_BIT, &link_info);
    b.finish()
}

/// Create a `veth` interface pair (`iface_a` <-> `iface_b`) via pure-Rust `RTM_NEWLINK`.
pub fn create_veth_pair(iface_a: &str, iface_b: &str) -> Result<(), String> {
    let a = iface_a.trim();
    let b = iface_b.trim();
    validate_virtual_ifname(a)?;
    validate_virtual_ifname(b)?;
    if a == b {
        return Err(format!("veth pair endpoints must differ ({a})"));
    }
    let req = build_create_veth_pair_msg(a, b);
    send_recv_netlink(&req)
        .map(|_| ())
        .map_err(|e| format!("create_veth_pair({a}, {b}): {e}"))
}

/// Delete a virtual link by name (`vlan`, `wireguard`, `clat*`, `veth`, etc.); refuses protected links.
pub fn delete_link_by_name(name: &str) -> Result<(), String> {
    validate_virtual_ifname(name)?;
    let links = list_links()?;
    let Some(link) = links.into_iter().find(|l| l.name == name) else {
        return Ok(());
    };
    let req = build_delete_link_msg(link.ifindex);
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::ENODEV | libc::ENOENT), _)) => Ok(()),
        Err((_, msg)) => Err(format!("delete_link_by_name({name}): {msg}")),
    }
}

/// Bring a virtual interface (e.g. `clat0`, VLAN slice) UP or DOWN by `ifindex`.
pub fn set_virtual_link_up(name: &str, ifindex: i32, up: bool) -> Result<(), String> {
    validate_virtual_ifname(name)?;
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: ifindex,
        ifi_flags: if up { IFF_UP_BIT } else { 0 },
        ifi_change: IFF_UP_BIT,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let req = NlBuilder::new(RTM_NEWLINK_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 47, bytes).finish();
    send_recv_netlink(&req).map(|_| ())
}

/// Set MTU on a virtual interface (e.g. `clat0`, VLAN slice).
pub fn set_virtual_link_mtu(name: &str, ifindex: i32, mtu: u32) -> Result<(), String> {
    validate_virtual_ifname(name)?;
    if !(576..=9216).contains(&mtu) {
        return Err(format!("invalid MTU {mtu}"));
    }
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: ifindex,
        ifi_flags: 0,
        ifi_change: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let mut b = NlBuilder::new(RTM_NEWLINK_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 48, bytes);
    b.push_u32(IFLA_MTU_ATTR, mtu);
    send_recv_netlink(&b.finish()).map(|_| ())
}

/// Replace/add an IPv4 or IPv6 address on a virtual interface (`clat0`, VLAN slice, etc.).
pub fn replace_virtual_addr(
    name: &str,
    ifindex: i32,
    ip: IpAddr,
    prefix_len: u8,
) -> Result<(), String> {
    validate_virtual_ifname(name)?;
    let (family, max_prefix, octets): (u8, u8, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (libc::AF_INET as u8, 32, v4.octets().to_vec()),
        IpAddr::V6(v6) => (libc::AF_INET6 as u8, 128, v6.octets().to_vec()),
    };
    let msg = IfAddrMsg {
        ifa_family: family,
        ifa_prefixlen: prefix_len.min(max_prefix),
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE_VAL,
        ifa_index: ifindex as u32,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfAddrMsg as *const u8, mem::size_of::<IfAddrMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWADDR_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        49,
        bytes,
    );
    b.push_attr(IFA_LOCAL_ATTR, &octets);
    b.push_attr(IFA_ADDRESS_ATTR, &octets);
    match send_recv_netlink_errno(&b.finish()) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => Ok(()),
        Err((_, msg)) => Err(format!("replace_virtual_addr({name}, {ip}/{prefix_len}): {msg}")),
    }
}

// ── Policy routing rules (`RTM_NEWRULE` / `RTM_DELRULE`) ─────────────────────

pub(crate) fn build_iif_rule_msg(
    op: u16,
    flags: u16,
    family: u8,
    iif_name: &str,
    table: u32,
    priority: u32,
) -> Vec<u8> {
    let hdr = FibRuleHdr {
        family,
        dst_len: 0,
        src_len: 0,
        tos: 0,
        table: if table <= 255 {
            table as u8
        } else {
            RT_TABLE_COMPAT_VAL
        },
        res1: 0,
        res2: 0,
        action: FR_ACT_TO_TBL_VAL,
        flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &hdr as *const FibRuleHdr as *const u8,
            mem::size_of::<FibRuleHdr>(),
        )
    };
    let mut b = NlBuilder::new(op, flags, 50, bytes);
    let mut ifname = Vec::with_capacity(iif_name.len() + 1);
    ifname.extend_from_slice(iif_name.as_bytes());
    ifname.push(0);
    b.push_attr(FRA_IIFNAME_ATTR, &ifname);
    b.push_u32(FRA_PRIORITY_ATTR, priority);
    b.push_u32(FRA_TABLE_ATTR, table);
    b.finish()
}

/// Add a policy routing rule `iif <iif_name> lookup <table> pref <priority>`.
pub fn add_iif_rule(family: u8, iif_name: &str, table: u32, priority: u32) -> Result<(), String> {
    validate_managed_table(table)?;
    let n = iif_name.trim();
    if n.is_empty() || n.len() > 15 {
        return Err(format!("invalid iif_name {iif_name:?}"));
    }
    if family != libc::AF_INET as u8 && family != libc::AF_INET6 as u8 {
        return Err(format!("unsupported rule address family {family}"));
    }
    let req = build_iif_rule_msg(
        RTM_NEWRULE_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_EXCL_BIT,
        family,
        n,
        table,
        priority,
    );
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => Ok(()),
        Err((_, msg)) => Err(format!("add_iif_rule({n}, table={table}, pref={priority}): {msg}")),
    }
}

/// Delete a policy routing rule `iif <iif_name> lookup <table> pref <priority>`.
pub fn del_iif_rule(family: u8, iif_name: &str, table: u32, priority: u32) -> Result<(), String> {
    validate_managed_table(table)?;
    let n = iif_name.trim();
    if n.is_empty() || n.len() > 15 {
        return Err(format!("invalid iif_name {iif_name:?}"));
    }
    if family != libc::AF_INET as u8 && family != libc::AF_INET6 as u8 {
        return Err(format!("unsupported rule address family {family}"));
    }
    let req = build_iif_rule_msg(
        RTM_DELRULE_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT,
        family,
        n,
        table,
        priority,
    );
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::ENOENT | libc::ESRCH), _)) => Ok(()),
        Err((_, msg)) => Err(format!("del_iif_rule({n}, table={table}, pref={priority}): {msg}")),
    }
}

// ── Proxy NDP (`RTM_NEWNEIGH` / `RTM_DELNEIGH` with `NTF_PROXY`) ─────────────

pub(crate) fn build_proxy_ndp_neigh_msg(op: u16, flags: u16, ifindex: i32, addr: Ipv6Addr) -> Vec<u8> {
    let msg = NdMsg {
        ndm_family: libc::AF_INET6 as u8,
        _pad1: 0,
        _pad2: 0,
        ndm_ifindex: ifindex,
        ndm_state: NUD_PERMANENT_VAL,
        ndm_flags: NTF_PROXY_VAL,
        ndm_type: RTN_UNICAST_VAL,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const NdMsg as *const u8, mem::size_of::<NdMsg>())
    };
    let mut b = NlBuilder::new(op, flags, 51, bytes);
    b.push_attr(NDA_DST_ATTR, &addr.octets());
    b.finish()
}

/// Install or refresh a permanent IPv6 neighbour entry on `ifindex` (used by CLAT wire loopback selftest).
pub fn replace_neigh_v6(ifindex: i32, addr: Ipv6Addr, mac: [u8; 6]) -> Result<(), String> {
    if ifindex <= 0 {
        return Err(format!("invalid ifindex {ifindex}"));
    }
    let msg = NdMsg {
        ndm_family: libc::AF_INET6 as u8,
        _pad1: 0,
        _pad2: 0,
        ndm_ifindex: ifindex,
        ndm_state: NUD_PERMANENT_VAL,
        ndm_flags: 0,
        ndm_type: RTN_UNICAST_VAL,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const NdMsg as *const u8, mem::size_of::<NdMsg>())
    };
    let mut b = NlBuilder::new(
        RTM_NEWNEIGH_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        53,
        bytes,
    );
    b.push_attr(NDA_DST_ATTR, &addr.octets());
    b.push_attr(NDA_LLADDR_ATTR, &mac);
    send_recv_netlink(&b.finish())
        .map(|_| ())
        .map_err(|e| format!("replace_neigh_v6(ifindex={ifindex}, {addr}): {e}"))
}

/// Install a Proxy NDP neighbor entry (`NTF_PROXY`, `NUD_PERMANENT`) for `addr` on `ifindex`.
pub fn add_proxy_ndp_neigh(ifindex: i32, addr: Ipv6Addr) -> Result<(), String> {
    if ifindex <= 0 {
        return Err(format!("invalid ifindex {ifindex}"));
    }
    let req = build_proxy_ndp_neigh_msg(
        RTM_NEWNEIGH_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
        ifindex,
        addr,
    );
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => Ok(()),
        Err((_, msg)) => Err(format!("add_proxy_ndp_neigh(ifindex={ifindex}, {addr}): {msg}")),
    }
}

/// Remove a Proxy NDP neighbor entry for `addr` on `ifindex`.
pub fn del_proxy_ndp_neigh(ifindex: i32, addr: Ipv6Addr) -> Result<(), String> {
    if ifindex <= 0 {
        return Err(format!("invalid ifindex {ifindex}"));
    }
    let req = build_proxy_ndp_neigh_msg(
        RTM_DELNEIGH_OP,
        NLM_F_REQUEST_BIT | NLM_F_ACK_BIT,
        ifindex,
        addr,
    );
    match send_recv_netlink_errno(&req) {
        Ok(_) | Err((Some(libc::ENOENT | libc::ESRCH | libc::ENODEV), _)) => Ok(()),
        Err((_, msg)) => Err(format!("del_proxy_ndp_neigh(ifindex={ifindex}, {addr}): {msg}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_raw_attr(buf: &mut Vec<u8>, rta_type: u16, val: &[u8]) {
        let len = (4 + val.len()) as u16;
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&rta_type.to_ne_bytes());
        buf.extend_from_slice(val);
        let aligned = align4(buf.len());
        buf.resize(aligned, 0);
    }

    #[test]
    fn guards_refuse_protected_ifaces_and_tables() {
        for bad in ["lo", "eth0", "br-lan", "rmnet_ipa0", "wg-warp", "tap0", "", "a very long interface name"] {
            assert!(validate_managed_iface(bad).is_err(), "{bad}");
        }
        for good in ["rmnet_data0", "rmnet_data15", "wwan0"] {
            assert!(validate_managed_iface(good).is_ok(), "{good}");
        }
        assert!(validate_managed_table(TABLE_LOCAL).is_err());
        assert!(validate_managed_table(TABLE_WARP).is_err());
        assert!(validate_managed_table(0).is_err());
        assert!(validate_managed_table(TABLE_MAIN).is_ok());
    }

    #[test]
    fn parses_rmnet_link_addr_and_route_payloads() {
        let mut link = vec![0u8; mem::size_of::<IfInfoMsg>()];
        link[4..8].copy_from_slice(&17i32.to_ne_bytes());
        link[8..12].copy_from_slice(&(IFF_UP_BIT | IFF_LOWER_UP_BIT).to_ne_bytes());
        push_raw_attr(&mut link, IFLA_IFNAME_ATTR, b"rmnet_data0\0");
        push_raw_attr(&mut link, IFLA_MTU_ATTR, &1500u32.to_ne_bytes());
        let mut info_data = Vec::new();
        push_raw_attr(&mut info_data, IFLA_RMNET_MUX_ID_ATTR, &1u16.to_ne_bytes());
        let mut link_info = Vec::new();
        push_raw_attr(&mut link_info, IFLA_INFO_KIND_ATTR, b"rmnet\0");
        push_raw_attr(&mut link_info, IFLA_INFO_DATA_ATTR, &info_data);
        push_raw_attr(&mut link, IFLA_LINKINFO_ATTR, &link_info);

        let parsed = parse_link_payload(&link).unwrap();
        assert_eq!(parsed.ifindex, 17);
        assert_eq!(parsed.name, "rmnet_data0");
        assert!(parsed.up && parsed.lower_up);
        assert_eq!(parsed.mtu, 1500);
        assert_eq!(parsed.kind.as_deref(), Some("rmnet"));
        assert_eq!(parsed.rmnet_mux_id, Some(1));

        let mut addr = vec![0u8; mem::size_of::<IfAddrMsg>()];
        addr[0] = libc::AF_INET as u8;
        addr[1] = 22;
        addr[3] = 0;
        addr[4..8].copy_from_slice(&5i32.to_ne_bytes());
        push_raw_attr(&mut addr, IFA_LOCAL_ATTR, &[192, 168, 228, 1]);
        let pa = parse_addr_payload(&addr).unwrap();
        assert_eq!(pa.address, "192.168.228.1");
        assert_eq!(pa.prefix_len, 22);

        let mut rt = vec![0u8; mem::size_of::<RtMsg>()];
        rt[0] = libc::AF_INET6 as u8;
        rt[1] = 0;
        rt[4] = TABLE_MAIN as u8;
        rt[7] = RTN_UNICAST_VAL;
        push_raw_attr(&mut rt, RTA_OIF_ATTR, &17i32.to_ne_bytes());
        push_raw_attr(&mut rt, RTA_TABLE_ATTR, &TABLE_MAIN.to_ne_bytes());
        let pr = parse_route_payload(&rt).unwrap();
        assert_eq!(pr.dst, "::/0");
        assert_eq!(pr.oif, Some(17));
        assert_eq!(pr.table, TABLE_MAIN);
    }

    #[test]
    fn builder_sets_total_length_and_4byte_alignment() {
        let msg = [0u8; mem::size_of::<IfInfoMsg>()];
        let mut b = NlBuilder::new(RTM_NEWLINK_OP, NLM_F_REQUEST_BIT | NLM_F_ACK_BIT, 9, &msg);
        b.push_u32(IFLA_MTU_ATTR, 1420);
        let raw = b.finish();
        assert_eq!(raw.len() % 4, 0);
        assert_eq!(u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize, raw.len());
    }

    #[test]
    fn encode_metrics_mtu_and_passthrough_guards_work() {
        let enc = encode_metrics_mtu(1472);
        let attrs = parse_attrs(&enc);
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].0, RTAX_LOCK_ATTR);
        assert_eq!(u32::from_ne_bytes(attrs[0].1.try_into().unwrap()), RTAX_LOCK_MTU_BIT);
        assert_eq!(attrs[1].0, RTAX_MTU_ATTR);
        assert_eq!(u32::from_ne_bytes(attrs[1].1.try_into().unwrap()), 1472);

        assert!(validate_passthrough_bridge("br-lan").is_ok());
        assert!(validate_passthrough_bridge("br-lan2").is_ok());
        for bad in ["", "eth0", "rmnet_data0", "br-wan", "br-lan/1", "lo"] {
            assert!(validate_passthrough_bridge(bad).is_err(), "{bad}");
        }

        let links = vec![
            NetlinkLink {
                ifindex: 18,
                name: "rmnet_data0".into(),
                up: false,
                lower_up: false,
                mtu: 1500,
                kind: Some("rmnet".into()),
                rmnet_mux_id: Some(1),
                master_index: None,
            },
            NetlinkLink {
                ifindex: 19,
                name: "rmnet_data1".into(),
                up: true,
                lower_up: true,
                mtu: 1500,
                kind: Some("rmnet".into()),
                rmnet_mux_id: Some(2),
                master_index: None,
            },
        ];
        assert_eq!(resolve_rmnet_link(&links, "rmnet_data1", 1).unwrap().rmnet_mux_id, Some(2));
        assert_eq!(resolve_rmnet_link(&links, "missing", 2).unwrap().name, "rmnet_data1");
        assert!(resolve_rmnet_link(&links, "missing", 9).is_none());
        let with_zero = [NetlinkLink {
            ifindex: 20,
            name: "rmnet_ipa0".into(),
            up: true,
            lower_up: true,
            mtu: 9216,
            kind: None,
            rmnet_mux_id: Some(0),
            master_index: None,
        }];
        assert!(resolve_rmnet_link(&with_zero, "missing", 0).is_none());
    }

    #[test]
    fn builds_rmnet_create_and_delete_messages_and_enforces_guards() {
        let msg = build_create_rmnet_link_msg(14, "rmnet_data0", 1);
        assert_eq!(msg.len() % 4, 0);
        let nl_hdr_len = mem::size_of::<NlMsgHdr>();
        let if_hdr_len = mem::size_of::<IfInfoMsg>();
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize, msg.len());
        assert_eq!(u16::from_ne_bytes(msg[4..6].try_into().unwrap()), RTM_NEWLINK_OP);
        assert_eq!(
            u16::from_ne_bytes(msg[6..8].try_into().unwrap()),
            NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_EXCL_BIT
        );

        let raw_attrs = &msg[nl_hdr_len + if_hdr_len..];
        let attrs = parse_attrs(raw_attrs);
        let link_attr = attrs.iter().find(|(t, _)| *t == IFLA_LINK_ATTR).unwrap().1;
        assert_eq!(u32::from_ne_bytes(link_attr.try_into().unwrap()), 14);
        let name_attr = attrs.iter().find(|(t, _)| *t == IFLA_IFNAME_ATTR).unwrap().1;
        assert_eq!(name_attr, b"rmnet_data0\0");

        let linkinfo_val = attrs.iter().find(|(t, _)| *t == IFLA_LINKINFO_ATTR).unwrap().1;
        let li_attrs = parse_attrs(linkinfo_val);
        assert_eq!(
            li_attrs.iter().find(|(t, _)| *t == IFLA_INFO_KIND_ATTR).unwrap().1,
            b"rmnet\0"
        );
        let info_data_val = li_attrs.iter().find(|(t, _)| *t == IFLA_INFO_DATA_ATTR).unwrap().1;
        let id_attrs = parse_attrs(info_data_val);
        let mux_val = id_attrs.iter().find(|(t, _)| *t == IFLA_RMNET_MUX_ID_ATTR).unwrap().1;
        assert_eq!(u16::from_ne_bytes(mux_val.try_into().unwrap()), 1);

        let del = build_delete_link_msg(17);
        assert_eq!(u32::from_ne_bytes(del[0..4].try_into().unwrap()) as usize, del.len());
        assert_eq!(u16::from_ne_bytes(del[4..6].try_into().unwrap()), RTM_DELLINK_OP);
        assert_eq!(i32::from_ne_bytes(del[nl_hdr_len + 4..nl_hdr_len + 8].try_into().unwrap()), 17);

        assert!(create_rmnet_link("eth0", "rmnet_data0", 1).is_err());
        assert!(create_rmnet_link("rmnet_ipa0", "eth0", 1).is_err());
        assert!(create_rmnet_link("rmnet_ipa0", "br-lan", 1).is_err());
        assert!(create_rmnet_link("rmnet_ipa0", "rmnet_ipa0", 1).is_err());
        assert!(create_rmnet_link("rmnet_ipa0", "rmnet_data0", 0).is_err());
        assert!(create_rmnet_link("rmnet_ipa0", "rmnet_data0", 255).is_err());
        assert!(delete_rmnet_link("eth0").is_err());
        assert!(delete_rmnet_link("br-lan").is_err());
        assert!(delete_rmnet_link("rmnet_ipa0").is_err());
    }

    #[test]
    fn detect_active_rmnet_wan_requires_up_carrier_and_routable_ip() {
        let mk_link = |ifindex: i32, name: &str, up: bool, lower_up: bool| NetlinkLink {
            ifindex,
            name: name.into(),
            up,
            lower_up,
            mtu: 1500,
            kind: Some("rmnet".into()),
            rmnet_mux_id: Some(1),
            master_index: None,
        };
        let mk_addr = |ifindex: i32, family: i32, addr: &str, prefix_len: u8, scope: u8| NetlinkAddr {
            ifindex,
            family: family as u8,
            address: addr.into(),
            prefix_len,
            scope,
        };

        // Only link-local fe80:: -> None
        let links = vec![mk_link(17, "rmnet_data0", true, true)];
        let addrs = vec![mk_addr(17, libc::AF_INET6, "fe80::1", 64, 253)];
        assert_eq!(detect_active_rmnet_wan(&links, &addrs), None);

        // DOWN link with global IPv4 -> None; eth0 with global IPv4 -> None
        let links2 = vec![
            mk_link(2, "eth0", true, true),
            mk_link(17, "rmnet_data0", false, false),
        ];
        let addrs2 = vec![
            mk_addr(2, libc::AF_INET, "192.168.1.2", 24, 0),
            mk_addr(17, libc::AF_INET, "192.0.0.2", 27, 0),
        ];
        assert_eq!(detect_active_rmnet_wan(&links2, &addrs2), None);

        // UP + LOWER_UP rmnet_data1 with T-Mobile CLAT 192.0.0.2/27 -> Some("rmnet_data1")
        let links3 = vec![
            mk_link(17, "rmnet_data0", true, true),
            mk_link(18, "rmnet_data1", true, true),
        ];
        let addrs3 = vec![
            mk_addr(17, libc::AF_INET6, "fe80::1", 64, 253),
            mk_addr(18, libc::AF_INET, "192.0.0.2", 27, 0),
        ];
        assert_eq!(detect_active_rmnet_wan(&links3, &addrs3).as_deref(), Some("rmnet_data1"));

        // UP + LOWER_UP rmnet_data0 with global IPv6 -> Some("rmnet_data0")
        let addrs4 = vec![mk_addr(17, libc::AF_INET6, "2607:fb90::1", 64, 0)];
        assert_eq!(detect_active_rmnet_wan(&links, &addrs4).as_deref(), Some("rmnet_data0"));
    }

    #[test]
    fn del_default_route_msg_and_guards() {
        let m4 = build_del_default_route_msg(libc::AF_INET as u8, 17, TABLE_MAIN);
        assert_eq!(m4.len() % 4, 0);
        assert_eq!(u16::from_ne_bytes([m4[4], m4[5]]), RTM_DELROUTE_OP);
        let m6 = build_del_default_route_msg(libc::AF_INET6 as u8, 17, TABLE_MAIN);
        assert_eq!(m6.len() % 4, 0);
        assert_eq!(u16::from_ne_bytes([m6[4], m6[5]]), RTM_DELROUTE_OP);
        assert!(del_default_routes("br-lan", 5, TABLE_MAIN).is_err());
        assert!(del_default_routes("rmnet_data0", 17, TABLE_WARP).is_err());
    }

    fn nl_frame(nlmsg_type: u16, payload: &[u8]) -> Vec<u8> {
        NlBuilder::new(nlmsg_type, 0, 0, payload).finish()
    }

    fn link_payload(ifindex: i32, name: &str) -> Vec<u8> {
        let mut link = vec![0u8; mem::size_of::<IfInfoMsg>()];
        link[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        let mut n = name.as_bytes().to_vec();
        n.push(0);
        push_raw_attr(&mut link, IFLA_IFNAME_ATTR, &n);
        link
    }

    #[test]
    fn decodes_event_datagrams_and_attributes_them_to_cellular_ifaces() {
        let mut addr = vec![0u8; mem::size_of::<IfAddrMsg>()];
        addr[0] = libc::AF_INET as u8;
        addr[4..8].copy_from_slice(&17i32.to_ne_bytes());
        push_raw_attr(&mut addr, IFA_LOCAL_ATTR, &[10, 0, 0, 2]);

        let mut rt = vec![0u8; mem::size_of::<RtMsg>()];
        rt[0] = libc::AF_INET as u8;
        rt[7] = RTN_UNICAST_VAL;
        push_raw_attr(&mut rt, RTA_OIF_ATTR, &17i32.to_ne_bytes());

        let mut lan_rt = vec![0u8; mem::size_of::<RtMsg>()];
        lan_rt[0] = libc::AF_INET as u8;
        push_raw_attr(&mut lan_rt, RTA_OIF_ATTR, &3i32.to_ne_bytes());

        // Several messages in one datagram, as the kernel batches them.
        let mut dgram = nl_frame(RTM_NEWLINK_OP, &link_payload(17, "rmnet_data1"));
        dgram.extend(nl_frame(RTM_DELADDR_OP, &addr));
        dgram.extend(nl_frame(RTM_DELROUTE_OP, &rt));
        dgram.extend(nl_frame(RTM_NEWROUTE_OP, &lan_rt));
        dgram.extend(nl_frame(RTM_NEWLINK_OP, &link_payload(3, "br-lan")));
        let evs = parse_event_datagram(&dgram);
        assert_eq!(
            evs,
            vec![
                NetlinkEvent::Link { ifindex: 17, name: "rmnet_data1".into(), deleted: false },
                NetlinkEvent::Addr { ifindex: 17, deleted: true },
                NetlinkEvent::Route { oif: Some(17), deleted: true },
                NetlinkEvent::Route { oif: Some(3), deleted: false },
                NetlinkEvent::Link { ifindex: 3, name: "br-lan".into(), deleted: false },
            ]
        );

        let mut t = CellularIfaceTracker::default();
        let relevant: Vec<bool> = evs.iter().map(|e| t.observe(e)).collect();
        assert_eq!(relevant, vec![true, true, true, false, false]);

        // Seeded from a dump: address loss on a known cellular iface is relevant at once.
        let mut seeded = CellularIfaceTracker::default();
        seeded.seed(&[NetlinkLink {
            ifindex: 17,
            name: "rmnet_data1".into(),
            up: true,
            lower_up: true,
            mtu: 1500,
            kind: Some("rmnet".into()),
            rmnet_mux_id: Some(1),
            master_index: None,
        }]);
        assert!(seeded.observe(&NetlinkEvent::Addr { ifindex: 17, deleted: true }));
        assert!(!seeded.observe(&NetlinkEvent::Addr { ifindex: 3, deleted: true }));
        // After the link is deleted its ifindex is forgotten.
        assert!(seeded.observe(&NetlinkEvent::Link { ifindex: 17, name: "rmnet_data1".into(), deleted: true }));
        assert!(!seeded.observe(&NetlinkEvent::Addr { ifindex: 17, deleted: false }));
        assert!(seeded.observe(&NetlinkEvent::Overflow));

        // Truncated trailing message is ignored, not misparsed.
        let mut cut = nl_frame(RTM_NEWLINK_OP, &link_payload(17, "rmnet_data1"));
        cut.extend_from_slice(&[40, 0, 0, 0, 20, 0]);
        assert_eq!(parse_event_datagram(&cut).len(), 1);
    }

    #[tokio::test]
    async fn event_monitor_reports_live_kernel_link_changes_when_netlink_is_available() {
        // Runs against the host kernel; a sandbox without AF_NETLINK simply has no monitor,
        // which is the documented fallback (callers keep polling).
        let hits = std::sync::Arc::new(AtomicU64::new(0));
        let h2 = std::sync::Arc::clone(&hits);
        let Ok(task) = spawn_event_monitor(move || {
            h2.fetch_add(1, Ordering::Relaxed);
        })
        .await
        else {
            assert!(!event_monitor_active());
            return;
        };
        assert!(event_monitor_active());
        task.abort();
        let _ = task.await;
        assert!(!event_monitor_active(), "aborting the monitor must restore the polling fallback");
    }

    #[test]
    fn rmnet_create_and_update_msgs_encode_qmapv5_flags() {
        let extract_rmnet_flags = |raw: &[u8]| -> Option<(u32, u32)> {
            let payload = &raw[mem::size_of::<NlMsgHdr>() + mem::size_of::<IfInfoMsg>()..];
            for (t, v) in parse_attrs(payload) {
                if t == IFLA_LINKINFO_ATTR {
                    for (it, iv) in parse_attrs(v) {
                        if it == IFLA_INFO_DATA_ATTR {
                            for (dt, dv) in parse_attrs(iv) {
                                if dt == IFLA_RMNET_FLAGS_ATTR && dv.len() == 8 {
                                    let flags = u32::from_ne_bytes([dv[0], dv[1], dv[2], dv[3]]);
                                    let mask = u32::from_ne_bytes([dv[4], dv[5], dv[6], dv[7]]);
                                    return Some((flags, mask));
                                }
                            }
                        }
                    }
                }
            }
            None
        };

        let create_msg = build_create_rmnet_link_msg(9, "rmnet_data0", 1);
        // Factory rmnet_ipa0 children must NOT inject software IFLA_RMNET_FLAGS.
        assert_eq!(extract_rmnet_flags(&create_msg), None);
        assert_eq!(
            RMNET_FLAGS_QMAPV5_DEFAULT,
            RMNET_FLAGS_INGRESS_DEAGGREGATION
                | RMNET_FLAGS_INGRESS_MAP_CKSUMV5
                | RMNET_FLAGS_EGRESS_MAP_CKSUMV5
        );

        let update_msg = build_update_rmnet_flags_msg(
            17,
            RMNET_FLAGS_QMAPV5_DEFAULT,
            RMNET_FLAGS_QMAPV5_DEFAULT,
        );
        assert_eq!(
            extract_rmnet_flags(&update_msg),
            Some((RMNET_FLAGS_QMAPV5_DEFAULT, RMNET_FLAGS_QMAPV5_DEFAULT))
        );
        let ifindex = i32::from_ne_bytes([
            update_msg[mem::size_of::<NlMsgHdr>() + 4],
            update_msg[mem::size_of::<NlMsgHdr>() + 5],
            update_msg[mem::size_of::<NlMsgHdr>() + 6],
            update_msg[mem::size_of::<NlMsgHdr>() + 7],
        ]);
        assert_eq!(ifindex, 17);
    }

    #[test]
    fn lan_iface_guard_and_static_route_neigh_builders() {
        assert!(validate_lan_iface("br-lan").is_ok());
        assert!(validate_lan_iface("eth0").is_ok());
        assert!(validate_lan_iface("lo").is_err());
        assert!(validate_lan_iface("rmnet_data0").is_err());
        assert!(validate_lan_iface("rmnet_ipa0").is_err());

        let rt = build_static_route_v4_msg(
            RTM_NEWROUTE_OP,
            NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
            Ipv4Addr::new(10, 20, 0, 0),
            16,
            Some(Ipv4Addr::new(192, 168, 1, 2)),
            Some(5),
            TABLE_MAIN,
            Some(10),
        );
        let parsed = parse_route_payload(&rt[mem::size_of::<NlMsgHdr>()..]).unwrap();
        assert_eq!(parsed.dst, "10.20.0.0/16");
        assert_eq!(parsed.gateway.as_deref(), Some("192.168.1.2"));
        assert_eq!(parsed.oif, Some(5));
        assert_eq!(parsed.priority, Some(10));

        let neigh = build_neigh_v4_msg(5, Ipv4Addr::new(198, 51, 100, 10), [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(neigh.len() > mem::size_of::<NlMsgHdr>() + mem::size_of::<NdMsg>());
    }

    #[test]
    fn encodes_qdisc_tbf_fq_codel_cake_and_parses_stats2() {
        // Verify psched tick parsing & conversion (`000003e8 00000040 000f4240 3b9aca00` -> 64 ns/tick).
        assert_eq!(parse_psched_ns_per_tick("000003e8 00000040 000f4240 3b9aca00\n"), 64);
        assert_eq!(parse_psched_ns_per_tick(""), 64);
        // 50 Mbps = 6_250_000 B/s, burst 25_000 B => 4 ms = 4_000_000 ns => 62_500 ticks @ 64 ns/tick.
        assert_eq!(psched_l2t_ticks(6_250_000, 25_000, 64), 62_500);

        let nl_hdr = mem::size_of::<NlMsgHdr>();
        let tc_hdr = mem::size_of::<TcMsg>();
        assert_eq!(tc_hdr, 20);
        assert_eq!(mem::size_of::<TcTbfQopt>(), 36);

        // 1. TBF qdisc (rate > 34 Mbps / 64-bit rate + burst + parms)
        let tbf_rate = 12_500_000u64; // 100 Mbps in B/s
        let tbf = build_replace_qdisc_tbf_msg(17, 0x0001_0000, TC_H_ROOT, tbf_rate, 50_000, 100_000, 64);
        assert_eq!(tbf.len() % 4, 0);
        assert_eq!(u32::from_ne_bytes(tbf[0..4].try_into().unwrap()) as usize, tbf.len());
        assert_eq!(u16::from_ne_bytes(tbf[4..6].try_into().unwrap()), RTM_NEWQDISC_OP);
        assert_eq!(i32::from_ne_bytes(tbf[nl_hdr + 4..nl_hdr + 8].try_into().unwrap()), 17);
        assert_eq!(u32::from_ne_bytes(tbf[nl_hdr + 8..nl_hdr + 12].try_into().unwrap()), 0x0001_0000);
        assert_eq!(u32::from_ne_bytes(tbf[nl_hdr + 12..nl_hdr + 16].try_into().unwrap()), TC_H_ROOT);
        let tbf_attrs = parse_attrs(&tbf[nl_hdr + tc_hdr..]);
        assert_eq!(tbf_attrs.iter().find(|(t, _)| *t == TCA_KIND_ATTR).unwrap().1, b"tbf\0");
        let tbf_opts = parse_attrs(tbf_attrs.iter().find(|(t, _)| *t == TCA_OPTIONS_ATTR).unwrap().1);
        let parms = tbf_opts.iter().find(|(t, _)| *t == TCA_TBF_PARMS_ATTR).unwrap().1;
        assert_eq!(parms.len(), 36);
        assert_eq!(u32::from_ne_bytes(parms[24..28].try_into().unwrap()), 100_000); // limit
        assert_eq!(u32::from_ne_bytes(parms[28..32].try_into().unwrap()), 62_500); // buffer ticks
        let r64 = tbf_opts.iter().find(|(t, _)| *t == TCA_TBF_RATE64_ATTR).unwrap().1;
        assert_eq!(u64::from_ne_bytes(r64.try_into().unwrap()), tbf_rate);
        let burst = tbf_opts.iter().find(|(t, _)| *t == TCA_TBF_BURST_ATTR).unwrap().1;
        assert_eq!(u32::from_ne_bytes(burst.try_into().unwrap()), 50_000);

        // 2. fq_codel qdisc
        let fq = build_replace_qdisc_fq_codel_msg(17, 0x0010_0000, 0x0001_0001, 5_000, 50_000, true, 300);
        assert_eq!(fq.len() % 4, 0);
        let fq_attrs = parse_attrs(&fq[nl_hdr + tc_hdr..]);
        assert_eq!(fq_attrs.iter().find(|(t, _)| *t == TCA_KIND_ATTR).unwrap().1, b"fq_codel\0");
        let fq_opts = parse_attrs(fq_attrs.iter().find(|(t, _)| *t == TCA_OPTIONS_ATTR).unwrap().1);
        assert_eq!(
            u32::from_ne_bytes(fq_opts.iter().find(|(t, _)| *t == TCA_FQ_CODEL_TARGET_ATTR).unwrap().1.try_into().unwrap()),
            5_000
        );
        assert_eq!(
            u32::from_ne_bytes(fq_opts.iter().find(|(t, _)| *t == TCA_FQ_CODEL_INTERVAL_ATTR).unwrap().1.try_into().unwrap()),
            50_000
        );
        assert_eq!(
            u32::from_ne_bytes(fq_opts.iter().find(|(t, _)| *t == TCA_FQ_CODEL_ECN_ATTR).unwrap().1.try_into().unwrap()),
            1
        );
        assert_eq!(
            u32::from_ne_bytes(fq_opts.iter().find(|(t, _)| *t == TCA_FQ_CODEL_QUANTUM_ATTR).unwrap().1.try_into().unwrap()),
            300
        );

        // 3. CAKE qdisc
        let cake = build_replace_qdisc_cake_msg(17, 0x0001_0000, TC_H_ROOT, 8_000_000, 18, 45_000);
        assert_eq!(cake.len() % 4, 0);
        let cake_attrs = parse_attrs(&cake[nl_hdr + tc_hdr..]);
        assert_eq!(cake_attrs.iter().find(|(t, _)| *t == TCA_KIND_ATTR).unwrap().1, b"cake\0");
        let cake_opts = parse_attrs(cake_attrs.iter().find(|(t, _)| *t == TCA_OPTIONS_ATTR).unwrap().1);
        assert_eq!(
            u64::from_ne_bytes(cake_opts.iter().find(|(t, _)| *t == TCA_CAKE_BASE_RATE64_ATTR).unwrap().1.try_into().unwrap()),
            8_000_000
        );
        assert_eq!(
            u32::from_ne_bytes(cake_opts.iter().find(|(t, _)| *t == TCA_CAKE_DIFFSERV_MODE_ATTR).unwrap().1.try_into().unwrap()),
            CAKE_DIFFSERV_DIFFSERV4
        );
        assert_eq!(
            i32::from_ne_bytes(cake_opts.iter().find(|(t, _)| *t == TCA_CAKE_OVERHEAD_ATTR).unwrap().1.try_into().unwrap()),
            18
        );
        assert_eq!(
            u32::from_ne_bytes(cake_opts.iter().find(|(t, _)| *t == TCA_CAKE_RTT_ATTR).unwrap().1.try_into().unwrap()),
            45_000
        );
        assert_eq!(
            u32::from_ne_bytes(cake_opts.iter().find(|(t, _)| *t == TCA_CAKE_NAT_ATTR).unwrap().1.try_into().unwrap()),
            1
        );

        // 4. Parse RTM_NEWQDISC stats payload with TCA_STATS2
        let mut qpayload = vec![0u8; tc_hdr];
        qpayload[4..8].copy_from_slice(&17i32.to_ne_bytes());
        qpayload[8..12].copy_from_slice(&0x0001_0000u32.to_ne_bytes());
        qpayload[12..16].copy_from_slice(&TC_H_ROOT.to_ne_bytes());
        push_raw_attr(&mut qpayload, TCA_KIND_ATTR, b"tbf\0");
        let mut stats2 = Vec::new();
        let mut basic = [0u8; 12];
        basic[0..8].copy_from_slice(&987_654u64.to_ne_bytes());
        basic[8..12].copy_from_slice(&1234u32.to_ne_bytes());
        push_raw_attr(&mut stats2, TCA_STATS_BASIC_ATTR, &basic);
        let mut queue = [0u8; 20];
        queue[0..4].copy_from_slice(&3u32.to_ne_bytes()); // qlen
        queue[4..8].copy_from_slice(&4500u32.to_ne_bytes()); // backlog
        queue[8..12].copy_from_slice(&7u32.to_ne_bytes()); // drops
        queue[16..20].copy_from_slice(&19u32.to_ne_bytes()); // overlimits
        push_raw_attr(&mut stats2, TCA_STATS_QUEUE_ATTR, &queue);
        push_raw_attr(&mut qpayload, TCA_STATS2_ATTR | NLA_F_NESTED_BIT, &stats2);
        let qi = parse_qdisc_payload(&qpayload).unwrap();
        assert_eq!(qi.ifindex, 17);
        assert_eq!(qi.kind, "tbf");
        assert_eq!(qi.bytes, 987_654);
        assert_eq!(qi.packets, 1234);
        assert_eq!(qi.drops, 7);
        assert_eq!(qi.overlimits, 19);
        assert_eq!(qi.qlen, 3);
        assert_eq!(qi.backlog, 4500);
    }

    #[test]
    fn words_policy_rules_and_reads_route_details() {
        let mut rule = vec![libc::AF_INET as u8, 0, 24, 0, 254, 0, 0, 1, 0, 0, 0, 0];
        push_attr_bytes(&mut rule, FRA_SRC_ATTR, &[192, 168, 5, 0]);
        push_attr_bytes(&mut rule, FRA_IIFNAME_ATTR, b"eth0.100\0");
        push_attr_bytes(&mut rule, FRA_PRIORITY_ATTR, &2600u32.to_ne_bytes());
        push_attr_bytes(&mut rule, FRA_TABLE_ATTR, &260u32.to_ne_bytes());
        assert_eq!(rule_text(&rule).unwrap(), "2600: from 192.168.5.0/24 iif eth0.100 lookup 260");
        let v6 = [libc::AF_INET6 as u8, 0, 0, 0, 255, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(rule_text(&v6).unwrap(), "IPv6 0: from all lookup local");

        let mut route = vec![libc::AF_INET as u8, 0, 0, 0, 254, 4, 253, RTN_UNICAST_VAL, 0, 0, 0, 0];
        push_attr_bytes(&mut route, RTA_PREFSRC_ATTR, &[10, 0, 0, 2]);
        let mut metrics = Vec::new();
        push_attr_bytes(&mut metrics, RTAX_MTU_ATTR, &1428u32.to_ne_bytes());
        push_attr_bytes(&mut route, RTA_METRICS_ATTR, &metrics);
        let r = parse_route_payload(&route).unwrap();
        assert_eq!((r.protocol, r.scope, r.src.as_deref(), r.mtu), (4, 253, Some("10.0.0.2"), Some(1428)));
    }

    #[test]
    fn encodes_vlan_wireguard_iif_rule_and_proxy_ndp_messages() {
        let nl_hdr = mem::size_of::<NlMsgHdr>();
        let if_hdr = mem::size_of::<IfInfoMsg>();

        // VLAN
        let vlan = build_create_vlan_link_msg(2, "eth0.100", 100);
        assert_eq!(vlan.len() % 4, 0);
        assert_eq!(u16::from_ne_bytes(vlan[4..6].try_into().unwrap()), RTM_NEWLINK_OP);
        let v_attrs = parse_attrs(&vlan[nl_hdr + if_hdr..]);
        assert_eq!(u32::from_ne_bytes(v_attrs.iter().find(|(t, _)| *t == IFLA_LINK_ATTR).unwrap().1.try_into().unwrap()), 2);
        assert_eq!(v_attrs.iter().find(|(t, _)| *t == IFLA_IFNAME_ATTR).unwrap().1, b"eth0.100\0");
        let li = parse_attrs(v_attrs.iter().find(|(t, _)| *t == IFLA_LINKINFO_ATTR).unwrap().1);
        assert_eq!(li.iter().find(|(t, _)| *t == IFLA_INFO_KIND_ATTR).unwrap().1, b"vlan\0");
        let ld = parse_attrs(li.iter().find(|(t, _)| *t == IFLA_INFO_DATA_ATTR).unwrap().1);
        assert_eq!(u16::from_ne_bytes(ld.iter().find(|(t, _)| *t == IFLA_VLAN_ID_ATTR).unwrap().1.try_into().unwrap()), 100);

        // WireGuard
        let wg = build_create_wireguard_link_msg("wg0");
        assert_eq!(wg.len() % 4, 0);
        let wg_attrs = parse_attrs(&wg[nl_hdr + if_hdr..]);
        assert_eq!(wg_attrs.iter().find(|(t, _)| *t == IFLA_IFNAME_ATTR).unwrap().1, b"wg0\0");
        let wg_li = parse_attrs(wg_attrs.iter().find(|(t, _)| *t == IFLA_LINKINFO_ATTR).unwrap().1);
        assert_eq!(wg_li.iter().find(|(t, _)| *t == IFLA_INFO_KIND_ATTR).unwrap().1, b"wireguard\0");

        // FIB rule (FRA_IIFNAME)
        let rule = build_iif_rule_msg(
            RTM_NEWRULE_OP,
            NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_EXCL_BIT,
            libc::AF_INET as u8,
            "eth0.100",
            260,
            2600,
        );
        assert_eq!(rule.len() % 4, 0);
        assert_eq!(u16::from_ne_bytes(rule[4..6].try_into().unwrap()), RTM_NEWRULE_OP);
        let fr_hdr = mem::size_of::<FibRuleHdr>();
        assert_eq!(fr_hdr, 12);
        assert_eq!(rule[nl_hdr], libc::AF_INET as u8);
        assert_eq!(rule[nl_hdr + 4], RT_TABLE_COMPAT_VAL); // table 260 > 255
        assert_eq!(rule[nl_hdr + 7], FR_ACT_TO_TBL_VAL);
        let r_attrs = parse_attrs(&rule[nl_hdr + fr_hdr..]);
        assert_eq!(r_attrs.iter().find(|(t, _)| *t == FRA_IIFNAME_ATTR).unwrap().1, b"eth0.100\0");
        assert_eq!(u32::from_ne_bytes(r_attrs.iter().find(|(t, _)| *t == FRA_PRIORITY_ATTR).unwrap().1.try_into().unwrap()), 2600);
        assert_eq!(u32::from_ne_bytes(r_attrs.iter().find(|(t, _)| *t == FRA_TABLE_ATTR).unwrap().1.try_into().unwrap()), 260);

        // Proxy NDP neighbor (NTF_PROXY | NUD_PERMANENT)
        let target: Ipv6Addr = "2001:db8:1:2::42".parse().unwrap();
        let ndp = build_proxy_ndp_neigh_msg(
            RTM_NEWNEIGH_OP,
            NLM_F_REQUEST_BIT | NLM_F_ACK_BIT | NLM_F_CREATE_BIT | NLM_F_REPLACE_BIT,
            17,
            target,
        );
        assert_eq!(ndp.len() % 4, 0);
        assert_eq!(u16::from_ne_bytes(ndp[4..6].try_into().unwrap()), RTM_NEWNEIGH_OP);
        let nd_hdr = mem::size_of::<NdMsg>();
        assert_eq!(ndp[nl_hdr], libc::AF_INET6 as u8);
        assert_eq!(i32::from_ne_bytes(ndp[nl_hdr + 4..nl_hdr + 8].try_into().unwrap()), 17);
        assert_eq!(u16::from_ne_bytes(ndp[nl_hdr + 8..nl_hdr + 10].try_into().unwrap()), NUD_PERMANENT_VAL);
        assert_eq!(ndp[nl_hdr + 10], NTF_PROXY_VAL);
        let n_attrs = parse_attrs(&ndp[nl_hdr + nd_hdr..]);
        assert_eq!(n_attrs.iter().find(|(t, _)| *t == NDA_DST_ATTR).unwrap().1, &target.octets());

        // Guard checks
        assert!(delete_link_by_name("eth0").is_err());
        assert!(delete_link_by_name("br-lan").is_err());
        assert!(delete_link_by_name("lo").is_err());
        assert!(create_vlan_link(2, "eth0.0", 0).is_err());
        assert!(add_iif_rule(libc::AF_INET as u8, "eth0.100", TABLE_WARP, 2600).is_err());

        // Veth pair encoding & guards
        let veth = build_create_veth_pair_msg("clatw0", "clatw1");
        assert_eq!(veth.len() % 4, 0);
        assert_eq!(u16::from_ne_bytes(veth[4..6].try_into().unwrap()), RTM_NEWLINK_OP);
        let ve_attrs = parse_attrs(&veth[nl_hdr + if_hdr..]);
        assert_eq!(ve_attrs.iter().find(|(t, _)| *t == IFLA_IFNAME_ATTR).unwrap().1, b"clatw0\0");
        let ve_li = parse_attrs(ve_attrs.iter().find(|(t, _)| *t == IFLA_LINKINFO_ATTR).unwrap().1);
        assert_eq!(ve_li.iter().find(|(t, _)| *t == IFLA_INFO_KIND_ATTR).unwrap().1, b"veth\0");
        let ve_ld = parse_attrs(ve_li.iter().find(|(t, _)| *t == IFLA_INFO_DATA_ATTR).unwrap().1);
        let peer_raw = ve_ld.iter().find(|(t, _)| *t == VETH_INFO_PEER_ATTR).unwrap().1;
        assert!(peer_raw.len() > if_hdr);
        let peer_attrs = parse_attrs(&peer_raw[if_hdr..]);
        assert_eq!(peer_attrs.iter().find(|(t, _)| *t == IFLA_IFNAME_ATTR).unwrap().1, b"clatw1\0");
        assert!(create_veth_pair("eth0", "clatw1").is_err());
        assert!(create_veth_pair("clatw0", "clatw0").is_err());

        // VLAN LAN interface allowlist & slice table flush guards
        for ok_lan in ["eth0.100", "eth1.200", "eth2.4094", "br-lan.50", "eth2"] {
            assert!(validate_lan_iface(ok_lan).is_ok(), "{ok_lan}");
        }
        for bad_lan in ["eth0.0", "eth0.4095", "eth0.abc", "eth3.10", "rmnet_data0.10"] {
            assert!(validate_lan_iface(bad_lan).is_err(), "{bad_lan}");
        }
        assert!(flush_table_routes(TABLE_MAIN).is_err());
        assert!(flush_table_routes(TABLE_LOCAL).is_err());
        assert!(flush_table_routes(TABLE_WARP).is_err());
        assert!(flush_table_routes(0).is_err());
        assert!(flush_table_routes(259).is_err());
        assert!(replace_host_route_v4_in_table("rmnet_data0", Ipv4Addr::new(10, 0, 0, 1), 260).is_err());
        assert!(replace_host_route_v4_in_table("eth0.100", Ipv4Addr::new(10, 0, 0, 1), TABLE_WARP).is_err());
    }
}
