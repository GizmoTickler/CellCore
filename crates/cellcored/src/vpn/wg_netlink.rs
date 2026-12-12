//! Pure-Rust RFC 7748 X25519, Base64 key encoding, `NETLINK_ROUTE` WireGuard
//! interface/address/route/rule management, and `NETLINK_GENERIC` `"wireguard"`
//! driver client (`WG_CMD_GET_DEVICE` / `WG_CMD_SET_DEVICE`).
//!
//! Zero external binaries (`/usr/bin/wg`, `ip`) are invoked anywhere in this module.

use std::{
    io, mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

// ── RFC 7748 X25519 (constant-time GF(2^255 - 19)) ─────────────────────────

type Gf = [i64; 16];

const GF_ZERO: Gf = [0; 16];
const GF_ONE: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// `(486662 - 2) / 4 = 121665 = 0x1db41` in radix-2^16 limbs.
const GF_A24: Gf = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const X25519_BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0,
];

#[inline]
fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

#[inline]
fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b.wrapping_sub(1));
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn unpack25519(n: &[u8; 32]) -> Gf {
    let mut o = GF_ZERO;
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    // RFC 7748 §5: mask off the most significant bit of u-coordinate.
    o[15] &= 0x7fff;
    o
}

fn pack25519(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = GF_ZERO;
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

#[inline]
fn add_gf(a: &Gf, b: &Gf) -> Gf {
    let mut o = GF_ZERO;
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

#[inline]
fn sub_gf(a: &Gf, b: &Gf) -> Gf {
    let mut o = GF_ZERO;
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn mul_gf(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = GF_ZERO;
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

#[inline]
fn sq_gf(a: &Gf) -> Gf {
    mul_gf(a, a)
}

fn inv25519(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = sq_gf(&c);
        if a != 2 && a != 4 {
            c = mul_gf(&c, i);
        }
    }
    c
}

/// Constant-time RFC 7748 X25519 scalar multiplication `X25519(scalar, u_coord)`.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x_1 = unpack25519(u_coord);
    let mut x_2 = GF_ONE;
    let mut z_2 = GF_ZERO;
    let mut x_3 = x_1;
    let mut z_3 = GF_ONE;
    let mut swap: i64 = 0;

    for t in (0..255).rev() {
        let k_t = i64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= k_t;
        sel25519(&mut x_2, &mut x_3, swap);
        sel25519(&mut z_2, &mut z_3, swap);
        swap = k_t;

        let a = add_gf(&x_2, &z_2);
        let aa = sq_gf(&a);
        let b = sub_gf(&x_2, &z_2);
        let bb = sq_gf(&b);
        let e = sub_gf(&aa, &bb);
        let c = add_gf(&x_3, &z_3);
        let d = sub_gf(&x_3, &z_3);
        let da = mul_gf(&d, &a);
        let cb = mul_gf(&c, &b);

        x_3 = sq_gf(&add_gf(&da, &cb));
        z_3 = mul_gf(&x_1, &sq_gf(&sub_gf(&da, &cb)));
        x_2 = mul_gf(&aa, &bb);
        z_2 = mul_gf(&e, &add_gf(&aa, &mul_gf(&GF_A24, &e)));
    }

    sel25519(&mut x_2, &mut x_3, swap);
    sel25519(&mut z_2, &mut z_3, swap);

    let inv_z2 = inv25519(&z_2);
    let res = mul_gf(&x_2, &inv_z2);
    pack25519(&res)
}

/// Derive a WireGuard X25519 public key from a 32-byte private key.
pub fn x25519_public_from_private(privkey: &[u8; 32]) -> [u8; 32] {
    x25519(privkey, &X25519_BASEPOINT)
}

/// Generate a fresh WireGuard `(private_key, public_key)` pair via OS CSPRNG (`getrandom`).
pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
    let mut privkey = [0u8; 32];
    getrandom::getrandom(&mut privkey).expect("OS CSPRNG getrandom failed");
    privkey[0] &= 248;
    privkey[31] &= 127;
    privkey[31] |= 64;
    let pubkey = x25519_public_from_private(&privkey);
    (privkey, pubkey)
}

// ── Base64 (standard RFC 4648 alphabet for 32-byte WireGuard keys) ──────────

const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode a 32-byte WireGuard key to canonical 44-character standard Base64.
pub fn key_to_base64(key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(44);
    for chunk in key.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ENC[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ENC[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ENC[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ENC[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decode a 44-character canonical standard Base64 WireGuard key into 32 bytes.
pub fn key_from_base64(s: &str) -> Result<[u8; 32], String> {
    let b = s.trim().as_bytes();
    if b.len() != 44 || b[43] != b'=' {
        return Err("WireGuard key must be 44-char standard Base64 ending in '='".into());
    }
    let mut out = [0u8; 32];
    for i in 0..10 {
        let g = &b[i * 4..i * 4 + 4];
        let v0 = b64_val(g[0]).ok_or("invalid Base64 character in WireGuard key")?;
        let v1 = b64_val(g[1]).ok_or("invalid Base64 character in WireGuard key")?;
        let v2 = b64_val(g[2]).ok_or("invalid Base64 character in WireGuard key")?;
        let v3 = b64_val(g[3]).ok_or("invalid Base64 character in WireGuard key")?;
        let n = (u32::from(v0) << 18)
            | (u32::from(v1) << 12)
            | (u32::from(v2) << 6)
            | u32::from(v3);
        out[i * 3] = ((n >> 16) & 0xff) as u8;
        out[i * 3 + 1] = ((n >> 8) & 0xff) as u8;
        out[i * 3 + 2] = (n & 0xff) as u8;
    }
    let v0 = b64_val(b[40]).ok_or("invalid Base64 character in WireGuard key")?;
    let v1 = b64_val(b[41]).ok_or("invalid Base64 character in WireGuard key")?;
    let v2 = b64_val(b[42]).ok_or("invalid Base64 character in WireGuard key")?;
    if (v2 & 0x03) != 0 {
        return Err("non-canonical trailing bits in Base64 WireGuard key".into());
    }
    let n = (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6);
    out[30] = ((n >> 16) & 0xff) as u8;
    out[31] = ((n >> 8) & 0xff) as u8;
    Ok(out)
}

// ── Public WireGuard Netlink Data Structures ────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgAllowedIp {
    pub ip: IpAddr,
    pub cidr: u8,
}

impl WgAllowedIp {
    pub fn parse_cidr(s: &str) -> Result<Self, String> {
        let (addr_s, prefix_s) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR {s:?}: missing /prefix"))?;
        let ip: IpAddr = addr_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR {s:?}"))?;
        let cidr: u8 = prefix_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid prefix length in CIDR {s:?}"))?;
        let max = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if cidr > max {
            return Err(format!("prefix /{cidr} exceeds max /{max} in {s:?}"));
        }
        Ok(Self { ip, cidr })
    }

    pub fn to_cidr_string(&self) -> String {
        format!("{}/{}", self.ip, self.cidr)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WgPeerInfo {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: u16,
    pub last_handshake_sec: i64,
    pub last_handshake_nsec: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub allowed_ips: Vec<WgAllowedIp>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WgDeviceInfo {
    pub ifindex: u32,
    pub ifname: String,
    pub public_key: Option<[u8; 32]>,
    pub listen_port: u16,
    pub fwmark: u32,
    pub peers: Vec<WgPeerInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WgPeerSet {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub remove_me: bool,
    pub replace_allowedips: bool,
    pub update_only: bool,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: Option<u16>,
    pub allowed_ips: Vec<WgAllowedIp>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WgDeviceSet {
    pub ifname: String,
    pub private_key: Option<[u8; 32]>,
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    pub replace_peers: bool,
    pub peers: Vec<WgPeerSet>,
}

// ── Netlink Protocol Constants ──────────────────────────────────────────────

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_MULTI: u16 = 0x0002;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3FFF;

// Generic Netlink control
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

// WireGuard Generic Netlink (uapi/linux/wireguard.h)
const WG_GENL_NAME: &[u8] = b"wireguard\0";
const WG_GENL_VERSION: u8 = 1;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;

const WGDEVICE_F_REPLACE_PEERS: u32 = 1 << 0;

const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;

const WGPEER_F_REMOVE_ME: u32 = 1 << 0;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 1 << 1;
const WGPEER_F_UPDATE_ONLY: u32 = 1 << 2;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

// RTNETLINK constants for WireGuard links / addrs / routes / rules
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFF_UP: u32 = 1 << 0;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;

const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const RTN_UNREACHABLE: u8 = 7;
const RT_TABLE_COMPAT: u8 = 252;

const FR_ACT_TO_TBL: u8 = 1;
const FIB_RULE_INVERT: u32 = 0x0000_0002;
const FRA_DST: u16 = 1;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;

// ── Low-Level Netlink Framing Helpers ───────────────────────────────────────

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
struct GenlMsgHdr {
    cmd: u8,
    version: u8,
    reserved: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NlAttrHdr {
    nla_len: u16,
    nla_type: u16,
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

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, val: &[u8]) {
    let nla_len = (mem::size_of::<NlAttrHdr>() + val.len()) as u16;
    let hdr = NlAttrHdr { nla_len, nla_type };
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(&hdr as *const NlAttrHdr as *const u8, mem::size_of::<NlAttrHdr>())
    };
    buf.extend_from_slice(hdr_bytes);
    buf.extend_from_slice(val);
    let aligned = align4(buf.len());
    buf.resize(aligned, 0);
}

fn push_nla_cstr(buf: &mut Vec<u8>, nla_type: u16, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    push_nla(buf, nla_type, &bytes);
}

fn start_nlmsg(nlmsg_type: u16, nlmsg_flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + payload.len());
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
    buf
}

fn finish_nlmsg(mut buf: Vec<u8>) -> Vec<u8> {
    let len = buf.len() as u32;
    buf[..4].copy_from_slice(&len.to_ne_bytes());
    buf
}

fn parse_nlas(mut slice: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let hdr_len = mem::size_of::<NlAttrHdr>();
    while slice.len() >= hdr_len {
        let nla_len = u16::from_ne_bytes([slice[0], slice[1]]) as usize;
        let nla_type = u16::from_ne_bytes([slice[2], slice[3]]) & NLA_TYPE_MASK;
        if nla_len < hdr_len || nla_len > slice.len() {
            break;
        }
        out.push((nla_type, &slice[hdr_len..nla_len]));
        let step = align4(nla_len);
        if step >= slice.len() {
            break;
        }
        slice = &slice[step..];
    }
    out
}

fn open_netlink_socket(protocol: libc::c_int) -> Result<OwnedFd, String> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            protocol,
        )
    };
    if raw < 0 {
        return Err(format!("socket(AF_NETLINK, {protocol}): {}", io::Error::last_os_error()));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let tv = libc::timeval {
        tv_sec: 3,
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
        return Err(format!("bind(AF_NETLINK, {protocol}): {}", io::Error::last_os_error()));
    }
    Ok(fd)
}

type NlFrames = Vec<(u16, Vec<u8>)>;
type NlErrno = (Option<i32>, String);

fn nl_roundtrip(protocol: libc::c_int, req: &[u8]) -> Result<NlFrames, NlErrno> {
    let fd = open_netlink_socket(protocol).map_err(|e| (None, e))?;
    let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        let e = io::Error::last_os_error();
        return Err((e.raw_os_error(), format!("sendto(AF_NETLINK): {e}")));
    }

    let hdr_len = mem::size_of::<NlMsgHdr>();
    let mut buf = vec![0u8; 65536];
    let mut frames = Vec::new();
    loop {
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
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
            return Err((e.raw_os_error(), format!("recv(AF_NETLINK): {e}")));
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
                return Err((None, "malformed netlink message length".into()));
            }
            if (nlmsg_flags & NLM_F_MULTI) != 0 {
                saw_multi = true;
            }
            let payload = &slice[hdr_len..nlmsg_len];
            match nlmsg_type {
                NLMSG_DONE => {
                    saw_done = true;
                    break;
                }
                NLMSG_ERROR => {
                    if payload.len() < 4 {
                        return Err((None, "truncated NLMSG_ERROR".into()));
                    }
                    let err_code = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if err_code == 0 {
                        saw_done = true;
                        break;
                    }
                    let raw = -err_code;
                    return Err((Some(raw), io::Error::from_raw_os_error(raw).to_string()));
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

// ── Generic Netlink WireGuard Encoding / Decoding ───────────────────────────

fn encode_sockaddr(addr: SocketAddr) -> Vec<u8> {
    match addr {
        SocketAddr::V4(v4) => {
            let mut out = vec![0u8; 16];
            out[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            out[2..4].copy_from_slice(&v4.port().to_be_bytes());
            out[4..8].copy_from_slice(&v4.ip().octets());
            out
        }
        SocketAddr::V6(v6) => {
            let mut out = vec![0u8; 28];
            out[0..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
            out[2..4].copy_from_slice(&v6.port().to_be_bytes());
            out[4..8].copy_from_slice(&v6.flowinfo().to_be_bytes());
            out[8..24].copy_from_slice(&v6.ip().octets());
            out[24..28].copy_from_slice(&v6.scope_id().to_ne_bytes());
            out
        }
    }
}

fn decode_sockaddr(raw: &[u8]) -> Option<SocketAddr> {
    if raw.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([raw[0], raw[1]]) as i32;
    match family {
        libc::AF_INET if raw.len() >= 8 => {
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if raw.len() >= 28 => {
            let port = u16::from_be_bytes([raw[2], raw[3]]);
            let flowinfo = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let octets: [u8; 16] = raw[8..24].try_into().ok()?;
            let scope_id = u32::from_ne_bytes([raw[24], raw[25], raw[26], raw[27]]);
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                flowinfo,
                scope_id,
            )))
        }
        _ => None,
    }
}

pub(crate) fn build_get_family_msg() -> Vec<u8> {
    let genl = GenlMsgHdr {
        cmd: CTRL_CMD_GETFAMILY,
        version: 1,
        reserved: 0,
    };
    let genl_bytes = unsafe {
        std::slice::from_raw_parts(&genl as *const GenlMsgHdr as *const u8, mem::size_of::<GenlMsgHdr>())
    };
    let mut msg = start_nlmsg(GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, 1, genl_bytes);
    push_nla(&mut msg, CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME);
    finish_nlmsg(msg)
}

pub(crate) fn build_wg_get_device_msg(family_id: u16, ifname: &str) -> Vec<u8> {
    let genl = GenlMsgHdr {
        cmd: WG_CMD_GET_DEVICE,
        version: WG_GENL_VERSION,
        reserved: 0,
    };
    let genl_bytes = unsafe {
        std::slice::from_raw_parts(&genl as *const GenlMsgHdr as *const u8, mem::size_of::<GenlMsgHdr>())
    };
    let mut msg = start_nlmsg(family_id, NLM_F_REQUEST | NLM_F_DUMP, 2, genl_bytes);
    push_nla_cstr(&mut msg, WGDEVICE_A_IFNAME, ifname);
    finish_nlmsg(msg)
}

pub(crate) fn build_wg_set_device_msg(family_id: u16, cfg: &WgDeviceSet) -> Vec<u8> {
    let genl = GenlMsgHdr {
        cmd: WG_CMD_SET_DEVICE,
        version: WG_GENL_VERSION,
        reserved: 0,
    };
    let genl_bytes = unsafe {
        std::slice::from_raw_parts(&genl as *const GenlMsgHdr as *const u8, mem::size_of::<GenlMsgHdr>())
    };
    let mut msg = start_nlmsg(family_id, NLM_F_REQUEST | NLM_F_ACK, 3, genl_bytes);
    push_nla_cstr(&mut msg, WGDEVICE_A_IFNAME, &cfg.ifname);
    if cfg.replace_peers {
        push_nla(&mut msg, WGDEVICE_A_FLAGS, &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes());
    }
    if let Some(privkey) = &cfg.private_key {
        push_nla(&mut msg, WGDEVICE_A_PRIVATE_KEY, privkey);
    }
    if let Some(port) = cfg.listen_port {
        push_nla(&mut msg, WGDEVICE_A_LISTEN_PORT, &port.to_ne_bytes());
    }
    if let Some(fwmark) = cfg.fwmark {
        push_nla(&mut msg, WGDEVICE_A_FWMARK, &fwmark.to_ne_bytes());
    }
    if !cfg.peers.is_empty() {
        let mut peers_buf = Vec::new();
        for (idx, peer) in cfg.peers.iter().enumerate() {
            let mut pbuf = Vec::new();
            push_nla(&mut pbuf, WGPEER_A_PUBLIC_KEY, &peer.public_key);
            if let Some(psk) = &peer.preshared_key {
                push_nla(&mut pbuf, WGPEER_A_PRESHARED_KEY, psk);
            }
            let mut pflags = 0u32;
            if peer.remove_me {
                pflags |= WGPEER_F_REMOVE_ME;
            }
            if peer.replace_allowedips {
                pflags |= WGPEER_F_REPLACE_ALLOWEDIPS;
            }
            if peer.update_only {
                pflags |= WGPEER_F_UPDATE_ONLY;
            }
            if pflags != 0 {
                push_nla(&mut pbuf, WGPEER_A_FLAGS, &pflags.to_ne_bytes());
            }
            if let Some(ep) = peer.endpoint {
                push_nla(&mut pbuf, WGPEER_A_ENDPOINT, &encode_sockaddr(ep));
            }
            if let Some(ka) = peer.persistent_keepalive {
                push_nla(&mut pbuf, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, &ka.to_ne_bytes());
            }
            if !peer.allowed_ips.is_empty() {
                let mut ips_buf = Vec::new();
                for (ip_idx, aip) in peer.allowed_ips.iter().enumerate() {
                    let mut ibuf = Vec::new();
                    match aip.ip {
                        IpAddr::V4(v4) => {
                            push_nla(&mut ibuf, WGALLOWEDIP_A_FAMILY, &(libc::AF_INET as u16).to_ne_bytes());
                            push_nla(&mut ibuf, WGALLOWEDIP_A_IPADDR, &v4.octets());
                        }
                        IpAddr::V6(v6) => {
                            push_nla(&mut ibuf, WGALLOWEDIP_A_FAMILY, &(libc::AF_INET6 as u16).to_ne_bytes());
                            push_nla(&mut ibuf, WGALLOWEDIP_A_IPADDR, &v6.octets());
                        }
                    }
                    push_nla(&mut ibuf, WGALLOWEDIP_A_CIDR_MASK, &[aip.cidr]);
                    push_nla(&mut ips_buf, (ip_idx as u16) | NLA_F_NESTED, &ibuf);
                }
                push_nla(&mut pbuf, WGPEER_A_ALLOWEDIPS | NLA_F_NESTED, &ips_buf);
            }
            push_nla(&mut peers_buf, (idx as u16) | NLA_F_NESTED, &pbuf);
        }
        push_nla(&mut msg, WGDEVICE_A_PEERS | NLA_F_NESTED, &peers_buf);
    }
    finish_nlmsg(msg)
}

fn parse_allowed_ip_nla(data: &[u8]) -> Option<WgAllowedIp> {
    let mut family: Option<u16> = None;
    let mut ip_bytes: Option<&[u8]> = None;
    let mut cidr: Option<u8> = None;
    for (t, v) in parse_nlas(data) {
        match t {
            WGALLOWEDIP_A_FAMILY if v.len() >= 2 => {
                family = Some(u16::from_ne_bytes([v[0], v[1]]));
            }
            WGALLOWEDIP_A_IPADDR => {
                ip_bytes = Some(v);
            }
            WGALLOWEDIP_A_CIDR_MASK if !v.is_empty() => {
                cidr = Some(v[0]);
            }
            _ => {}
        }
    }
    let raw = ip_bytes?;
    let ip = match family? as i32 {
        libc::AF_INET if raw.len() >= 4 => IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])),
        libc::AF_INET6 if raw.len() >= 16 => {
            let arr: [u8; 16] = raw[..16].try_into().ok()?;
            IpAddr::V6(Ipv6Addr::from(arr))
        }
        _ => return None,
    };
    Some(WgAllowedIp { ip, cidr: cidr? })
}

fn parse_peer_nla(data: &[u8]) -> Option<WgPeerInfo> {
    let mut p = WgPeerInfo::default();
    let mut has_pub = false;
    for (t, v) in parse_nlas(data) {
        match t {
            WGPEER_A_PUBLIC_KEY if v.len() == 32 => {
                p.public_key.copy_from_slice(v);
                has_pub = true;
            }
            WGPEER_A_PRESHARED_KEY if v.len() == 32 => {
                if v.iter().any(|&b| b != 0) {
                    let mut psk = [0u8; 32];
                    psk.copy_from_slice(v);
                    p.preshared_key = Some(psk);
                }
            }
            WGPEER_A_ENDPOINT => {
                p.endpoint = decode_sockaddr(v);
            }
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL if v.len() >= 2 => {
                p.persistent_keepalive = u16::from_ne_bytes([v[0], v[1]]);
            }
            WGPEER_A_LAST_HANDSHAKE_TIME if v.len() >= 16 => {
                p.last_handshake_sec = i64::from_ne_bytes(v[0..8].try_into().ok()?);
                p.last_handshake_nsec = i64::from_ne_bytes(v[8..16].try_into().ok()?);
            }
            WGPEER_A_RX_BYTES if v.len() >= 8 => {
                p.rx_bytes = u64::from_ne_bytes(v[0..8].try_into().ok()?);
            }
            WGPEER_A_TX_BYTES if v.len() >= 8 => {
                p.tx_bytes = u64::from_ne_bytes(v[0..8].try_into().ok()?);
            }
            WGPEER_A_ALLOWEDIPS => {
                for (_, item) in parse_nlas(v) {
                    if let Some(aip) = parse_allowed_ip_nla(item) {
                        p.allowed_ips.push(aip);
                    }
                }
            }
            _ => {}
        }
    }
    has_pub.then_some(p)
}

/// Parse one or more `WG_CMD_GET_DEVICE` Generic Netlink response payloads (after `NlMsgHdr`).
pub(crate) fn parse_wg_device_frames(frames: &[Vec<u8>]) -> Result<WgDeviceInfo, String> {
    if frames.is_empty() {
        return Err("empty WireGuard netlink response".into());
    }
    let genl_len = mem::size_of::<GenlMsgHdr>();
    let mut dev = WgDeviceInfo::default();
    for frame in frames {
        if frame.len() < genl_len {
            continue;
        }
        for (t, v) in parse_nlas(&frame[genl_len..]) {
            match t {
                WGDEVICE_A_IFINDEX if v.len() >= 4 => {
                    dev.ifindex = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
                }
                WGDEVICE_A_IFNAME => {
                    dev.ifname = String::from_utf8_lossy(v).trim_end_matches('\0').to_string();
                }
                WGDEVICE_A_PUBLIC_KEY if v.len() == 32 => {
                    if v.iter().any(|&b| b != 0) {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(v);
                        dev.public_key = Some(pk);
                    }
                }
                WGDEVICE_A_LISTEN_PORT if v.len() >= 2 => {
                    dev.listen_port = u16::from_ne_bytes([v[0], v[1]]);
                }
                WGDEVICE_A_FWMARK if v.len() >= 4 => {
                    dev.fwmark = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
                }
                WGDEVICE_A_PEERS => {
                    for (_, peer_bytes) in parse_nlas(v) {
                        if let Some(peer) = parse_peer_nla(peer_bytes) {
                            // Kernel multipart dumps may split a peer's AllowedIPs across frames.
                            if let Some(existing) =
                                dev.peers.iter_mut().find(|p| p.public_key == peer.public_key)
                            {
                                existing.allowed_ips.extend(peer.allowed_ips);
                                if peer.endpoint.is_some() {
                                    existing.endpoint = peer.endpoint;
                                }
                                if peer.last_handshake_sec > existing.last_handshake_sec {
                                    existing.last_handshake_sec = peer.last_handshake_sec;
                                    existing.last_handshake_nsec = peer.last_handshake_nsec;
                                }
                                if peer.rx_bytes > existing.rx_bytes {
                                    existing.rx_bytes = peer.rx_bytes;
                                }
                                if peer.tx_bytes > existing.tx_bytes {
                                    existing.tx_bytes = peer.tx_bytes;
                                }
                            } else {
                                dev.peers.push(peer);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(dev)
}

// ── Public Generic Netlink WireGuard API ────────────────────────────────────

/// Resolve the kernel Generic Netlink family ID for `"wireguard"`.
pub fn resolve_wg_family_id() -> Result<u16, String> {
    let req = build_get_family_msg();
    let frames = nl_roundtrip(libc::NETLINK_GENERIC, &req).map_err(|(_, m)| m)?;
    let genl_len = mem::size_of::<GenlMsgHdr>();
    for (_, payload) in frames {
        if payload.len() < genl_len {
            continue;
        }
        for (t, v) in parse_nlas(&payload[genl_len..]) {
            if t == CTRL_ATTR_FAMILY_ID && v.len() >= 2 {
                return Ok(u16::from_ne_bytes([v[0], v[1]]));
            }
        }
    }
    Err("kernel WireGuard Generic Netlink family not found".into())
}

/// True if the running kernel exposes the `"wireguard"` Generic Netlink family (`CONFIG_WIREGUARD=y/m`).
pub fn is_kernel_wireguard_available() -> bool {
    resolve_wg_family_id().is_ok()
}

/// Query live WireGuard device and peer telemetry via `WG_CMD_GET_DEVICE`.
pub fn wg_get_device(ifname: &str) -> Result<WgDeviceInfo, String> {
    validate_wg_ifname(ifname)?;
    let family_id = resolve_wg_family_id()?;
    let req = build_wg_get_device_msg(family_id, ifname);
    let frames = nl_roundtrip(libc::NETLINK_GENERIC, &req)
        .map_err(|(_, m)| format!("WG_CMD_GET_DEVICE({ifname}): {m}"))?;
    let payloads: Vec<Vec<u8>> = frames.into_iter().map(|(_, p)| p).collect();
    parse_wg_device_frames(&payloads)
}

/// Configure a WireGuard kernel device and its peers via `WG_CMD_SET_DEVICE`.
pub fn wg_set_device(cfg: &WgDeviceSet) -> Result<(), String> {
    validate_wg_ifname(&cfg.ifname)?;
    let family_id = resolve_wg_family_id()?;
    let req = build_wg_set_device_msg(family_id, cfg);
    nl_roundtrip(libc::NETLINK_GENERIC, &req)
        .map(|_| ())
        .map_err(|(_, m)| format!("WG_CMD_SET_DEVICE({}): {m}", cfg.ifname))
}

// ── Pure-Rust RTNETLINK Helpers for WireGuard Interfaces ────────────────────

/// Allowlist for WireGuard interface names mutated by this module (`warp`, `wg0`..`wg3`).
pub fn validate_wg_ifname(ifname: &str) -> Result<(), String> {
    match ifname {
        "warp" | "wg0" | "wg1" | "wg2" | "wg3" => Ok(()),
        _ => Err(format!("refusing non-WireGuard interface {ifname:?}")),
    }
}

pub fn get_wg_ifindex(ifname: &str) -> Result<Option<i32>, String> {
    validate_wg_ifname(ifname)?;
    let links = crate::netlink::list_links()?;
    Ok(links.into_iter().find(|l| l.name == ifname).map(|l| l.ifindex))
}

pub(crate) fn build_create_wg_link_msg(ifname: &str) -> Vec<u8> {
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
    let mut buf = start_nlmsg(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        10,
        bytes,
    );
    push_nla_cstr(&mut buf, IFLA_IFNAME, ifname);
    let mut link_info = Vec::new();
    push_nla(&mut link_info, IFLA_INFO_KIND, b"wireguard\0");
    push_nla(&mut buf, IFLA_LINKINFO | NLA_F_NESTED, &link_info);
    finish_nlmsg(buf)
}

/// Create a kernel WireGuard interface (`IFLA_INFO_KIND = "wireguard"`) via `RTM_NEWLINK`.
/// Idempotent if the interface already exists; returns its `ifindex`.
pub fn create_wg_link(ifname: &str) -> Result<i32, String> {
    validate_wg_ifname(ifname)?;
    if let Some(idx) = get_wg_ifindex(ifname)? {
        return Ok(idx);
    }
    let req = build_create_wg_link_msg(ifname);
    match nl_roundtrip(libc::NETLINK_ROUTE, &req) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => {}
        Err((_, msg)) => return Err(format!("create wireguard link {ifname}: {msg}")),
    }
    get_wg_ifindex(ifname)?.ok_or_else(|| format!("wireguard link {ifname} missing after RTM_NEWLINK"))
}

/// Delete a kernel WireGuard interface via `RTM_DELLINK`. Idempotent if absent.
pub fn delete_wg_link(ifname: &str) -> Result<(), String> {
    validate_wg_ifname(ifname)?;
    let Some(ifindex) = get_wg_ifindex(ifname)? else {
        return Ok(());
    };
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
    let req = finish_nlmsg(start_nlmsg(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, 11, bytes));
    match nl_roundtrip(libc::NETLINK_ROUTE, &req) {
        Ok(_) | Err((Some(libc::ENODEV), _)) => Ok(()),
        Err((_, msg)) => Err(format!("delete wireguard link {ifname}: {msg}")),
    }
}

/// Set MTU and administrative UP/DOWN state on a WireGuard interface via `RTM_NEWLINK`.
pub fn set_wg_link_mtu_and_up(ifname: &str, mtu: u32, up: bool) -> Result<(), String> {
    validate_wg_ifname(ifname)?;
    if !(1280..=9216).contains(&mtu) {
        return Err(format!("invalid WireGuard MTU {mtu}"));
    }
    let ifindex = get_wg_ifindex(ifname)?
        .ok_or_else(|| format!("wireguard interface {ifname} not found"))?;
    let msg = IfInfoMsg {
        ifi_family: libc::AF_UNSPEC as u8,
        _pad: 0,
        ifi_type: 0,
        ifi_index: ifindex,
        ifi_flags: if up { IFF_UP } else { 0 },
        ifi_change: IFF_UP,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfInfoMsg as *const u8, mem::size_of::<IfInfoMsg>())
    };
    let mut buf = start_nlmsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 12, bytes);
    push_nla(&mut buf, IFLA_MTU, &mtu.to_ne_bytes());
    nl_roundtrip(libc::NETLINK_ROUTE, &finish_nlmsg(buf))
        .map(|_| ())
        .map_err(|(_, m)| format!("set {ifname} mtu={mtu} up={up}: {m}"))
}

/// Flush all global IPv4/IPv6 addresses on a WireGuard interface via `RTM_DELADDR`.
pub fn flush_wg_addrs(ifname: &str) -> Result<(), String> {
    validate_wg_ifname(ifname)?;
    let Some(ifindex) = get_wg_ifindex(ifname)? else {
        return Ok(());
    };
    let addrs = crate::netlink::list_addrs()?;
    for a in addrs {
        if a.ifindex != ifindex || a.scope >= 253 {
            continue;
        }
        let Ok(ip) = a.address.parse::<IpAddr>() else {
            continue;
        };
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
        let mut buf = start_nlmsg(RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK, 13, bytes);
        push_nla(&mut buf, IFA_LOCAL, &octets);
        push_nla(&mut buf, IFA_ADDRESS, &octets);
        let _ = nl_roundtrip(libc::NETLINK_ROUTE, &finish_nlmsg(buf));
    }
    Ok(())
}

/// Add/replace an IPv4 or IPv6 address on a WireGuard interface via `RTM_NEWADDR`.
pub fn add_wg_addr(ifname: &str, ip: IpAddr, prefix_len: u8) -> Result<(), String> {
    validate_wg_ifname(ifname)?;
    let ifindex = get_wg_ifindex(ifname)?
        .ok_or_else(|| format!("wireguard interface {ifname} not found"))?;
    let (family, max_prefix, octets): (u8, u8, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (libc::AF_INET as u8, 32, v4.octets().to_vec()),
        IpAddr::V6(v6) => (libc::AF_INET6 as u8, 128, v6.octets().to_vec()),
    };
    let msg = IfAddrMsg {
        ifa_family: family,
        ifa_prefixlen: prefix_len.min(max_prefix),
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE,
        ifa_index: ifindex as u32,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const IfAddrMsg as *const u8, mem::size_of::<IfAddrMsg>())
    };
    let mut buf = start_nlmsg(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        14,
        bytes,
    );
    push_nla(&mut buf, IFA_LOCAL, &octets);
    push_nla(&mut buf, IFA_ADDRESS, &octets);
    nl_roundtrip(libc::NETLINK_ROUTE, &finish_nlmsg(buf))
        .map(|_| ())
        .map_err(|(_, m)| format!("add addr {ip}/{prefix_len} on {ifname}: {m}"))
}

/// Zero host bits beyond `prefix_len` so `RTA_DST` / `FRA_DST` are canonical network prefixes.
pub(crate) fn mask_ip_prefix(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = if prefix_len == 0 {
                0u32
            } else if prefix_len >= 32 {
                u32::MAX
            } else {
                !0u32 << (32 - prefix_len)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = if prefix_len == 0 {
                0u128
            } else if prefix_len >= 128 {
                u128::MAX
            } else {
                !0u128 << (128 - prefix_len)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// Add/replace a device-only unicast route (`dst/prefix_len dev <ifname> table <table>`) via `RTM_NEWROUTE`.
pub fn replace_wg_route(ifname: &str, dst: IpAddr, prefix_len: u8, table: u32) -> Result<(), String> {
    validate_wg_ifname(ifname)?;
    let ifindex = get_wg_ifindex(ifname)?
        .ok_or_else(|| format!("wireguard interface {ifname} not found"))?;
    let masked = mask_ip_prefix(dst, prefix_len);
    let (family, max_prefix, octets): (u8, u8, Vec<u8>) = match masked {
        IpAddr::V4(v4) => (libc::AF_INET as u8, 32, v4.octets().to_vec()),
        IpAddr::V6(v6) => (libc::AF_INET6 as u8, 128, v6.octets().to_vec()),
    };
    let dst_len = prefix_len.min(max_prefix);
    let msg = RtMsg {
        rtm_family: family,
        rtm_dst_len: dst_len,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT },
        rtm_protocol: RTPROT_STATIC,
        rtm_scope: if family as i32 == libc::AF_INET {
            RT_SCOPE_LINK
        } else {
            RT_SCOPE_UNIVERSE
        },
        rtm_type: RTN_UNICAST,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut buf = start_nlmsg(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        15,
        bytes,
    );
    push_nla(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    if dst_len > 0 {
        push_nla(&mut buf, RTA_DST, &octets);
    }
    push_nla(&mut buf, RTA_OIF, &ifindex.to_ne_bytes());
    nl_roundtrip(libc::NETLINK_ROUTE, &finish_nlmsg(buf))
        .map(|_| ())
        .map_err(|(_, m)| format!("replace route {masked}/{dst_len} dev {ifname} table {table}: {m}"))
}

/// Install an IPv6 `unreachable ::/0` route in `table` via `RTM_NEWROUTE` (used to prevent silent IPv6 leaks).
pub fn replace_wg_unreachable_route_v6(table: u32) -> Result<(), String> {
    let msg = RtMsg {
        rtm_family: libc::AF_INET6 as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT },
        rtm_protocol: RTPROT_STATIC,
        rtm_scope: RT_SCOPE_UNIVERSE,
        rtm_type: RTN_UNREACHABLE,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut buf = start_nlmsg(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        16,
        bytes,
    );
    push_nla(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    nl_roundtrip(libc::NETLINK_ROUTE, &finish_nlmsg(buf))
        .map(|_| ())
        .map_err(|(_, m)| format!("replace unreachable ::/0 table {table}: {m}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WgTableRouteEntry {
    pub family: u8,
    pub dst_len: u8,
    pub table: u32,
    pub rtm_type: u8,
    pub dst: Option<Vec<u8>>,
    pub oif: Option<i32>,
}

pub(crate) fn parse_wg_table_route_payload(payload: &[u8]) -> Option<WgTableRouteEntry> {
    let hdr_len = mem::size_of::<RtMsg>();
    if payload.len() < hdr_len {
        return None;
    }
    let family = payload[0];
    let dst_len = payload[1];
    let rtm_table = u32::from(payload[4]);
    let rtm_type = payload[7];
    if !matches!(rtm_type, RTN_UNICAST | RTN_UNREACHABLE) {
        return None;
    }
    let mut table = rtm_table;
    let mut dst: Option<Vec<u8>> = None;
    let mut oif: Option<i32> = None;
    for (t, v) in parse_nlas(&payload[hdr_len..]) {
        match t {
            RTA_TABLE if v.len() >= 4 => {
                table = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            RTA_DST => {
                dst = Some(v.to_vec());
            }
            RTA_OIF if v.len() >= 4 => {
                oif = Some(i32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
            }
            _ => {}
        }
    }
    Some(WgTableRouteEntry {
        family,
        dst_len,
        table,
        rtm_type,
        dst,
        oif,
    })
}

pub(crate) fn build_del_wg_route_msg(entry: &WgTableRouteEntry) -> Vec<u8> {
    let msg = RtMsg {
        rtm_family: entry.family,
        rtm_dst_len: entry.dst_len,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if entry.table <= 255 {
            entry.table as u8
        } else {
            RT_TABLE_COMPAT
        },
        rtm_protocol: 0,
        rtm_scope: 0,
        rtm_type: entry.rtm_type,
        rtm_flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&msg as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
    };
    let mut buf = start_nlmsg(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, 17, bytes);
    push_nla(&mut buf, RTA_TABLE, &entry.table.to_ne_bytes());
    if entry.dst_len > 0
        && let Some(ref octets) = entry.dst
    {
        push_nla(&mut buf, RTA_DST, octets);
    }
    if entry.rtm_type == RTN_UNICAST
        && let Some(oif) = entry.oif
    {
        push_nla(&mut buf, RTA_OIF, &oif.to_ne_bytes());
    }
    finish_nlmsg(buf)
}

/// Flush all `RTN_UNICAST` and `RTN_UNREACHABLE` routes in a dedicated WireGuard
/// routing table (`table >= 51820`).
pub fn flush_wg_table_routes(table: u32, family: Option<u8>) -> Result<(), String> {
    if table < 51820 {
        return Err(format!("refusing to flush non-WireGuard routing table {table}"));
    }
    let dump_hdr = RtMsg {
        rtm_family: family.unwrap_or(libc::AF_UNSPEC as u8),
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: 0,
        rtm_protocol: 0,
        rtm_scope: 0,
        rtm_type: 0,
        rtm_flags: 0,
    };
    let dump_bytes = unsafe {
        std::slice::from_raw_parts(
            &dump_hdr as *const RtMsg as *const u8,
            mem::size_of::<RtMsg>(),
        )
    };
    let dump_req = finish_nlmsg(start_nlmsg(
        RTM_GETROUTE,
        NLM_F_REQUEST | NLM_F_DUMP,
        21,
        dump_bytes,
    ));
    let frames = nl_roundtrip(libc::NETLINK_ROUTE, &dump_req).map_err(|(_, m)| m)?;
    for (msg_type, payload) in frames {
        if msg_type != RTM_NEWROUTE {
            continue;
        }
        let Some(entry) = parse_wg_table_route_payload(&payload) else {
            continue;
        };
        if entry.table != table || family.is_some_and(|f| entry.family != f) {
            continue;
        }
        let del_req = build_del_wg_route_msg(&entry);
        let _ = nl_roundtrip(libc::NETLINK_ROUTE, &del_req);
    }
    Ok(())
}

pub(crate) fn build_wg_dst_rule_msg(
    dst: IpAddr,
    prefix_len: u8,
    priority: u32,
    table: u32,
) -> Vec<u8> {
    let masked = mask_ip_prefix(dst, prefix_len);
    let (family, max_prefix, octets): (u8, u8, Vec<u8>) = match masked {
        IpAddr::V4(v4) => (libc::AF_INET as u8, 32, v4.octets().to_vec()),
        IpAddr::V6(v6) => (libc::AF_INET6 as u8, 128, v6.octets().to_vec()),
    };
    let dst_len = prefix_len.min(max_prefix);
    let hdr = FibRuleHdr {
        family,
        dst_len,
        src_len: 0,
        tos: 0,
        table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT },
        res1: 0,
        res2: 0,
        action: FR_ACT_TO_TBL,
        flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&hdr as *const FibRuleHdr as *const u8, mem::size_of::<FibRuleHdr>())
    };
    let mut buf = start_nlmsg(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        22,
        bytes,
    );
    push_nla(&mut buf, FRA_PRIORITY, &priority.to_ne_bytes());
    if dst_len > 0 {
        push_nla(&mut buf, FRA_DST, &octets);
    }
    push_nla(&mut buf, FRA_TABLE, &table.to_ne_bytes());
    finish_nlmsg(buf)
}

/// Add a destination policy rule `pref <priority> to <dst>/<prefix_len> lookup <table>` via `RTM_NEWRULE`.
pub fn add_wg_dst_rule(dst: IpAddr, prefix_len: u8, priority: u32, table: u32) -> Result<(), String> {
    let req = build_wg_dst_rule_msg(dst, prefix_len, priority, table);
    match nl_roundtrip(libc::NETLINK_ROUTE, &req) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => Ok(()),
        Err((_, m)) => Err(format!("add dst rule pref {priority} to {dst}/{prefix_len}: {m}")),
    }
}

/// Add a policy rule `pref <priority> [not] fwmark <fwmark>/<fwmark> lookup <table>` via `RTM_NEWRULE`.
pub fn add_wg_fwmark_rule(
    family: u8,
    priority: u32,
    fwmark: u32,
    table: u32,
    invert: bool,
) -> Result<(), String> {
    let hdr = FibRuleHdr {
        family,
        dst_len: 0,
        src_len: 0,
        tos: 0,
        table: if table <= 255 { table as u8 } else { RT_TABLE_COMPAT },
        res1: 0,
        res2: 0,
        action: FR_ACT_TO_TBL,
        flags: if invert { FIB_RULE_INVERT } else { 0 },
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&hdr as *const FibRuleHdr as *const u8, mem::size_of::<FibRuleHdr>())
    };
    let mut buf = start_nlmsg(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        18,
        bytes,
    );
    push_nla(&mut buf, FRA_PRIORITY, &priority.to_ne_bytes());
    push_nla(&mut buf, FRA_FWMARK, &fwmark.to_ne_bytes());
    push_nla(&mut buf, FRA_FWMASK, &fwmark.to_ne_bytes());
    push_nla(&mut buf, FRA_TABLE, &table.to_ne_bytes());
    match nl_roundtrip(libc::NETLINK_ROUTE, &finish_nlmsg(buf)) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => Ok(()),
        Err((_, m)) => Err(format!("add fwmark rule pref {priority}: {m}")),
    }
}

/// Add a `suppress_prefixlength 0 lookup main` rule via `RTM_NEWRULE` (standard `wg-quick` LAN preservation).
pub fn add_wg_suppress_main_rule(family: u8, priority: u32) -> Result<(), String> {
    let hdr = FibRuleHdr {
        family,
        dst_len: 0,
        src_len: 0,
        tos: 0,
        table: crate::netlink::TABLE_MAIN as u8,
        res1: 0,
        res2: 0,
        action: FR_ACT_TO_TBL,
        flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&hdr as *const FibRuleHdr as *const u8, mem::size_of::<FibRuleHdr>())
    };
    let mut buf = start_nlmsg(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        19,
        bytes,
    );
    push_nla(&mut buf, FRA_PRIORITY, &priority.to_ne_bytes());
    push_nla(&mut buf, FRA_SUPPRESS_PREFIXLEN, &0u32.to_ne_bytes());
    push_nla(&mut buf, FRA_TABLE, &crate::netlink::TABLE_MAIN.to_ne_bytes());
    match nl_roundtrip(libc::NETLINK_ROUTE, &finish_nlmsg(buf)) {
        Ok(_) | Err((Some(libc::EEXIST), _)) => Ok(()),
        Err((_, m)) => Err(format!("add suppress_prefixlength rule pref {priority}: {m}")),
    }
}

/// Delete all policy rules at `priority` for `family` via `RTM_DELRULE`. Idempotent on `ENOENT`.
pub fn del_wg_rule_by_priority(family: u8, priority: u32) -> Result<(), String> {
    let hdr = FibRuleHdr {
        family,
        dst_len: 0,
        src_len: 0,
        tos: 0,
        table: 0,
        res1: 0,
        res2: 0,
        action: 0,
        flags: 0,
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&hdr as *const FibRuleHdr as *const u8, mem::size_of::<FibRuleHdr>())
    };
    let mut buf = start_nlmsg(RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, 20, bytes);
    push_nla(&mut buf, FRA_PRIORITY, &priority.to_ne_bytes());
    let req = finish_nlmsg(buf);
    // Split tunnels can install multiple `to <cidr>` rules sharing the slot's base priority;
    // keep deleting at this priority until the kernel reports ENOENT.
    for _ in 0..256 {
        match nl_roundtrip(libc::NETLINK_ROUTE, &req) {
            Ok(_) => continue,
            Err((Some(libc::ENOENT), _)) => return Ok(()),
            Err((_, m)) => return Err(format!("del rule pref {priority}: {m}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_32(s: &str) -> [u8; 32] {
        let v = hex::decode(s).expect("valid hex");
        v.try_into().expect("32 bytes")
    }

    #[test]
    fn rfc7748_section_6_1_diffie_hellman_vectors() {
        // Official RFC 7748 §6.1 test vectors for X25519
        let alice_priv = hex_to_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_expected =
            hex_to_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv = hex_to_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_expected =
            hex_to_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_expected =
            hex_to_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let alice_pub = x25519_public_from_private(&alice_priv);
        let bob_pub = x25519_public_from_private(&bob_priv);
        assert_eq!(alice_pub, alice_pub_expected, "Alice public key mismatch");
        assert_eq!(bob_pub, bob_pub_expected, "Bob public key mismatch");

        let shared_a = x25519(&alice_priv, &bob_pub);
        let shared_b = x25519(&bob_priv, &alice_pub);
        assert_eq!(shared_a, shared_expected, "Alice shared secret mismatch");
        assert_eq!(shared_b, shared_expected, "Bob shared secret mismatch");
    }

    #[test]
    fn rfc7748_section_5_2_test_vectors() {
        // Vector 1
        let k1 = hex_to_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 = hex_to_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let out1 = hex_to_32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519(&k1, &u1), out1);

        // Vector 2 (includes high bit set on u-coordinate to test MSB masking)
        let k2 = hex_to_32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u2 = hex_to_32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let out2 = hex_to_32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        assert_eq!(x25519(&k2, &u2), out2);
    }

    #[test]
    fn keypair_and_base64_roundtrip() {
        let (priv_k, pub_k) = generate_keypair();
        assert_eq!(priv_k[0] & 0x07, 0, "private key must be clamped");
        assert_eq!(priv_k[31] & 0xc0, 0x40, "private key high bits must be clamped");
        assert_eq!(x25519_public_from_private(&priv_k), pub_k);

        let b64_priv = key_to_base64(&priv_k);
        let b64_pub = key_to_base64(&pub_k);
        assert_eq!(b64_priv.len(), 44);
        assert!(crate::vpn::validate::is_wg_key(&b64_priv));
        assert!(crate::vpn::validate::is_wg_key(&b64_pub));
        assert_eq!(key_from_base64(&b64_priv).unwrap(), priv_k);
        assert_eq!(key_from_base64(&b64_pub).unwrap(), pub_k);

        // Reject malformed keys
        assert!(key_from_base64("short").is_err());
        assert!(key_from_base64("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyB=").is_err());
    }

    #[test]
    fn wg_set_device_binary_encoding() {
        let (priv_k, _) = generate_keypair();
        let (_, peer_pub) = generate_keypair();
        let psk = [0x5au8; 32];
        let cfg = WgDeviceSet {
            ifname: "wg0".into(),
            private_key: Some(priv_k),
            listen_port: Some(51820),
            fwmark: Some(0x0100_0000),
            replace_peers: true,
            peers: vec![WgPeerSet {
                public_key: peer_pub,
                preshared_key: Some(psk),
                remove_me: false,
                replace_allowedips: true,
                update_only: false,
                endpoint: Some("198.51.100.10:51820".parse().unwrap()),
                persistent_keepalive: Some(25),
                allowed_ips: vec![
                    WgAllowedIp::parse_cidr("0.0.0.0/0").unwrap(),
                    WgAllowedIp::parse_cidr("2001:db8::/32").unwrap(),
                ],
            }],
        };

        let msg = build_wg_set_device_msg(0x23, &cfg);
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize, msg.len());
        assert_eq!(u16::from_ne_bytes(msg[4..6].try_into().unwrap()), 0x23);
        let genl_off = mem::size_of::<NlMsgHdr>();
        assert_eq!(msg[genl_off], WG_CMD_SET_DEVICE);
        assert_eq!(msg[genl_off + 1], WG_GENL_VERSION);

        let attrs = parse_nlas(&msg[genl_off + mem::size_of::<GenlMsgHdr>()..]);
        assert!(attrs.iter().any(|(t, v)| *t == WGDEVICE_A_IFNAME && *v == b"wg0\0"));
        assert!(attrs.iter().any(|(t, v)| *t == WGDEVICE_A_PRIVATE_KEY && *v == priv_k));
        assert!(attrs.iter().any(|(t, v)| *t == WGDEVICE_A_LISTEN_PORT && *v == 51820u16.to_ne_bytes()));
        assert!(attrs.iter().any(|(t, v)| *t == WGDEVICE_A_FWMARK && *v == 0x0100_0000u32.to_ne_bytes()));
        let peers_nla = attrs.iter().find(|(t, _)| *t == WGDEVICE_A_PEERS).expect("peers attr").1;
        let peer_items = parse_nlas(peers_nla);
        assert_eq!(peer_items.len(), 1);
        let parsed_peer = parse_peer_nla(peer_items[0].1).expect("parse peer");
        assert_eq!(parsed_peer.public_key, peer_pub);
        assert_eq!(parsed_peer.preshared_key, Some(psk));
        assert_eq!(parsed_peer.endpoint, Some("198.51.100.10:51820".parse().unwrap()));
        assert_eq!(parsed_peer.persistent_keepalive, 25);
        assert_eq!(parsed_peer.allowed_ips.len(), 2);
        assert_eq!(parsed_peer.allowed_ips[0].to_cidr_string(), "0.0.0.0/0");
        assert_eq!(parsed_peer.allowed_ips[1].to_cidr_string(), "2001:db8::/32");
    }

    #[test]
    fn wg_get_device_binary_parsing_multipart() {
        let dev_pub = [0x11u8; 32];
        let peer_pub = [0x22u8; 32];
        let ep_v6: SocketAddr = "[2001:db8::1]:51820".parse().unwrap();

        let build_frame = |allowed_cidr: &str, rx: u64, tx: u64, hs_sec: i64| -> Vec<u8> {
            let mut frame = Vec::new();
            let genl = GenlMsgHdr {
                cmd: WG_CMD_GET_DEVICE,
                version: WG_GENL_VERSION,
                reserved: 0,
            };
            frame.extend_from_slice(unsafe {
                std::slice::from_raw_parts(&genl as *const GenlMsgHdr as *const u8, mem::size_of::<GenlMsgHdr>())
            });
            push_nla(&mut frame, WGDEVICE_A_IFINDEX, &7u32.to_ne_bytes());
            push_nla_cstr(&mut frame, WGDEVICE_A_IFNAME, "warp");
            push_nla(&mut frame, WGDEVICE_A_PUBLIC_KEY, &dev_pub);
            push_nla(&mut frame, WGDEVICE_A_LISTEN_PORT, &51820u16.to_ne_bytes());
            push_nla(&mut frame, WGDEVICE_A_FWMARK, &0x0100_0000u32.to_ne_bytes());

            let aip = WgAllowedIp::parse_cidr(allowed_cidr).unwrap();
            let mut ibuf = Vec::new();
            match aip.ip {
                IpAddr::V4(v4) => {
                    push_nla(&mut ibuf, WGALLOWEDIP_A_FAMILY, &(libc::AF_INET as u16).to_ne_bytes());
                    push_nla(&mut ibuf, WGALLOWEDIP_A_IPADDR, &v4.octets());
                }
                IpAddr::V6(v6) => {
                    push_nla(&mut ibuf, WGALLOWEDIP_A_FAMILY, &(libc::AF_INET6 as u16).to_ne_bytes());
                    push_nla(&mut ibuf, WGALLOWEDIP_A_IPADDR, &v6.octets());
                }
            }
            push_nla(&mut ibuf, WGALLOWEDIP_A_CIDR_MASK, &[aip.cidr]);
            let mut ips_buf = Vec::new();
            push_nla(&mut ips_buf, NLA_F_NESTED, &ibuf);

            let mut pbuf = Vec::new();
            push_nla(&mut pbuf, WGPEER_A_PUBLIC_KEY, &peer_pub);
            push_nla(&mut pbuf, WGPEER_A_ENDPOINT, &encode_sockaddr(ep_v6));
            push_nla(&mut pbuf, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, &25u16.to_ne_bytes());
            let mut ts = [0u8; 16];
            ts[0..8].copy_from_slice(&hs_sec.to_ne_bytes());
            ts[8..16].copy_from_slice(&123_456i64.to_ne_bytes());
            push_nla(&mut pbuf, WGPEER_A_LAST_HANDSHAKE_TIME, &ts);
            push_nla(&mut pbuf, WGPEER_A_RX_BYTES, &rx.to_ne_bytes());
            push_nla(&mut pbuf, WGPEER_A_TX_BYTES, &tx.to_ne_bytes());
            push_nla(&mut pbuf, WGPEER_A_ALLOWEDIPS | NLA_F_NESTED, &ips_buf);

            let mut peers_buf = Vec::new();
            push_nla(&mut peers_buf, NLA_F_NESTED, &pbuf);
            push_nla(&mut frame, WGDEVICE_A_PEERS | NLA_F_NESTED, &peers_buf);
            frame
        };

        let f1 = build_frame("0.0.0.0/0", 1048576, 524288, 1_763_450_000);
        let f2 = build_frame("::/0", 1048576, 524288, 1_763_450_000);
        let info = parse_wg_device_frames(&[f1, f2]).expect("parse multipart");
        assert_eq!(info.ifindex, 7);
        assert_eq!(info.ifname, "warp");
        assert_eq!(info.public_key, Some(dev_pub));
        assert_eq!(info.listen_port, 51820);
        assert_eq!(info.fwmark, 0x0100_0000);
        assert_eq!(info.peers.len(), 1);
        let p = &info.peers[0];
        assert_eq!(p.public_key, peer_pub);
        assert_eq!(p.endpoint, Some(ep_v6));
        assert_eq!(p.persistent_keepalive, 25);
        assert_eq!(p.last_handshake_sec, 1_763_450_000);
        assert_eq!(p.rx_bytes, 1_048_576);
        assert_eq!(p.tx_bytes, 524_288);
        assert_eq!(p.allowed_ips.len(), 2);
        assert_eq!(p.allowed_ips[0].to_cidr_string(), "0.0.0.0/0");
        assert_eq!(p.allowed_ips[1].to_cidr_string(), "::/0");
    }

    #[test]
    fn create_wg_link_message_contains_wireguard_kind() {
        let msg = build_create_wg_link_msg("wg1");
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize, msg.len());
        let off = mem::size_of::<NlMsgHdr>() + mem::size_of::<IfInfoMsg>();
        let attrs = parse_nlas(&msg[off..]);
        assert!(attrs.iter().any(|(t, v)| *t == IFLA_IFNAME && *v == b"wg1\0"));
        let linkinfo = attrs.iter().find(|(t, _)| *t == IFLA_LINKINFO).unwrap().1;
        let sub = parse_nlas(linkinfo);
        assert!(sub.iter().any(|(t, v)| *t == IFLA_INFO_KIND && *v == b"wireguard\0"));
    }

    #[test]
    fn wg_dst_rule_binary_encoding_v4_and_v6() {
        // Host bits in 10.66.1.99/24 must be masked to 10.66.1.0/24.
        let v4_msg = build_wg_dst_rule_msg(IpAddr::V4(Ipv4Addr::new(10, 66, 1, 99)), 24, 1430, 51830);
        assert_eq!(u32::from_ne_bytes(v4_msg[0..4].try_into().unwrap()) as usize, v4_msg.len());
        assert_eq!(u16::from_ne_bytes(v4_msg[4..6].try_into().unwrap()), RTM_NEWRULE);
        let hdr_off = mem::size_of::<NlMsgHdr>();
        assert_eq!(v4_msg[hdr_off], libc::AF_INET as u8);
        assert_eq!(v4_msg[hdr_off + 1], 24);
        assert_eq!(v4_msg[hdr_off + 4], RT_TABLE_COMPAT);
        assert_eq!(v4_msg[hdr_off + 7], FR_ACT_TO_TBL);
        let attrs = parse_nlas(&v4_msg[hdr_off + mem::size_of::<FibRuleHdr>()..]);
        assert!(attrs.iter().any(|(t, v)| *t == FRA_PRIORITY && *v == 1430u32.to_ne_bytes()));
        assert!(attrs.iter().any(|(t, v)| *t == FRA_DST && *v == [10, 66, 1, 0]));
        assert!(attrs.iter().any(|(t, v)| *t == FRA_TABLE && *v == 51830u32.to_ne_bytes()));

        let v6_ip: Ipv6Addr = "fd00:10:20::1234".parse().unwrap();
        let v6_expected: Ipv6Addr = "fd00:10:20::".parse().unwrap();
        let v6_msg = build_wg_dst_rule_msg(IpAddr::V6(v6_ip), 48, 1440, 51831);
        assert_eq!(v6_msg[hdr_off], libc::AF_INET6 as u8);
        assert_eq!(v6_msg[hdr_off + 1], 48);
        let v6_attrs = parse_nlas(&v6_msg[hdr_off + mem::size_of::<FibRuleHdr>()..]);
        assert!(v6_attrs.iter().any(|(t, v)| *t == FRA_DST && *v == v6_expected.octets()));
        assert!(v6_attrs.iter().any(|(t, v)| *t == FRA_TABLE && *v == 51831u32.to_ne_bytes()));
    }

    #[test]
    fn flush_route_parser_and_delete_builder_handle_unicast_and_unreachable() {
        let make_rt_payload = |family: u8, dst_len: u8, rtm_type: u8, table: u32, dst: Option<&[u8]>, oif: Option<i32>| -> Vec<u8> {
            let hdr = RtMsg {
                rtm_family: family,
                rtm_dst_len: dst_len,
                rtm_src_len: 0,
                rtm_tos: 0,
                rtm_table: RT_TABLE_COMPAT,
                rtm_protocol: RTPROT_STATIC,
                rtm_scope: RT_SCOPE_UNIVERSE,
                rtm_type,
                rtm_flags: 0,
            };
            let mut payload = unsafe {
                std::slice::from_raw_parts(&hdr as *const RtMsg as *const u8, mem::size_of::<RtMsg>())
            }
            .to_vec();
            push_nla(&mut payload, RTA_TABLE, &table.to_ne_bytes());
            if let Some(d) = dst {
                push_nla(&mut payload, RTA_DST, d);
            }
            if let Some(i) = oif {
                push_nla(&mut payload, RTA_OIF, &i.to_ne_bytes());
            }
            payload
        };

        // 1. Unicast route in table 51830
        let uni_payload = make_rt_payload(libc::AF_INET as u8, 24, RTN_UNICAST, 51830, Some(&[10, 77, 0, 0]), Some(9));
        let uni = parse_wg_table_route_payload(&uni_payload).expect("unicast parsed");
        assert_eq!(uni.rtm_type, RTN_UNICAST);
        assert_eq!(uni.table, 51830);
        let uni_del = build_del_wg_route_msg(&uni);
        let rt_off = mem::size_of::<NlMsgHdr>();
        assert_eq!(u16::from_ne_bytes(uni_del[4..6].try_into().unwrap()), RTM_DELROUTE);
        assert_eq!(uni_del[rt_off + 7], RTN_UNICAST);
        let uni_attrs = parse_nlas(&uni_del[rt_off + mem::size_of::<RtMsg>()..]);
        assert!(uni_attrs.iter().any(|(t, v)| *t == RTA_TABLE && *v == 51830u32.to_ne_bytes()));
        assert!(uni_attrs.iter().any(|(t, v)| *t == RTA_DST && *v == [10, 77, 0, 0]));
        assert!(uni_attrs.iter().any(|(t, v)| *t == RTA_OIF && *v == 9i32.to_ne_bytes()));

        // 2. IPv6 unreachable ::/0 leak-block route in table 51830
        let unreach_payload = make_rt_payload(libc::AF_INET6 as u8, 0, RTN_UNREACHABLE, 51830, None, Some(1));
        let unreach = parse_wg_table_route_payload(&unreach_payload).expect("unreachable parsed");
        assert_eq!(unreach.rtm_type, RTN_UNREACHABLE);
        assert_eq!(unreach.dst_len, 0);
        let unreach_del = build_del_wg_route_msg(&unreach);
        assert_eq!(unreach_del[rt_off], libc::AF_INET6 as u8);
        assert_eq!(unreach_del[rt_off + 1], 0);
        assert_eq!(unreach_del[rt_off + 7], RTN_UNREACHABLE);
        let unreach_attrs = parse_nlas(&unreach_del[rt_off + mem::size_of::<RtMsg>()..]);
        assert!(unreach_attrs.iter().any(|(t, v)| *t == RTA_TABLE && *v == 51830u32.to_ne_bytes()));
        assert!(!unreach_attrs.iter().any(|(t, _)| *t == RTA_OIF), "unreachable delete must not pin RTA_OIF");
    }
}
