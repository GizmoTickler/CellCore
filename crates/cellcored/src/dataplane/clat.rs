//! Pure-Rust stateless `464XLAT` (`CLAT`, RFC 6877 / RFC 7915 / RFC 8781 / RFC 7050).
//!
//! Runs directly on `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`) with zero external binaries
//! (`clatd`/`tayga`/`ip` are never spawned). Opt-in default `mode = "off"` ensures
//! production dual-stack routers are never touched unless explicitly enabled.

use std::{
    fs, io, mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use axum::{Json, Router, extract::State, response::Response, routing::get};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::{
    admin::{audit, bad, mutate_lock, ok, server},
    http::HttpCtx,
    netlink::{self, TABLE_MAIN},
    state::{AppState, atomic_write, mono_ms},
};

pub const CLAT_CONFIG_PATH: &str = "/etc/cellcore/clat.json";
pub const CLAT_LOCAL_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 2);
pub const CLAT_LOCAL_V4_PREFIX: u8 = 29;
pub const WELL_KNOWN_NAT64_PREFIX: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

const IPV4ONLY_ARPA_A: [u8; 4] = [192, 0, 0, 170];
const IPV4ONLY_ARPA_B: [u8; 4] = [192, 0, 0, 171];

const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
const TUNSETIFF_REQ: u32 = 0x4004_54ca;

const ETH_P_IPV6: u16 = 0x86DD;
const ARPHRD_RAWIP: u16 = 519;
const PACKET_OUTGOING: u32 = 4;

// Classic BPF opcodes (`<linux/filter.h>`) for `AF_PACKET` `SOCK_DGRAM` L3 IPv6 filtering.
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_B: u16 = 0x10;
const BPF_ABS: u16 = 0x20;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_K: u16 = 0x00;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_RET: u16 = 0x06;
const SKF_AD_OFF: u32 = (-0x1000i32) as u32;
const SKF_AD_PKTTYPE: u32 = 4;
const CLAT_BPF_SNAPLEN: u32 = 0x0004_0000;

const PROTO_ICMPV4: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_IPV6_FRAG: u8 = 44;
const PROTO_ICMPV6: u8 = 58;

#[cfg_attr(not(test), allow(dead_code))]
const RA_OPT_PREF64: u8 = 38;

static CLAT_WAKE: OnceLock<Notify> = OnceLock::new();
static CLAT_RUNTIME: OnceLock<Mutex<ClatRuntime>> = OnceLock::new();

fn wake_handle() -> &'static Notify {
    CLAT_WAKE.get_or_init(Notify::new)
}

/// Wake the background CLAT supervisor immediately (e.g. after CLI/IPC config update or backup restore).
pub fn notify_wake() {
    wake_handle().notify_one();
}

fn runtime_slot() -> &'static Mutex<ClatRuntime> {
    CLAT_RUNTIME.get_or_init(|| Mutex::new(ClatRuntime::default()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ClatConfig {
    /// `"off"` | `"auto"` | `"forced"` (defaults to `"off"`).
    pub mode: String,
    /// TUN interface name (defaults to `"clat0"`).
    pub iface: String,
    /// Fallback NAT64 `/96` prefix when PREF64 / RFC 7050 discovery yields none.
    pub fallback_nat64_prefix: String,
}

impl Default for ClatConfig {
    fn default() -> Self {
        Self {
            mode: "off".into(),
            iface: "clat0".into(),
            fallback_nat64_prefix: "64:ff9b::/96".into(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClatRuntime {
    pub active: bool,
    pub iface: String,
    pub wan_iface: Option<String>,
    pub local_v4: Option<String>,
    pub local_v6: Option<String>,
    pub nat64_prefix: Option<String>,
    /// `"pref64"` | `"rfc7050"` | `"fallback"` | `"none"`
    pub nat64_source: String,
    pub mtu: Option<u32>,
    pub tx_v4_to_v6_packets: u64,
    pub rx_v6_to_v4_packets: u64,
    pub translate_errors: u64,
    pub updated_at_ms: u64,
    pub last_error: Option<String>,
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pref64Prefix {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub lifetime_secs: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClatTranslateError {
    TooShort,
    BadVersion,
    BadHeaderLen,
    UnsupportedOption,
    TtlExpired,
    PrefixMismatch,
    #[allow(dead_code)]
    UnsupportedProto(u8),
    UnsupportedIcmp(u8, u8),
}

impl std::fmt::Display for ClatTranslateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClatSelfTestReceipt {
    pub tun_created: bool,
    pub tun_iface: String,
    pub tun_cleaned_up: bool,
    pub tcp_roundtrip_ok: bool,
    pub udp_roundtrip_ok: bool,
    pub icmp_roundtrip_ok: bool,
    pub wire_roundtrip_ok: bool,
    pub rx_v6_to_v4_packets: u64,
    pub kernel_tcp_rsts: u64,
    pub wire_detail: Option<String>,
}

pub fn load_clat_config() -> ClatConfig {
    let path = crate::paths::p(CLAT_CONFIG_PATH);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<ClatConfig>(&raw).ok())
        .unwrap_or_default()
}

pub fn save_clat_config(cfg: &ClatConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("serialize clat.json: {e}"))?;
    let path = crate::paths::p(CLAT_CONFIG_PATH);
    atomic_write(Path::new(&path), &bytes, 0o600)
}

pub fn parse_nat64_prefix_96(cidr: &str) -> Result<[u8; 12], String> {
    let trimmed = cidr.trim();
    let (addr_str, plen_str) = trimmed
        .split_once('/')
        .ok_or_else(|| format!("NAT64 prefix {cidr:?} must be CIDR ending in /96"))?;
    let plen: u8 = plen_str
        .parse()
        .map_err(|_| format!("invalid NAT64 prefix length in {cidr:?}"))?;
    if plen != 96 {
        return Err(format!("only /96 NAT64 prefixes are supported (got /{plen})"));
    }
    let ip: Ipv6Addr = addr_str
        .parse()
        .map_err(|_| format!("invalid IPv6 NAT64 prefix {cidr:?}"))?;
    let oct = ip.octets();
    if oct[12..16] != [0, 0, 0, 0] {
        return Err(format!("NAT64 /96 prefix {cidr:?} must have zeroed lower 32 bits"));
    }
    let mut out = [0u8; 12];
    out.copy_from_slice(&oct[..12]);
    Ok(out)
}

pub fn format_nat64_prefix_96(prefix: &[u8; 12]) -> String {
    let mut oct = [0u8; 16];
    oct[..12].copy_from_slice(prefix);
    format!("{}/96", Ipv6Addr::from(oct))
}

pub fn validate_clat_config(cfg: &ClatConfig) -> Result<(), String> {
    if !matches!(cfg.mode.as_str(), "off" | "auto" | "forced") {
        return Err(format!(
            "invalid CLAT mode {:?} (expected off, auto, or forced)",
            cfg.mode
        ));
    }
    let name = cfg.iface.trim();
    if name.is_empty()
        || name.len() > 15
        || !name.starts_with("clat")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(format!(
            "invalid CLAT interface {:?} (expected clat* up to 15 chars)",
            cfg.iface
        ));
    }
    parse_nat64_prefix_96(&cfg.fallback_nat64_prefix)?;
    Ok(())
}

/// Derive a dedicated `/128` CLAT IPv6 address inside the cellular WAN `/64` prefix
/// (deterministic IID `::464c:2` that never collides with standard SLAAC/EUI-64 IIDs).
pub fn derive_clat_ipv6(wan_v6: Ipv6Addr) -> Ipv6Addr {
    let s = wan_v6.segments();
    Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0x464c, 0x0002)
}

/// Compute CLAT TUN MTU (`min(wan_mtu - 20, 1452)` clamped to IPv6 minimum `1280`).
pub fn compute_clat_mtu(wan_mtu: Option<u32>) -> u32 {
    wan_mtu.unwrap_or(1472).saturating_sub(20).clamp(1280, 1452)
}

/// Synthesize an IPv4-embedded IPv6 address from a `/96` NAT64 prefix and an IPv4 address.
pub fn synthesize_nat64_v6(prefix: &[u8; 12], v4: Ipv4Addr) -> Ipv6Addr {
    let mut oct = [0u8; 16];
    oct[..12].copy_from_slice(prefix);
    oct[12..16].copy_from_slice(&v4.octets());
    Ipv6Addr::from(oct)
}

/// Extract an embedded IPv4 address from a `/96` NAT64 IPv6 address if its upper 96 bits match.
pub fn extract_nat64_v4(prefix: &[u8; 12], v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let oct = v6.octets();
    if oct[..12] == prefix[..] {
        Some(Ipv4Addr::new(oct[12], oct[13], oct[14], oct[15]))
    } else {
        None
    }
}

// ── NAT64 Prefix Discovery (RFC 8781 PREF64 & RFC 7050 ipv4only.arpa) ────────

/// Parse an RFC 8781 Router Advertisement `PREF64` option (Type `38`, Length `2` = 16 bytes)
/// from an ICMPv6 RA options byte slice (starting immediately after the 16-byte RA header).
#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_ra_pref64_option(mut options: &[u8]) -> Option<Pref64Prefix> {
    while options.len() >= 2 {
        let opt_type = options[0];
        let opt_len_units = options[1] as usize;
        if opt_len_units == 0 {
            break;
        }
        let opt_bytes = opt_len_units * 8;
        if opt_bytes > options.len() {
            break;
        }
        if opt_type == RA_OPT_PREF64 && opt_bytes >= 16 {
            let scaled_plc = u16::from_be_bytes([options[2], options[3]]);
            let lifetime_secs = (scaled_plc >> 3).saturating_mul(8);
            let plc = scaled_plc & 0x07;
            let prefix_len = match plc {
                0 => 96,
                1 => 64,
                2 => 56,
                3 => 48,
                4 => 40,
                5 => 32,
                _ => return None,
            };
            let mut oct = [0u8; 16];
            oct[..12].copy_from_slice(&options[4..16]);
            return Some(Pref64Prefix {
                prefix: Ipv6Addr::from(oct),
                prefix_len,
                lifetime_secs,
            });
        }
        options = &options[opt_bytes..];
    }
    None
}

/// Decode a `/96` NAT64 prefix from RFC 7050 `ipv4only.arpa.` `AAAA` records
/// (verifying the lower 32 bits match `192.0.0.170` or `192.0.0.171`).
pub fn parse_rfc7050_ipv4only_aaaa(addrs: &[Ipv6Addr]) -> Option<[u8; 12]> {
    let mut found: Option<[u8; 12]> = None;
    for a in addrs {
        let oct = a.octets();
        let tail = &oct[12..16];
        if tail == IPV4ONLY_ARPA_A || tail == IPV4ONLY_ARPA_B {
            let mut p = [0u8; 12];
            p.copy_from_slice(&oct[..12]);
            if let Some(prev) = found {
                if prev != p {
                    return None;
                }
            } else {
                found = Some(p);
            }
        }
    }
    found
}

/// Perform an RFC 7050 `AAAA` lookup for `ipv4only.arpa.` via the system resolver
/// (zero external binaries) and extract the `/96` NAT64 prefix if synthesized.
pub async fn discover_nat64_rfc7050() -> Option<[u8; 12]> {
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host(("ipv4only.arpa", 0)),
    )
    .await
    .ok()?
    .ok()?;
    let v6s: Vec<Ipv6Addr> = res
        .filter_map(|sa| match sa.ip() {
            IpAddr::V6(v6) => Some(v6),
            IpAddr::V4(_) => None,
        })
        .collect();
    parse_rfc7050_ipv4only_aaaa(&v6s)
}

// ── RFC 1071 / RFC 1624 Checksum Primitives ──────────────────────────────────

fn sum_ones_complement(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(u16::from_be_bytes([b, 0]));
    }
    sum
}

fn fold_u32(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    !fold_u32(sum_ones_complement(data))
}

fn pseudo_sum_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: u16) -> u32 {
    let mut s = sum_ones_complement(&src.octets());
    s += sum_ones_complement(&dst.octets());
    s += u32::from(proto);
    s += u32::from(len);
    s
}

fn pseudo_sum_v6(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, len: u32) -> u32 {
    let mut s = sum_ones_complement(&src.octets());
    s += sum_ones_complement(&dst.octets());
    s += (len >> 16) + (len & 0xFFFF);
    s += u32::from(next_hdr);
    s
}

/// Incremental RFC 1624 checksum update replacing `old_pseudo` with `new_pseudo`.
fn adjust_checksum(old_cksum: u16, old_pseudo: u32, new_pseudo: u32) -> u16 {
    let old_sum = u32::from(!old_cksum);
    let old_p_inv = u32::from(!fold_u32(old_pseudo));
    let new_p = u32::from(fold_u32(new_pseudo));
    !fold_u32(old_sum + old_p_inv + new_p)
}

fn full_l4_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, payload: &[u8]) -> u16 {
    let mut sum = pseudo_sum_v6(src, dst, next_hdr, payload.len() as u32);
    sum += sum_ones_complement(payload);
    !fold_u32(sum)
}

// ── RFC 7915 Stateless IPv4 <-> IPv6 Translator ──────────────────────────────

/// Stateless RFC 7915 IPv4 -> IPv6 packet translation (TCP, UDP, ICMPv4 -> ICMPv6, fragments).
pub fn translate_v4_to_v6(
    pkt: &[u8],
    clat_v6: Ipv6Addr,
    nat64_prefix: [u8; 12],
) -> Result<Vec<u8>, ClatTranslateError> {
    translate_v4_to_v6_inner(pkt, clat_v6, nat64_prefix, false)
}

fn translate_v4_to_v6_inner(
    pkt: &[u8],
    clat_v6: Ipv6Addr,
    nat64_prefix: [u8; 12],
    is_embedded: bool,
) -> Result<Vec<u8>, ClatTranslateError> {
    if pkt.len() < 20 {
        return Err(ClatTranslateError::TooShort);
    }
    let ver = pkt[0] >> 4;
    if ver != 4 {
        return Err(ClatTranslateError::BadVersion);
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || ihl > pkt.len() {
        return Err(ClatTranslateError::BadHeaderLen);
    }
    // Reject IPv4 loose/strict source-route options (RFC 7915 §4.1).
    if ihl > 20 {
        let mut idx = 20;
        while idx < ihl {
            let opt = pkt[idx];
            if opt == 0 {
                break;
            }
            if opt == 1 {
                idx += 1;
                continue;
            }
            if opt == 131 || opt == 137 {
                return Err(ClatTranslateError::UnsupportedOption);
            }
            if idx + 1 >= ihl || pkt[idx + 1] < 2 {
                break;
            }
            idx += usize::from(pkt[idx + 1]);
        }
    }

    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let usable_len = if is_embedded {
        pkt.len().min(total_len.max(ihl))
    } else {
        if total_len < ihl || total_len > pkt.len() {
            return Err(ClatTranslateError::BadHeaderLen);
        }
        total_len
    };
    let tos = pkt[1];
    let id = u16::from_be_bytes([pkt[4], pkt[5]]);
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mf = (flags_frag & 0x2000) != 0;
    let frag_off = flags_frag & 0x1FFF;
    let ttl = pkt[8];
    if !is_embedded && ttl <= 1 {
        return Err(ClatTranslateError::TtlExpired);
    }
    let hop_limit = if is_embedded { ttl } else { ttl - 1 };
    let proto = pkt[9];
    let src_v4 = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_v4 = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

    let (src_v6, dst_v6) = if is_embedded {
        // Inside an ICMPv4 error arriving from the LAN/local stack toward the remote host:
        // inner src was the remote host (NAT64), inner dst was CLAT local IPv4.
        (synthesize_nat64_v6(&nat64_prefix, src_v4), clat_v6)
    } else {
        (clat_v6, synthesize_nat64_v6(&nat64_prefix, dst_v4))
    };

    let payload = &pkt[ihl..usable_len];
    let is_fragmented = mf || frag_off != 0;
    let is_first_frag = frag_off == 0;

    let (upper_next_hdr, mut upper_payload) = if !is_first_frag {
        (
            if proto == PROTO_ICMPV4 { PROTO_ICMPV6 } else { proto },
            payload.to_vec(),
        )
    } else {
        match proto {
            PROTO_TCP => {
                let mut p = payload.to_vec();
                if !is_embedded && p.len() >= 18 {
                    let old_ck = u16::from_be_bytes([p[16], p[17]]);
                    let new_ck = adjust_checksum(
                        old_ck,
                        pseudo_sum_v4(src_v4, dst_v4, PROTO_TCP, p.len() as u16),
                        pseudo_sum_v6(src_v6, dst_v6, PROTO_TCP, p.len() as u32),
                    );
                    p[16..18].copy_from_slice(&new_ck.to_be_bytes());
                }
                (PROTO_TCP, p)
            }
            PROTO_UDP => {
                let mut p = payload.to_vec();
                if !is_embedded && p.len() >= 8 {
                    let old_ck = u16::from_be_bytes([p[6], p[7]]);
                    let new_ck = if old_ck == 0 {
                        p[6] = 0;
                        p[7] = 0;
                        let c = full_l4_checksum_v6(src_v6, dst_v6, PROTO_UDP, &p);
                        if c == 0 { 0xFFFF } else { c }
                    } else {
                        let c = adjust_checksum(
                            old_ck,
                            pseudo_sum_v4(src_v4, dst_v4, PROTO_UDP, p.len() as u16),
                            pseudo_sum_v6(src_v6, dst_v6, PROTO_UDP, p.len() as u32),
                        );
                        if c == 0 { 0xFFFF } else { c }
                    };
                    p[6..8].copy_from_slice(&new_ck.to_be_bytes());
                }
                (PROTO_UDP, p)
            }
            PROTO_ICMPV4 => {
                if is_embedded {
                    // Embedded ICMP inside ICMP error: preserve header bytes.
                    (PROTO_ICMPV6, payload.to_vec())
                } else {
                    let icmp6 =
                        translate_icmpv4_to_icmpv6(payload, src_v6, dst_v6, clat_v6, nat64_prefix)?;
                    (PROTO_ICMPV6, icmp6)
                }
            }
            other => (other, payload.to_vec()),
        }
    };

    // Build IPv6 header (40 bytes) + optional 8-byte Fragment Header.
    let frag_hdr_len = if is_fragmented { 8 } else { 0 };
    let v6_payload_len = frag_hdr_len + upper_payload.len();
    if v6_payload_len > usize::from(u16::MAX) {
        return Err(ClatTranslateError::BadHeaderLen);
    }

    let mut out = Vec::with_capacity(40 + v6_payload_len);
    let vtf: u32 = (6u32 << 28) | (u32::from(tos) << 20);
    out.extend_from_slice(&vtf.to_be_bytes());
    out.extend_from_slice(&(v6_payload_len as u16).to_be_bytes());
    out.push(if is_fragmented {
        PROTO_IPV6_FRAG
    } else {
        upper_next_hdr
    });
    out.push(hop_limit);
    out.extend_from_slice(&src_v6.octets());
    out.extend_from_slice(&dst_v6.octets());

    if is_fragmented {
        out.push(upper_next_hdr);
        out.push(0); // reserved
        let off_m = (frag_off << 3) | if mf { 1 } else { 0 };
        out.extend_from_slice(&off_m.to_be_bytes());
        out.extend_from_slice(&u32::from(id).to_be_bytes());
    }
    out.append(&mut upper_payload);
    Ok(out)
}

fn translate_icmpv4_to_icmpv6(
    icmp4: &[u8],
    src_v6: Ipv6Addr,
    dst_v6: Ipv6Addr,
    clat_v6: Ipv6Addr,
    nat64_prefix: [u8; 12],
) -> Result<Vec<u8>, ClatTranslateError> {
    if icmp4.len() < 8 {
        return Err(ClatTranslateError::TooShort);
    }
    let icmp_type = icmp4[0];
    let icmp_code = icmp4[1];
    let mut out = Vec::with_capacity(icmp4.len() + 20);

    match (icmp_type, icmp_code) {
        (8, 0) => {
            // Echo Request -> ICMPv6 Echo Request (128)
            out.push(128);
            out.push(0);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&icmp4[4..]);
        }
        (0, 0) => {
            // Echo Reply -> ICMPv6 Echo Reply (129)
            out.push(129);
            out.push(0);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&icmp4[4..]);
        }
        (3, 4) => {
            // Fragmentation Needed -> Packet Too Big (Type 2, Code 0)
            let nh_mtu = u16::from_be_bytes([icmp4[6], icmp4[7]]);
            let mtu6 = u32::from(nh_mtu).saturating_add(20).max(1280);
            out.push(2);
            out.push(0);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&mtu6.to_be_bytes());
            if icmp4.len() > 8
                && let Ok(inner) =
                    translate_v4_to_v6_inner(&icmp4[8..], clat_v6, nat64_prefix, true)
            {
                let max_inner = 1280usize.saturating_sub(40 + 8);
                out.extend_from_slice(&inner[..inner.len().min(max_inner)]);
            }
        }
        (3, code) => {
            let (t6, c6, extra) = match code {
                0 | 1 | 6 | 7 | 8 | 11 | 12 => (1u8, 0u8, 0u32),
                2 => (4u8, 1u8, 6u32), // Protocol Unreachable -> Parameter Problem ptr=6
                3 => (1u8, 4u8, 0u32), // Port Unreachable
                9 | 10 | 13 => (1u8, 1u8, 0u32), // Admin Prohibited
                _ => return Err(ClatTranslateError::UnsupportedIcmp(icmp_type, icmp_code)),
            };
            out.push(t6);
            out.push(c6);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&extra.to_be_bytes());
            if icmp4.len() > 8
                && let Ok(inner) =
                    translate_v4_to_v6_inner(&icmp4[8..], clat_v6, nat64_prefix, true)
            {
                let max_inner = 1280usize.saturating_sub(40 + 8);
                out.extend_from_slice(&inner[..inner.len().min(max_inner)]);
            }
        }
        (11, code) => {
            // Time Exceeded -> ICMPv6 Time Exceeded (Type 3)
            out.push(3);
            out.push(code);
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            if icmp4.len() > 8
                && let Ok(inner) =
                    translate_v4_to_v6_inner(&icmp4[8..], clat_v6, nat64_prefix, true)
            {
                let max_inner = 1280usize.saturating_sub(40 + 8);
                out.extend_from_slice(&inner[..inner.len().min(max_inner)]);
            }
        }
        _ => return Err(ClatTranslateError::UnsupportedIcmp(icmp_type, icmp_code)),
    }

    let ck = full_l4_checksum_v6(src_v6, dst_v6, PROTO_ICMPV6, &out);
    out[2..4].copy_from_slice(&ck.to_be_bytes());
    Ok(out)
}

/// Stateless RFC 7915 IPv6 -> IPv4 packet translation (TCP, UDP, ICMPv6 -> ICMPv4, fragments).
pub fn translate_v6_to_v4(
    pkt: &[u8],
    clat_v4: Ipv4Addr,
    nat64_prefix: [u8; 12],
) -> Result<Vec<u8>, ClatTranslateError> {
    translate_v6_to_v4_inner(pkt, clat_v4, nat64_prefix, false)
}

fn translate_v6_to_v4_inner(
    pkt: &[u8],
    clat_v4: Ipv4Addr,
    nat64_prefix: [u8; 12],
    is_embedded: bool,
) -> Result<Vec<u8>, ClatTranslateError> {
    if pkt.len() < 40 {
        return Err(ClatTranslateError::TooShort);
    }
    if (pkt[0] >> 4) != 6 {
        return Err(ClatTranslateError::BadVersion);
    }
    let tc = ((pkt[0] & 0x0F) << 4) | (pkt[1] >> 4);
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let usable_end = if is_embedded {
        pkt.len().min(40 + payload_len)
    } else {
        if 40 + payload_len > pkt.len() {
            return Err(ClatTranslateError::BadHeaderLen);
        }
        40 + payload_len
    };
    let mut next_hdr = pkt[6];
    let hop_limit = pkt[7];
    if !is_embedded && hop_limit <= 1 {
        return Err(ClatTranslateError::TtlExpired);
    }
    let ttl = if is_embedded { hop_limit } else { hop_limit - 1 };

    let src_v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap());
    let dst_v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap());

    let (src_v4, dst_v4) = if is_embedded {
        // Inside an ICMPv6 error arriving from the network: inner src was CLAT v6 -> clat_v4,
        // inner dst was remote NAT64 -> extracted v4.
        let inner_dst_v4 =
            extract_nat64_v4(&nat64_prefix, dst_v6).ok_or(ClatTranslateError::PrefixMismatch)?;
        (clat_v4, inner_dst_v4)
    } else {
        let remote_v4 =
            extract_nat64_v4(&nat64_prefix, src_v6).ok_or(ClatTranslateError::PrefixMismatch)?;
        (remote_v4, clat_v4)
    };

    let mut offset = 40usize;
    let mut frag_id = 0u16;
    let mut flags_frag = 0x4000u16; // DF = 1 for unfragmented packets
    let mut is_first_frag = true;

    if next_hdr == PROTO_IPV6_FRAG {
        if offset + 8 > usable_end {
            return Err(ClatTranslateError::TooShort);
        }
        next_hdr = pkt[offset];
        let off_m = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
        let frag_off = off_m >> 3;
        let mf = (off_m & 0x0001) != 0;
        let id32 = u32::from_be_bytes([
            pkt[offset + 4],
            pkt[offset + 5],
            pkt[offset + 6],
            pkt[offset + 7],
        ]);
        frag_id = (id32 & 0xFFFF) as u16;
        flags_frag = (if mf { 0x2000 } else { 0 }) | (frag_off & 0x1FFF);
        is_first_frag = frag_off == 0;
        offset += 8;
    }

    let payload = &pkt[offset..usable_end];
    let (v4_proto, mut v4_payload) = if !is_first_frag {
        (
            if next_hdr == PROTO_ICMPV6 { PROTO_ICMPV4 } else { next_hdr },
            payload.to_vec(),
        )
    } else {
        match next_hdr {
            PROTO_TCP => {
                let mut p = payload.to_vec();
                if !is_embedded && p.len() >= 18 {
                    let old_ck = u16::from_be_bytes([p[16], p[17]]);
                    let new_ck = adjust_checksum(
                        old_ck,
                        pseudo_sum_v6(src_v6, dst_v6, PROTO_TCP, p.len() as u32),
                        pseudo_sum_v4(src_v4, dst_v4, PROTO_TCP, p.len() as u16),
                    );
                    p[16..18].copy_from_slice(&new_ck.to_be_bytes());
                }
                (PROTO_TCP, p)
            }
            PROTO_UDP => {
                let mut p = payload.to_vec();
                if !is_embedded && p.len() >= 8 {
                    let old_ck = u16::from_be_bytes([p[6], p[7]]);
                    let c = adjust_checksum(
                        old_ck,
                        pseudo_sum_v6(src_v6, dst_v6, PROTO_UDP, p.len() as u32),
                        pseudo_sum_v4(src_v4, dst_v4, PROTO_UDP, p.len() as u16),
                    );
                    let final_ck = if c == 0 { 0xFFFF } else { c };
                    p[6..8].copy_from_slice(&final_ck.to_be_bytes());
                }
                (PROTO_UDP, p)
            }
            PROTO_ICMPV6 => {
                if is_embedded {
                    (PROTO_ICMPV4, payload.to_vec())
                } else {
                    let icmp4 = translate_icmpv6_to_icmpv4(payload, clat_v4, nat64_prefix)?;
                    (PROTO_ICMPV4, icmp4)
                }
            }
            other => (other, payload.to_vec()),
        }
    };

    let total_len = 20 + v4_payload.len();
    if total_len > usize::from(u16::MAX) {
        return Err(ClatTranslateError::BadHeaderLen);
    }

    let mut out = Vec::with_capacity(total_len);
    out.push(0x45); // Version 4, IHL 5 (20 bytes)
    out.push(tc);
    out.extend_from_slice(&(total_len as u16).to_be_bytes());
    out.extend_from_slice(&frag_id.to_be_bytes());
    out.extend_from_slice(&flags_frag.to_be_bytes());
    out.push(ttl);
    out.push(v4_proto);
    out.extend_from_slice(&[0, 0]); // header checksum placeholder
    out.extend_from_slice(&src_v4.octets());
    out.extend_from_slice(&dst_v4.octets());
    let hdr_ck = internet_checksum(&out[..20]);
    out[10..12].copy_from_slice(&hdr_ck.to_be_bytes());
    out.append(&mut v4_payload);
    Ok(out)
}

fn translate_icmpv6_to_icmpv4(
    icmp6: &[u8],
    clat_v4: Ipv4Addr,
    nat64_prefix: [u8; 12],
) -> Result<Vec<u8>, ClatTranslateError> {
    if icmp6.len() < 8 {
        return Err(ClatTranslateError::TooShort);
    }
    let t6 = icmp6[0];
    let c6 = icmp6[1];
    let mut out = Vec::with_capacity(icmp6.len());

    match (t6, c6) {
        (128, 0) => {
            out.push(8);
            out.push(0);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&icmp6[4..]);
        }
        (129, 0) => {
            out.push(0);
            out.push(0);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&icmp6[4..]);
        }
        (2, 0) => {
            // Packet Too Big -> ICMPv4 Dest Unreachable / Frag Needed (3, 4)
            let mtu6 = u32::from_be_bytes([icmp6[4], icmp6[5], icmp6[6], icmp6[7]]);
            let mtu4 = mtu6.saturating_sub(20).clamp(576, u32::from(u16::MAX)) as u16;
            out.push(3);
            out.push(4);
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(&mtu4.to_be_bytes());
            if icmp6.len() > 8
                && let Ok(inner) = translate_v6_to_v4_inner(&icmp6[8..], clat_v4, nat64_prefix, true)
            {
                let max_inner = 576usize.saturating_sub(20 + 8);
                out.extend_from_slice(&inner[..inner.len().min(max_inner)]);
            }
        }
        (1, code) => {
            let c4 = match code {
                0 | 3 => 1u8, // Host Unreachable
                1 => 10u8,    // Admin Prohibited
                4 => 3u8,     // Port Unreachable
                _ => return Err(ClatTranslateError::UnsupportedIcmp(t6, c6)),
            };
            out.push(3);
            out.push(c4);
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            if icmp6.len() > 8
                && let Ok(inner) = translate_v6_to_v4_inner(&icmp6[8..], clat_v4, nat64_prefix, true)
            {
                let max_inner = 576usize.saturating_sub(20 + 8);
                out.extend_from_slice(&inner[..inner.len().min(max_inner)]);
            }
        }
        (3, code) => {
            out.push(11);
            out.push(code);
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            if icmp6.len() > 8
                && let Ok(inner) = translate_v6_to_v4_inner(&icmp6[8..], clat_v4, nat64_prefix, true)
            {
                let max_inner = 576usize.saturating_sub(20 + 8);
                out.extend_from_slice(&inner[..inner.len().min(max_inner)]);
            }
        }
        _ => return Err(ClatTranslateError::UnsupportedIcmp(t6, c6)),
    }

    let ck = internet_checksum(&out);
    out[2..4].copy_from_slice(&ck.to_be_bytes());
    Ok(out)
}

// ── `/dev/net/tun` & Raw IPv6 Socket Management ──────────────────────────────

#[repr(C)]
struct IfReqTun {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: u16,
    _pad: [u8; 22],
}

/// Open `/dev/net/tun` and attach a Layer-3 TUN interface (`IFF_TUN | IFF_NO_PI`).
/// Dropping the returned `OwnedFd` automatically destroys the TUN device in the kernel.
pub fn open_tun(name: &str) -> Result<(OwnedFd, String), String> {
    let n = name.trim();
    if n.is_empty() || n.len() >= libc::IFNAMSIZ {
        return Err(format!("invalid TUN name {name:?}"));
    }
    let raw_fd = unsafe {
        libc::open(
            c"/dev/net/tun".as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(format!("open(/dev/net/tun): {}", io::Error::last_os_error()));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut ifr = IfReqTun {
        ifr_name: [0u8; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0u8; 22],
    };
    ifr.ifr_name[..n.len()].copy_from_slice(n.as_bytes());
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF_REQ as libc::Ioctl, &mut ifr) };
    if rc < 0 {
        return Err(format!("ioctl(TUNSETIFF, {n}): {}", io::Error::last_os_error()));
    }
    let nul = ifr
        .ifr_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(ifr.ifr_name.len());
    let actual = String::from_utf8_lossy(&ifr.ifr_name[..nul]).to_string();
    Ok((fd, actual))
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Build a classic BPF filter for an `AF_PACKET` (`SOCK_DGRAM`, `ETH_P_IPV6`) CLAT RX socket:
/// 1. Rejects `PACKET_OUTGOING` frames (`SKF_AD_OFF + SKF_AD_PKTTYPE == 4`) so our own TX never loops back.
/// 2. Checks IPv6 version nibble (`pkt[0] & 0xF0 == 0x60`).
/// 3. Exact-matches `ip6.dst == clat_v6` across L3 word offsets `24, 28, 32, 36`.
pub(crate) fn build_clat_rx_bpf(clat_v6: Ipv6Addr) -> [SockFilter; 15] {
    let oct = clat_v6.octets();
    let w0 = u32::from_be_bytes([oct[0], oct[1], oct[2], oct[3]]);
    let w1 = u32::from_be_bytes([oct[4], oct[5], oct[6], oct[7]]);
    let w2 = u32::from_be_bytes([oct[8], oct[9], oct[10], oct[11]]);
    let w3 = u32::from_be_bytes([oct[12], oct[13], oct[14], oct[15]]);
    let ld_w = BPF_LD | BPF_W | BPF_ABS;
    let ld_b = BPF_LD | BPF_B | BPF_ABS;
    let jeq_k = BPF_JMP | BPF_JEQ | BPF_K;
    let and_k = BPF_ALU | BPF_AND | BPF_K;
    let ret_k = BPF_RET | BPF_K;
    [
        // [0] A = skb->pkt_type
        SockFilter { code: ld_w, jt: 0, jf: 0, k: SKF_AD_OFF.wrapping_add(SKF_AD_PKTTYPE) },
        // [1] if A == PACKET_OUTGOING (4) -> jump +12 to [14] (drop)
        SockFilter { code: jeq_k, jt: 12, jf: 0, k: PACKET_OUTGOING },
        // [2] A = pkt[0] (IPv6 version/TC byte)
        SockFilter { code: ld_b, jt: 0, jf: 0, k: 0 },
        // [3] A &= 0xF0
        SockFilter { code: and_k, jt: 0, jf: 0, k: 0xF0 },
        // [4] if A != 0x60 -> jump +9 to [14] (drop)
        SockFilter { code: jeq_k, jt: 0, jf: 9, k: 0x60 },
        // [5] A = ip6.dst[0..4] (offset 24)
        SockFilter { code: ld_w, jt: 0, jf: 0, k: 24 },
        // [6] if A != w0 -> jump +7 to [14] (drop)
        SockFilter { code: jeq_k, jt: 0, jf: 7, k: w0 },
        // [7] A = ip6.dst[4..8] (offset 28)
        SockFilter { code: ld_w, jt: 0, jf: 0, k: 28 },
        // [8] if A != w1 -> jump +5 to [14] (drop)
        SockFilter { code: jeq_k, jt: 0, jf: 5, k: w1 },
        // [9] A = ip6.dst[8..12] (offset 32)
        SockFilter { code: ld_w, jt: 0, jf: 0, k: 32 },
        // [10] if A != w2 -> jump +3 to [14] (drop)
        SockFilter { code: jeq_k, jt: 0, jf: 3, k: w2 },
        // [11] A = ip6.dst[12..16] (offset 36)
        SockFilter { code: ld_w, jt: 0, jf: 0, k: 36 },
        // [12] if A != w3 -> jump +1 to [14] (drop)
        SockFilter { code: jeq_k, jt: 0, jf: 1, k: w3 },
        // [13] accept full frame
        SockFilter { code: ret_k, jt: 0, jf: 0, k: CLAT_BPF_SNAPLEN },
        // [14] drop
        SockFilter { code: ret_k, jt: 0, jf: 0, k: 0 },
    ]
}

fn open_packet_v6_rx_socket(wan_ifindex: i32, clat_v6: Ipv6Addr) -> Result<OwnedFd, String> {
    let proto_be = ETH_P_IPV6.to_be();
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::c_int::from(proto_be),
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "socket(AF_PACKET, SOCK_DGRAM, ETH_P_IPV6): {}",
            io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let prog = build_clat_rx_bpf(clat_v6);
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc_bpf = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&fprog as *const SockFprog).cast::<libc::c_void>(),
            mem::size_of::<SockFprog>() as libc::socklen_t,
        )
    };
    if rc_bpf < 0 {
        return Err(format!(
            "setsockopt(SO_ATTACH_FILTER) for {clat_v6}: {}",
            io::Error::last_os_error()
        ));
    }

    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as libc::sa_family_t;
    sll.sll_protocol = proto_be;
    sll.sll_ifindex = wan_ifindex;
    let rc_bind = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&sll as *const libc::sockaddr_ll).cast::<libc::sockaddr>(),
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc_bind < 0 {
        return Err(format!(
            "bind(AF_PACKET ifindex={wan_ifindex}): {}",
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

fn open_raw_v6_tx_socket(wan_iface: &str) -> Result<OwnedFd, String> {
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_RAW,
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "socket(AF_INET6, IPPROTO_RAW): {}",
            io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let one: libc::c_int = 1;
    let rc_hdr = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_HDRINCL,
            (&one as *const libc::c_int).cast::<libc::c_void>(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc_hdr < 0 {
        return Err(format!(
            "setsockopt(IPV6_HDRINCL): {}",
            io::Error::last_os_error()
        ));
    }
    let mut dev = Vec::with_capacity(wan_iface.len() + 1);
    dev.extend_from_slice(wan_iface.as_bytes());
    dev.push(0);
    let rc_dev = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            dev.as_ptr().cast::<libc::c_void>(),
            dev.len() as libc::socklen_t,
        )
    };
    if rc_dev < 0 {
        return Err(format!(
            "setsockopt(SO_BINDTODEVICE, {wan_iface}): {}",
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

fn wan_iface_is_rawip(wan_iface: &str) -> bool {
    let path = crate::paths::p(&format!("/sys/class/net/{wan_iface}/type"));
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .is_some_and(|t| t == ARPHRD_RAWIP)
}

fn set_clat_wan_proxy_ndp(wan_iface: &str, enabled: bool) -> Result<(), String> {
    if netlink::validate_managed_iface(wan_iface).is_ok() {
        return crate::dataplane::ipv6::enable_proxy_ndp(wan_iface, enabled);
    }
    // Allow non-rawip virtual/Ethernet interfaces (e.g. `clatw0` during wire selftest)
    // while never touching protected system interfaces.
    if matches!(wan_iface, "lo" | "eth0" | "br-lan" | "rmnet_ipa0") {
        return Err(format!("refusing proxy_ndp toggle on protected interface {wan_iface}"));
    }
    let path = crate::paths::p(&format!("/proc/sys/net/ipv6/conf/{wan_iface}/proxy_ndp"));
    fs::write(&path, if enabled { "1\n" } else { "0\n" })
        .map_err(|e| format!("write {path}: {e}"))
}

#[derive(Debug, Clone)]
pub(crate) struct WireSelfTestResult {
    pub wire_roundtrip_ok: bool,
    pub rx_v6_to_v4_packets: u64,
    pub kernel_tcp_rsts: u64,
}

fn write_proc_net_ipv6_opt(iface: &str, key: &str, val: &str) {
    let path = format!("/proc/sys/net/ipv6/conf/{iface}/{key}");
    let _ = fs::write(path, val);
}

fn read_iface_mac(iface: &str) -> Result<[u8; 6], String> {
    let raw = fs::read_to_string(format!("/sys/class/net/{iface}/address"))
        .map_err(|e| format!("read MAC for {iface}: {e}"))?;
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC {raw:?} on {iface}"));
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16)
            .map_err(|_| format!("invalid MAC octet {p:?} on {iface}"))?;
    }
    Ok(mac)
}

fn build_test_v6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, l4_payload: &[u8]) -> Vec<u8> {
    let mut l4 = l4_payload.to_vec();
    match next_hdr {
        PROTO_UDP if l4.len() >= 8 => {
            l4[6] = 0;
            l4[7] = 0;
            let c = full_l4_checksum_v6(src, dst, PROTO_UDP, &l4);
            let final_ck = if c == 0 { 0xFFFF } else { c };
            l4[6..8].copy_from_slice(&final_ck.to_be_bytes());
        }
        PROTO_TCP if l4.len() >= 20 => {
            l4[16] = 0;
            l4[17] = 0;
            let c = full_l4_checksum_v6(src, dst, PROTO_TCP, &l4);
            l4[16..18].copy_from_slice(&c.to_be_bytes());
        }
        _ => {}
    }
    let mut pkt = Vec::with_capacity(40 + l4.len());
    pkt.extend_from_slice(&(6u32 << 28).to_be_bytes());
    pkt.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    pkt.push(next_hdr);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&l4);
    pkt
}

fn poll_readable(fd: libc::c_int, timeout_ms: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    rc > 0 && (pfd.revents & libc::POLLIN) != 0
}

fn send_packet_v6_on_veth(
    tap_fd: libc::c_int,
    ifindex: i32,
    dst_mac: [u8; 6],
    v6_pkt: &[u8],
) -> Result<(), String> {
    let mut dst_sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    dst_sll.sll_family = libc::AF_PACKET as libc::sa_family_t;
    dst_sll.sll_protocol = ETH_P_IPV6.to_be();
    dst_sll.sll_ifindex = ifindex;
    dst_sll.sll_halen = 6;
    dst_sll.sll_addr[..6].copy_from_slice(&dst_mac);
    let sent = unsafe {
        libc::sendto(
            tap_fd,
            v6_pkt.as_ptr().cast::<libc::c_void>(),
            v6_pkt.len(),
            0,
            (&dst_sll as *const libc::sockaddr_ll).cast::<libc::sockaddr>(),
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(format!("sendto(AF_PACKET tap): {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// Real-kernel bidirectional wire loopback test over an ephemeral `veth` pair (`clatw0` <-> `clatw1`)
/// and `/dev/net/tun` (`clat-test`), exercising the exact `AF_PACKET` + cBPF RX socket, `IPPROTO_RAW`
/// TX socket, Proxy NDP helper, and verifying 0 host-kernel TCP RST / ICMPv6 Unreachable frames.
pub(crate) fn run_wire_loopback_selftest() -> Result<WireSelfTestResult, String> {
    const VETH_A: &str = "clatw0";
    const VETH_B: &str = "clatw1";
    const TUN_NAME: &str = "clat-test";
    const SELFTEST_CLAT_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 6);
    const REMOTE_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    const REMOTE_PORT: u16 = 4646;

    let veth_a_v6: Ipv6Addr = "fd43:c1a7::1".parse().unwrap();
    let veth_b_v6: Ipv6Addr = "fd43:c1a7::2".parse().unwrap();
    let clat_v6: Ipv6Addr = "fd43:c1a7::c1a7".parse().unwrap();
    let remote_nat64_v6 = synthesize_nat64_v6(&WELL_KNOWN_NAT64_PREFIX, REMOTE_V4);

    struct WireCleanupGuard {
        veth_created: bool,
        v4_route_oif: Option<i32>,
        v6_route_oif: Option<i32>,
        v6_gw: Ipv6Addr,
        remote_nat64_v6: Ipv6Addr,
        proxy_ndp_ifindex: Option<i32>,
        clat_v6: Ipv6Addr,
    }

    impl Drop for WireCleanupGuard {
        fn drop(&mut self) {
            if let Some(oif) = self.v4_route_oif {
                let _ = netlink::del_static_route_v4(
                    REMOTE_V4,
                    32,
                    None,
                    Some(oif),
                    TABLE_MAIN,
                    Some(50),
                );
            }
            if let Some(oif) = self.v6_route_oif {
                let _ = netlink::del_static_route_v6(
                    self.remote_nat64_v6,
                    128,
                    Some(self.v6_gw),
                    Some(oif),
                    TABLE_MAIN,
                    Some(50),
                );
            }
            if let Some(ifindex) = self.proxy_ndp_ifindex {
                let _ = netlink::del_proxy_ndp_neigh(ifindex, self.clat_v6);
            }
            if self.veth_created {
                let _ = netlink::delete_link_by_name(VETH_A);
            }
        }
    }

    // Clear any stale test veth from a previously killed process.
    let _ = netlink::delete_link_by_name(VETH_A);

    let mut guard = WireCleanupGuard {
        veth_created: false,
        v4_route_oif: None,
        v6_route_oif: None,
        v6_gw: veth_b_v6,
        remote_nat64_v6,
        proxy_ndp_ifindex: None,
        clat_v6,
    };

    netlink::create_veth_pair(VETH_A, VETH_B)?;
    guard.veth_created = true;

    // Disable IPv6 DAD and forwarding on ephemeral test veths so addresses come up immediately
    // with zero tentative delay and no unsolicited forwarding loops.
    for iface in [VETH_A, VETH_B] {
        write_proc_net_ipv6_opt(iface, "disable_ipv6", "0\n");
        write_proc_net_ipv6_opt(iface, "accept_dad", "0\n");
        write_proc_net_ipv6_opt(iface, "dad_transmits", "0\n");
        write_proc_net_ipv6_opt(iface, "autoconf", "0\n");
        write_proc_net_ipv6_opt(iface, "accept_ra", "0\n");
        write_proc_net_ipv6_opt(iface, "forwarding", "0\n");
    }

    let links = netlink::list_links()?;
    let link_a = links
        .iter()
        .find(|l| l.name == VETH_A)
        .ok_or_else(|| format!("{VETH_A} missing after create_veth_pair"))?;
    let link_b = links
        .iter()
        .find(|l| l.name == VETH_B)
        .ok_or_else(|| format!("{VETH_B} missing after create_veth_pair"))?;

    netlink::set_virtual_link_up(VETH_A, link_a.ifindex, true)
        .map_err(|e| format!("selftest set {VETH_A} up: {e}"))?;
    netlink::set_virtual_link_up(VETH_B, link_b.ifindex, true)
        .map_err(|e| format!("selftest set {VETH_B} up: {e}"))?;
    netlink::replace_virtual_addr(VETH_A, link_a.ifindex, IpAddr::V6(veth_a_v6), 64)?;
    // Do NOT assign `veth_b_v6` to `clatw1` in the same netns: Linux IPv6 forbids a route's
    // gateway from being a local host address (`EINVAL`). Instead install a permanent neighbor
    // entry on `clatw0` pointing `veth_b_v6` -> `clatw1` MAC so `IPPROTO_RAW` TX resolves L2
    // immediately without NDP delay while `clatw1` taps the raw wire via `AF_PACKET`.
    let clatw1_mac = read_iface_mac(VETH_B)?;
    netlink::replace_neigh_v6(link_a.ifindex, veth_b_v6, clatw1_mac)?;

    // Route the single RFC 5737 NAT64 test destination via clatw1 on clatw0 (never touches /96).
    netlink::replace_static_route_v6(
        remote_nat64_v6,
        128,
        Some(veth_b_v6),
        Some(link_a.ifindex),
        TABLE_MAIN,
        Some(50),
    )
    .map_err(|e| format!("selftest replace_static_route_v6: {e}"))?;
    guard.v6_route_oif = Some(link_a.ifindex);

    // Exercise Proxy NDP on non-rawip veth (clat_v6 is NEVER assigned locally to clatw0!).
    if !wan_iface_is_rawip(VETH_A) {
        let _ = set_clat_wan_proxy_ndp(VETH_A, true);
        netlink::add_proxy_ndp_neigh(link_a.ifindex, clat_v6)?;
        guard.proxy_ndp_ifindex = Some(link_a.ifindex);
    }

    // Open ephemeral CLAT TUN, assign isolated RFC 7335 test IPv4, and route 198.51.100.1/32 into it.
    let (tun_fd, actual_tun) = open_tun(TUN_NAME)?;
    let tun_link = netlink::list_links()?
        .into_iter()
        .find(|l| l.name == actual_tun)
        .ok_or_else(|| format!("TUN {actual_tun} missing after open"))?;
    netlink::set_virtual_link_mtu(&actual_tun, tun_link.ifindex, 1452)
        .map_err(|e| format!("selftest set TUN mtu: {e}"))?;
    netlink::replace_virtual_addr(&actual_tun, tun_link.ifindex, IpAddr::V4(SELFTEST_CLAT_V4), 32)?;
    netlink::set_virtual_link_up(&actual_tun, tun_link.ifindex, true)
        .map_err(|e| format!("selftest set TUN up: {e}"))?;
    netlink::replace_static_route_v4(
        REMOTE_V4,
        32,
        None,
        Some(tun_link.ifindex),
        TABLE_MAIN,
        Some(50),
    )
    .map_err(|e| format!("selftest replace_static_route_v4: {e}"))?;
    guard.v4_route_oif = Some(tun_link.ifindex);

    // Open the REAL CLAT AF_PACKET+BPF RX socket and IPPROTO_RAW TX socket on clatw0.
    let clat_rx = open_packet_v6_rx_socket(link_a.ifindex, clat_v6)?;
    let clat_tx = open_raw_v6_tx_socket(VETH_A)?;

    // Open an AF_PACKET SOCK_DGRAM tap on clatw1 to observe wire TX and inject simulated NAT64 replies.
    let proto_be = ETH_P_IPV6.to_be();
    let tap_raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::c_int::from(proto_be),
        )
    };
    if tap_raw < 0 {
        return Err(format!("socket(AF_PACKET tap): {}", io::Error::last_os_error()));
    }
    let tap_fd = unsafe { OwnedFd::from_raw_fd(tap_raw) };
    let mut tap_sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    tap_sll.sll_family = libc::AF_PACKET as libc::sa_family_t;
    tap_sll.sll_protocol = proto_be;
    tap_sll.sll_ifindex = link_b.ifindex;
    if unsafe {
        libc::bind(
            tap_fd.as_raw_fd(),
            (&tap_sll as *const libc::sockaddr_ll).cast::<libc::sockaddr>(),
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(format!("bind(AF_PACKET tap): {}", io::Error::last_os_error()));
    }

    let clatw0_mac = read_iface_mac(VETH_A)?;

    // Phase 1: Real IPv4 UDP socket -> kernel routes out clat-test -> CLAT v4->v6 -> IPPROTO_RAW -> clatw1.
    let udp_sock = UdpSocket::bind(SocketAddrV4::new(SELFTEST_CLAT_V4, 0))
        .map_err(|e| format!("bind test UDP socket: {e}"))?;
    udp_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| format!("set UDP read timeout: {e}"))?;
    let local_port = match udp_sock.local_addr().map_err(|e| e.to_string())? {
        SocketAddr::V4(a) => a.port(),
        SocketAddr::V6(_) => return Err("expected IPv4 local addr".into()),
    };
    let ping_body = b"cellcore-clat-wire-ping";
    udp_sock
        .send_to(ping_body, SocketAddrV4::new(REMOTE_V4, REMOTE_PORT))
        .map_err(|e| format!("send test UDP packet into TUN: {e}"))?;

    // Pump TUN -> translate_v4_to_v6 -> clat_tx until we translate our IPv4 UDP packet.
    let mut buf = [0u8; 2048];
    let mut tx_translated = false;
    let tx_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < tx_deadline {
        if !poll_readable(tun_fd.as_raw_fd(), 50) {
            continue;
        }
        let n = unsafe {
            libc::read(
                tun_fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n <= 0 {
            continue;
        }
        let pkt = &buf[..n as usize];
        if pkt.len() < 28 || (pkt[0] >> 4) != 4 || pkt[9] != PROTO_UDP {
            continue;
        }
        let v6_pkt = translate_v4_to_v6(pkt, clat_v6, WELL_KNOWN_NAT64_PREFIX)
            .map_err(|e| format!("selftest translate_v4_to_v6: {e}"))?;
        let mut dst6: libc::sockaddr_in6 = unsafe { mem::zeroed() };
        dst6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        dst6.sin6_addr.s6_addr.copy_from_slice(&v6_pkt[24..40]);
        let sent = unsafe {
            libc::sendto(
                clat_tx.as_raw_fd(),
                v6_pkt.as_ptr().cast::<libc::c_void>(),
                v6_pkt.len(),
                0,
                (&dst6 as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(format!("selftest raw6 sendto: {}", io::Error::last_os_error()));
        }
        tx_translated = true;
        break;
    }
    if !tx_translated {
        return Err("timed out waiting for IPv4 UDP packet on CLAT TUN".into());
    }

    // Observe the translated IPv6 UDP packet arriving on clatw1.
    let mut observed_tx_v6 = false;
    let obs_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < obs_deadline {
        if !poll_readable(tap_fd.as_raw_fd(), 50) {
            continue;
        }
        let mut src_sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        let mut slen = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                tap_fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
                (&mut src_sll as *mut libc::sockaddr_ll).cast::<libc::sockaddr>(),
                &mut slen,
            )
        };
        if n < 48 || u32::from(src_sll.sll_pkttype) == PACKET_OUTGOING {
            continue;
        }
        let pkt = &buf[..n as usize];
        if (pkt[0] >> 4) == 6
            && pkt[6] == PROTO_UDP
            && pkt[8..24] == clat_v6.octets()
            && pkt[24..40] == remote_nat64_v6.octets()
            && u16::from_be_bytes([pkt[40], pkt[41]]) == local_port
            && u16::from_be_bytes([pkt[42], pkt[43]]) == REMOTE_PORT
            && &pkt[48..] == ping_body
        {
            observed_tx_v6 = true;
            break;
        }
    }
    if !observed_tx_v6 {
        return Err("translated IPv6 UDP packet did not arrive on veth peer clatw1".into());
    }

    // Phase 2: Inject a real NAT64 IPv6 UDP reply on clatw1 -> clatw0 AF_PACKET+BPF -> TUN -> IPv4 UdpSocket!
    let pong_body = b"cellcore-clat-wire-pong";
    let mut udp_reply_l4 = Vec::with_capacity(8 + pong_body.len());
    udp_reply_l4.extend_from_slice(&REMOTE_PORT.to_be_bytes());
    udp_reply_l4.extend_from_slice(&local_port.to_be_bytes());
    udp_reply_l4.extend_from_slice(&((8 + pong_body.len()) as u16).to_be_bytes());
    udp_reply_l4.extend_from_slice(&[0, 0]);
    udp_reply_l4.extend_from_slice(pong_body);
    let reply_v6 = build_test_v6_packet(remote_nat64_v6, clat_v6, PROTO_UDP, &udp_reply_l4);
    send_packet_v6_on_veth(tap_fd.as_raw_fd(), link_b.ifindex, clatw0_mac, &reply_v6)?;

    let mut rx_v6_to_v4_packets = 0u64;
    let rx_deadline = Instant::now() + Duration::from_millis(500);
    let mut rx_udp_injected = false;
    while Instant::now() < rx_deadline {
        if !poll_readable(clat_rx.as_raw_fd(), 50) {
            continue;
        }
        let n = unsafe {
            libc::recv(
                clat_rx.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if n < 40 {
            continue;
        }
        let v4_pkt = translate_v6_to_v4(&buf[..n as usize], SELFTEST_CLAT_V4, WELL_KNOWN_NAT64_PREFIX)
            .map_err(|e| format!("selftest translate_v6_to_v4 (UDP): {e}"))?;
        let written = unsafe {
            libc::write(
                tun_fd.as_raw_fd(),
                v4_pkt.as_ptr().cast::<libc::c_void>(),
                v4_pkt.len(),
            )
        };
        if written < 0 {
            return Err(format!("selftest tun write: {}", io::Error::last_os_error()));
        }
        rx_v6_to_v4_packets += 1;
        rx_udp_injected = true;
        break;
    }
    if !rx_udp_injected {
        return Err("AF_PACKET BPF RX socket did not receive NAT64 IPv6 UDP reply".into());
    }

    let mut udp_recv_buf = [0u8; 128];
    let (rlen, from_addr) = udp_sock
        .recv_from(&mut udp_recv_buf)
        .map_err(|e| format!("IPv4 UDP socket did not receive translated reply: {e}"))?;
    if &udp_recv_buf[..rlen] != pong_body
        || from_addr != SocketAddr::V4(SocketAddrV4::new(REMOTE_V4, REMOTE_PORT))
    {
        return Err(format!(
            "unexpected IPv4 UDP reply payload/peer (len={rlen}, from={from_addr})"
        ));
    }

    // Phase 3: Inject a NAT64 IPv6 TCP SYN-ACK addressed to clat_v6 on clatw1 -> clatw0,
    // confirm AF_PACKET+BPF receives & translates it, AND sniff clatw1 for 120 ms to prove
    // 0 host-kernel TCP RST and 0 ICMPv6 Destination Unreachable packets are emitted!
    let tcp_syn_ack = [
        0x01, 0xbb, 0xd4, 0x31, // sport 443, dport 54321
        0x10, 0x20, 0x30, 0x40, // seq
        0x00, 0x00, 0x00, 0x02, // ack
        0x50, 0x12, 0xfa, 0xf0, // data offset 5, SYN|ACK, window
        0x00, 0x00, 0x00, 0x00, // cksum, urg
    ];
    let syn_ack_v6 = build_test_v6_packet(remote_nat64_v6, clat_v6, PROTO_TCP, &tcp_syn_ack);
    send_packet_v6_on_veth(tap_fd.as_raw_fd(), link_b.ifindex, clatw0_mac, &syn_ack_v6)?;

    let mut rx_tcp_ok = false;
    let tcp_deadline = Instant::now() + Duration::from_millis(300);
    while Instant::now() < tcp_deadline {
        if !poll_readable(clat_rx.as_raw_fd(), 50) {
            continue;
        }
        let n = unsafe {
            libc::recv(
                clat_rx.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if n < 60 {
            continue;
        }
        let v4_pkt = translate_v6_to_v4(&buf[..n as usize], SELFTEST_CLAT_V4, WELL_KNOWN_NAT64_PREFIX)
            .map_err(|e| format!("selftest translate_v6_to_v4 (TCP): {e}"))?;
        if v4_pkt.len() >= 40 && v4_pkt[9] == PROTO_TCP && (v4_pkt[33] & 0x12) == 0x12 {
            rx_v6_to_v4_packets += 1;
            rx_tcp_ok = true;
            break;
        }
    }
    if !rx_tcp_ok {
        return Err("AF_PACKET BPF RX socket did not receive NAT64 IPv6 TCP SYN-ACK".into());
    }

    // Sniff clatw1 for 120 ms to confirm the host IPv6 stack emitted 0 TCP RSTs and 0 ICMPv6 Unreachables.
    let mut kernel_tcp_rsts = 0u64;
    let sniff_deadline = Instant::now() + Duration::from_millis(120);
    while Instant::now() < sniff_deadline {
        if !poll_readable(tap_fd.as_raw_fd(), 25) {
            continue;
        }
        let mut src_sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        let mut slen = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                tap_fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
                (&mut src_sll as *mut libc::sockaddr_ll).cast::<libc::sockaddr>(),
                &mut slen,
            )
        };
        if n < 48 || u32::from(src_sll.sll_pkttype) == PACKET_OUTGOING {
            continue;
        }
        let pkt = &buf[..n as usize];
        if (pkt[0] >> 4) != 6 {
            continue;
        }
        let is_tcp_rst = pkt[6] == PROTO_TCP && pkt.len() >= 60 && (pkt[53] & 0x04) != 0;
        let is_icmp6_unreach = pkt[6] == PROTO_ICMPV6 && pkt[40] == 1;
        if is_tcp_rst || is_icmp6_unreach {
            kernel_tcp_rsts += 1;
        }
    }

    drop(udp_sock);
    drop(tap_fd);
    drop(clat_rx);
    drop(clat_tx);
    drop(tun_fd);
    drop(guard);

    Ok(WireSelfTestResult {
        wire_roundtrip_ok: rx_v6_to_v4_packets >= 2 && kernel_tcp_rsts == 0,
        rx_v6_to_v4_packets,
        kernel_tcp_rsts,
    })
}

/// Live `/dev/net/tun` + RFC 7915 + real-kernel bidirectional wire loopback self-test:
/// validates TUN creation/cleanup, TCP/UDP/ICMP Echo v4<->v6 round-trip translation,
/// and real `veth` + `AF_PACKET`/BPF RX + `IPPROTO_RAW` TX + 0 kernel TCP RST proof.
pub fn run_tun_loopback_selftest() -> Result<ClatSelfTestReceipt, String> {
    let (fd, actual_name) = open_tun("clat-test")?;
    let tun_created = netlink::list_links()
        .map(|links| links.iter().any(|l| l.name == actual_name))
        .unwrap_or(false);

    let clat_v6: Ipv6Addr = "2001:db8:cafe:1::464c:2".parse().unwrap();
    let remote_v4 = Ipv4Addr::new(1, 1, 1, 1);

    // Build synthetic IPv4 TCP, UDP, and ICMP Echo packets and round-trip v4->v6->v4.
    let tcp_v4 = build_test_v4_packet(CLAT_LOCAL_V4, remote_v4, PROTO_TCP, &[
        0x12, 0x34, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xfa, 0xf0, 0, 0, 0, 0,
    ]);
    let tcp_roundtrip_ok = verify_roundtrip_v4(&tcp_v4, clat_v6, WELL_KNOWN_NAT64_PREFIX);

    let udp_v4 = build_test_v4_packet(CLAT_LOCAL_V4, remote_v4, PROTO_UDP, &[
        0x13, 0x88, 0x00, 0x35, 0x00, 0x0c, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef,
    ]);
    let udp_roundtrip_ok = verify_roundtrip_v4(&udp_v4, clat_v6, WELL_KNOWN_NAT64_PREFIX);

    let icmp_v4 = build_test_v4_packet(CLAT_LOCAL_V4, remote_v4, PROTO_ICMPV4, &[
        8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'p', b'i', b'n', b'g',
    ]);
    let icmp_roundtrip_ok = verify_roundtrip_v4(&icmp_v4, clat_v6, WELL_KNOWN_NAT64_PREFIX);

    drop(fd);

    let (wire_roundtrip_ok, rx_v6_to_v4_packets, kernel_tcp_rsts, wire_detail) =
        match run_wire_loopback_selftest() {
            Ok(w) => (
                w.wire_roundtrip_ok,
                w.rx_v6_to_v4_packets,
                w.kernel_tcp_rsts,
                None,
            ),
            Err(e) => (false, 0, 0, Some(e)),
        };

    let tun_cleaned_up = netlink::list_links()
        .map(|links| !links.iter().any(|l| l.name == actual_name || l.name == "clatw0"))
        .unwrap_or(true);

    Ok(ClatSelfTestReceipt {
        tun_created,
        tun_iface: actual_name,
        tun_cleaned_up,
        tcp_roundtrip_ok,
        udp_roundtrip_ok,
        icmp_roundtrip_ok,
        wire_roundtrip_ok,
        rx_v6_to_v4_packets,
        kernel_tcp_rsts,
        wire_detail,
    })
}

fn build_test_v4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut l4 = payload.to_vec();
    match proto {
        PROTO_TCP if l4.len() >= 20 => {
            l4[16] = 0;
            l4[17] = 0;
            let s = pseudo_sum_v4(src, dst, PROTO_TCP, l4.len() as u16) + sum_ones_complement(&l4);
            l4[16..18].copy_from_slice(&(!fold_u32(s)).to_be_bytes());
        }
        PROTO_UDP if l4.len() >= 8 => {
            l4[6] = 0;
            l4[7] = 0;
            let s = pseudo_sum_v4(src, dst, PROTO_UDP, l4.len() as u16) + sum_ones_complement(&l4);
            let c = !fold_u32(s);
            l4[6..8].copy_from_slice(&(if c == 0 { 0xFFFF } else { c }).to_be_bytes());
        }
        PROTO_ICMPV4 if l4.len() >= 8 => {
            l4[2] = 0;
            l4[3] = 0;
            let c = internet_checksum(&l4);
            l4[2..4].copy_from_slice(&c.to_be_bytes());
        }
        _ => {}
    }
    let total = (20 + l4.len()) as u16;
    let mut pkt = Vec::with_capacity(usize::from(total));
    pkt.push(0x45);
    pkt.push(0);
    pkt.extend_from_slice(&total.to_be_bytes());
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(proto);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let ck = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ck.to_be_bytes());
    pkt.extend_from_slice(&l4);
    pkt
}

fn verify_roundtrip_v4(pkt: &[u8], clat_v6: Ipv6Addr, prefix: [u8; 12]) -> bool {
    let Ok(mut v6) = translate_v4_to_v6(pkt, clat_v6, prefix) else {
        return false;
    };
    // Swap src and dst in the IPv6 packet so it simulates a return packet from remote -> CLAT.
    let mut src_oct = [0u8; 16];
    let mut dst_oct = [0u8; 16];
    src_oct.copy_from_slice(&v6[8..24]);
    dst_oct.copy_from_slice(&v6[24..40]);
    v6[8..24].copy_from_slice(&dst_oct);
    v6[24..40].copy_from_slice(&src_oct);
    let Ok(v4_back) = translate_v6_to_v4(&v6, CLAT_LOCAL_V4, prefix) else {
        return false;
    };
    v4_back.len() == pkt.len() && internet_checksum(&v4_back[..20]) == 0
}

/// Detect whether the active cellular WAN bearer is IPv6-only (global IPv6 present, no global IPv4).
pub fn detect_wan_ipv6_state() -> Option<(String, i32, u32, Ipv6Addr, bool)> {
    let links = netlink::list_links().ok()?;
    let addrs = netlink::list_addrs().ok()?;
    let mut candidates: Vec<&netlink::NetlinkLink> = links
        .iter()
        .filter(|l| l.name.starts_with("rmnet_data") && l.up && l.lower_up)
        .collect();
    candidates.sort_by(|a, b| a.name.cmp(&b.name));
    for link in candidates {
        let mut has_v4 = false;
        let mut v6_addr: Option<Ipv6Addr> = None;
        for a in addrs.iter().filter(|a| a.ifindex == link.ifindex && a.scope < 253) {
            match a.address.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4))
                    if !v4.is_unspecified() && !v4.is_loopback() && !v4.is_link_local() =>
                {
                    has_v4 = true;
                }
                Ok(IpAddr::V6(v6))
                    if !v6.is_unspecified()
                        && !v6.is_loopback()
                        && !v6.is_unicast_link_local()
                        && !v6.is_multicast()
                        && v6_addr.is_none() =>
                {
                    v6_addr = Some(v6);
                }
                _ => {}
            }
        }
        if let Some(v6) = v6_addr {
            return Some((link.name.clone(), link.ifindex, link.mtu, v6, !has_v4));
        }
    }
    None
}

pub fn current_runtime() -> ClatRuntime {
    runtime_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

struct ClatSessionParams {
    wan_iface: String,
    wan_ifindex: i32,
    wan_mtu: u32,
    wan_v6: Ipv6Addr,
    nat64_prefix: [u8; 12],
    nat64_source: &'static str,
}

/// Run the CLAT packet pump until `cancel` is notified, WAN IPv6 state changes, or a fatal
/// socket error occurs. Cleanly removes kernel RST suppression, proxy NDP, default route,
/// and TUN device on exit.
async fn run_clat_session(
    cfg: &ClatConfig,
    params: ClatSessionParams,
    cancel: &Notify,
) -> Result<(), String> {
    let ClatSessionParams {
        wan_iface,
        wan_ifindex,
        wan_mtu,
        wan_v6,
        nat64_prefix,
        nat64_source,
    } = params;
    let initial_wan_prefix = crate::dataplane::ipv6::mask_ipv6_prefix(wan_v6, 64);
    let clat_v6 = derive_clat_ipv6(wan_v6);
    let mtu = compute_clat_mtu(Some(wan_mtu));
    let iface_name = cfg.iface.trim().to_string();

    let (tun_fd, actual_name) = open_tun(&iface_name)?;
    let tun_link = netlink::list_links()?
        .into_iter()
        .find(|l| l.name == actual_name)
        .ok_or_else(|| format!("CLAT TUN {actual_name} missing after open"))?;

    netlink::set_virtual_link_mtu(&actual_name, tun_link.ifindex, mtu)?;
    netlink::replace_virtual_addr(
        &actual_name,
        tun_link.ifindex,
        IpAddr::V4(CLAT_LOCAL_V4),
        CLAT_LOCAL_V4_PREFIX,
    )?;
    netlink::set_virtual_link_up(&actual_name, tun_link.ifindex, true)?;
    netlink::replace_static_route_v4(
        Ipv4Addr::UNSPECIFIED,
        0,
        None,
        Some(tun_link.ifindex),
        TABLE_MAIN,
        Some(512),
    )?;

    // NEVER assign `clat_v6/128` as a local host address on `wan_iface`.
    // Only configure Proxy NDP on non-rawip (Ethernet/veth) WAN links; ARPHRD_RAWIP (519)
    // cellular rmnet links route the entire /64 directly without L2 Neighbor Discovery.
    let installed_proxy_ndp = if !wan_iface_is_rawip(&wan_iface) {
        let _ = set_clat_wan_proxy_ndp(&wan_iface, true);
        netlink::add_proxy_ndp_neigh(wan_ifindex, clat_v6).is_ok()
    } else {
        false
    };

    // Suppress host kernel IPv6 input/forward for `clat_v6` so Linux never emits TCP RST or
    // ICMPv6 Destination Unreachable while our AF_PACKET socket handles return traffic.
    crate::dataplane::firewall_nft::set_active_clat_v6(Some(clat_v6));
    let _ = crate::dataplane::firewall_nft::reapply_live_firewall().await;

    let setup_sockets = || -> Result<(OwnedFd, OwnedFd), String> {
        let rx_fd = open_packet_v6_rx_socket(wan_ifindex, clat_v6)?;
        let tx_fd = open_raw_v6_tx_socket(&wan_iface)?;
        Ok((rx_fd, tx_fd))
    };

    let (rx_fd, tx_fd) = match setup_sockets() {
        Ok(pair) => pair,
        Err(e) => {
            if installed_proxy_ndp {
                let _ = netlink::del_proxy_ndp_neigh(wan_ifindex, clat_v6);
            }
            crate::dataplane::firewall_nft::set_active_clat_v6(None);
            let _ = crate::dataplane::firewall_nft::reapply_live_firewall().await;
            let _ = netlink::del_static_route_v4(
                Ipv4Addr::UNSPECIFIED,
                0,
                None,
                Some(tun_link.ifindex),
                TABLE_MAIN,
                Some(512),
            );
            drop(tun_fd);
            return Err(e);
        }
    };

    // SAFETY: `tun_fd` and `rx_fd` are valid non-blocking OwnedFds owned exclusively by AsyncFd.
    let tun_afd = match unsafe { tokio::io::unix::AsyncFd::register(tun_fd) } {
        Ok(afd) => afd,
        Err(e) => {
            if installed_proxy_ndp {
                let _ = netlink::del_proxy_ndp_neigh(wan_ifindex, clat_v6);
            }
            crate::dataplane::firewall_nft::set_active_clat_v6(None);
            let _ = crate::dataplane::firewall_nft::reapply_live_firewall().await;
            let _ = netlink::del_static_route_v4(
                Ipv4Addr::UNSPECIFIED,
                0,
                None,
                Some(tun_link.ifindex),
                TABLE_MAIN,
                Some(512),
            );
            return Err(format!("AsyncFd(clat tun): {e}"));
        }
    };
    let rx_afd = match unsafe { tokio::io::unix::AsyncFd::register(rx_fd) } {
        Ok(afd) => afd,
        Err(e) => {
            if installed_proxy_ndp {
                let _ = netlink::del_proxy_ndp_neigh(wan_ifindex, clat_v6);
            }
            crate::dataplane::firewall_nft::set_active_clat_v6(None);
            let _ = crate::dataplane::firewall_nft::reapply_live_firewall().await;
            let _ = netlink::del_static_route_v4(
                Ipv4Addr::UNSPECIFIED,
                0,
                None,
                Some(tun_link.ifindex),
                TABLE_MAIN,
                Some(512),
            );
            drop(tun_afd);
            return Err(format!("AsyncFd(clat packet rx): {e}"));
        }
    };

    {
        let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
        *rt = ClatRuntime {
            active: true,
            iface: actual_name.clone(),
            wan_iface: Some(wan_iface.clone()),
            local_v4: Some(format!("{CLAT_LOCAL_V4}/{CLAT_LOCAL_V4_PREFIX}")),
            local_v6: Some(format!("{clat_v6}/128")),
            nat64_prefix: Some(format_nat64_prefix_96(&nat64_prefix)),
            nat64_source: nat64_source.to_string(),
            mtu: Some(mtu),
            updated_at_ms: mono_ms(),
            ..Default::default()
        };
    }

    let mut tun_buf = vec![0u8; 2048];
    let mut v6_buf = vec![0u8; 2048];
    let mut session_res: Result<(), String> = Ok(());
    let mut wan_poll = tokio::time::interval(Duration::from_secs(3));
    wan_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    wan_poll.tick().await;

    loop {
        tokio::select! {
            () = cancel.notified() => break,
            _ = wan_poll.tick() => {
                let cur_cfg = load_clat_config();
                if cur_cfg.mode == "off" || cur_cfg.iface.trim() != actual_name {
                    break;
                }
                let wan_state = tokio::task::spawn_blocking(detect_wan_ipv6_state)
                    .await
                    .ok()
                    .flatten();
                match wan_state {
                    None => break,
                    Some((cur_wan, cur_ifindex, _, cur_v6, cur_is_v6_only)) => {
                        if cur_cfg.mode == "auto" && !cur_is_v6_only {
                            break;
                        }
                        let cur_prefix = crate::dataplane::ipv6::mask_ipv6_prefix(cur_v6, 64);
                        if cur_wan != wan_iface
                            || cur_ifindex != wan_ifindex
                            || cur_prefix != initial_wan_prefix
                        {
                            break;
                        }
                    }
                }
            }
            rd = tun_afd.readable() => {
                let Ok(mut guard) = rd else { break };
                loop {
                    let n = unsafe {
                        libc::read(
                            tun_afd.get_ref().as_raw_fd(),
                            tun_buf.as_mut_ptr().cast::<libc::c_void>(),
                            tun_buf.len(),
                        )
                    };
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if e.raw_os_error() == Some(libc::EAGAIN) {
                            guard.clear_ready();
                            break;
                        }
                        if e.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        session_res = Err(format!("clat tun read: {e}"));
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                    match translate_v4_to_v6(&tun_buf[..n as usize], clat_v6, nat64_prefix) {
                        Ok(v6_pkt) if v6_pkt.len() >= 40 => {
                            let mut dst: libc::sockaddr_in6 = unsafe { mem::zeroed() };
                            dst.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                            dst.sin6_addr.s6_addr.copy_from_slice(&v6_pkt[24..40]);
                            let sent = unsafe {
                                libc::sendto(
                                    tx_fd.as_raw_fd(),
                                    v6_pkt.as_ptr().cast::<libc::c_void>(),
                                    v6_pkt.len(),
                                    0,
                                    (&dst as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                                    mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                                )
                            };
                            let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                            if sent < 0 {
                                rt.translate_errors = rt.translate_errors.saturating_add(1);
                                rt.last_error = Some(format!(
                                    "clat raw6 sendto: {}",
                                    io::Error::last_os_error()
                                ));
                            } else {
                                rt.tx_v4_to_v6_packets = rt.tx_v4_to_v6_packets.saturating_add(1);
                            }
                            rt.updated_at_ms = mono_ms();
                        }
                        _ => {
                            let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                            rt.translate_errors = rt.translate_errors.saturating_add(1);
                            rt.updated_at_ms = mono_ms();
                        }
                    }
                }
                if session_res.is_err() {
                    break;
                }
            }
            rd = rx_afd.readable() => {
                let Ok(mut guard) = rd else { break };
                loop {
                    let n = unsafe {
                        libc::recv(
                            rx_afd.get_ref().as_raw_fd(),
                            v6_buf.as_mut_ptr().cast::<libc::c_void>(),
                            v6_buf.len(),
                            0,
                        )
                    };
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if e.raw_os_error() == Some(libc::EAGAIN) {
                            guard.clear_ready();
                            break;
                        }
                        if e.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        session_res = Err(format!("clat packet rx recv: {e}"));
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                    match translate_v6_to_v4(&v6_buf[..n as usize], CLAT_LOCAL_V4, nat64_prefix) {
                        Ok(v4_pkt) => {
                            let written = unsafe {
                                libc::write(
                                    tun_afd.get_ref().as_raw_fd(),
                                    v4_pkt.as_ptr().cast::<libc::c_void>(),
                                    v4_pkt.len(),
                                )
                            };
                            let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                            if written < 0 {
                                rt.translate_errors = rt.translate_errors.saturating_add(1);
                                rt.last_error = Some(format!(
                                    "clat tun write: {}",
                                    io::Error::last_os_error()
                                ));
                            } else {
                                rt.rx_v6_to_v4_packets = rt.rx_v6_to_v4_packets.saturating_add(1);
                            }
                            rt.updated_at_ms = mono_ms();
                        }
                        Err(_) => {
                            let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                            rt.translate_errors = rt.translate_errors.saturating_add(1);
                            rt.updated_at_ms = mono_ms();
                        }
                    }
                }
                if session_res.is_err() {
                    break;
                }
            }
        }
    }

    // Clean teardown: remove proxy NDP, clear firewall RST suppression, delete default route,
    // and drop `tun_afd` so `clat0` is destroyed in the kernel.
    if installed_proxy_ndp {
        let _ = netlink::del_proxy_ndp_neigh(wan_ifindex, clat_v6);
    }
    crate::dataplane::firewall_nft::set_active_clat_v6(None);
    let _ = crate::dataplane::firewall_nft::reapply_live_firewall().await;
    let _ = netlink::del_static_route_v4(
        Ipv4Addr::UNSPECIFIED,
        0,
        None,
        Some(tun_link.ifindex),
        TABLE_MAIN,
        Some(512),
    );
    drop(rx_afd);
    drop(tx_fd);
    drop(tun_afd);
    {
        let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
        rt.active = false;
        rt.updated_at_ms = mono_ms();
        rt.last_error = session_res.as_ref().err().cloned();
    }
    session_res
}

/// Spawn the background CLAT supervisor loop. Idles cleanly when `mode == "off"`.
pub fn spawn_clat_supervisor(_app: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let wake = wake_handle();
        loop {
            let cfg = load_clat_config();
            if cfg.mode == "off" {
                {
                    let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                    rt.active = false;
                    rt.iface = cfg.iface.clone();
                    rt.nat64_source = "none".into();
                    rt.updated_at_ms = mono_ms();
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(30)) => {}
                    () = wake.notified() => {}
                }
                continue;
            }

            let wan = tokio::task::spawn_blocking(detect_wan_ipv6_state)
                .await
                .ok()
                .flatten();
            let Some((wan_iface, wan_ifindex, wan_mtu, wan_v6, is_v6_only)) = wan else {
                {
                    let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                    rt.active = false;
                    rt.iface = cfg.iface.clone();
                    rt.last_error = Some("waiting for active IPv6 cellular bearer".into());
                    rt.updated_at_ms = mono_ms();
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                    () = wake.notified() => {}
                }
                continue;
            };

            if cfg.mode == "auto" && !is_v6_only {
                {
                    let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                    rt.active = false;
                    rt.iface = cfg.iface.clone();
                    rt.wan_iface = Some(wan_iface);
                    rt.nat64_source = "none".into();
                    rt.last_error = None;
                    rt.updated_at_ms = mono_ms();
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(10)) => {}
                    () = wake.notified() => {}
                }
                continue;
            }

            let (prefix, source) = if let Some(p) = discover_nat64_rfc7050().await {
                (p, "rfc7050")
            } else {
                let fb = parse_nat64_prefix_96(&cfg.fallback_nat64_prefix)
                    .unwrap_or(WELL_KNOWN_NAT64_PREFIX);
                (fb, "fallback")
            };

            if let Err(e) = run_clat_session(
                &cfg,
                ClatSessionParams {
                    wan_iface,
                    wan_ifindex,
                    wan_mtu,
                    wan_v6,
                    nat64_prefix: prefix,
                    nat64_source: source,
                },
                wake,
            )
            .await
            {
                {
                    let mut rt = runtime_slot().lock().unwrap_or_else(|e| e.into_inner());
                    rt.last_error = Some(e);
                    rt.updated_at_ms = mono_ms();
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                    () = wake.notified() => {}
                }
            }
        }
    })
}

// ── HTTP routes (`/api/v1/dataplane/clat*`) ──────────────────────────────────

pub fn routes() -> Router<HttpCtx> {
    Router::new().route("/api/v1/dataplane/clat", get(get_clat).put(put_clat))
}

pub async fn get_clat() -> Response {
    ok(serde_json::json!({
        "status": "ok",
        "config": load_clat_config(),
        "runtime": current_runtime(),
    }))
}

pub async fn put_clat(State(ctx): State<HttpCtx>, Json(cfg): Json<ClatConfig>) -> Response {
    if let Err(e) = validate_clat_config(&cfg) {
        return bad(e);
    }
    let _g = mutate_lock().await;
    if let Err(e) = save_clat_config(&cfg) {
        return server(e);
    }
    wake_handle().notify_one();
    audit(
        &ctx,
        format!(
            "clat: updated (mode={}, iface={}, fallback={})",
            cfg.mode, cfg.iface, cfg.fallback_nat64_prefix
        ),
    );
    ok(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "runtime": current_runtime(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_opt_in_off_and_validates() {
        let cfg = ClatConfig::default();
        assert_eq!(cfg.mode, "off");
        assert_eq!(cfg.iface, "clat0");
        assert_eq!(cfg.fallback_nat64_prefix, "64:ff9b::/96");
        assert!(validate_clat_config(&cfg).is_ok());

        let mut bad = cfg.clone();
        bad.mode = "invalid".into();
        assert!(validate_clat_config(&bad).is_err());

        let mut bad_if = cfg.clone();
        bad_if.iface = "eth0".into();
        assert!(validate_clat_config(&bad_if).is_err());

        let mut bad_pfx = cfg.clone();
        bad_pfx.fallback_nat64_prefix = "64:ff9b::/64".into();
        assert!(validate_clat_config(&bad_pfx).is_err());
    }

    #[test]
    fn translates_tcp_and_udp_v4_to_v6_and_back_with_exact_checksums() {
        let clat_v6: Ipv6Addr = "2001:db8:1:2::464c:2".parse().unwrap();
        let remote_v4 = Ipv4Addr::new(198, 51, 100, 42);
        let prefix = WELL_KNOWN_NAT64_PREFIX;

        // 1. TCP SYN packet
        let tcp_payload = [
            0xc3, 0x50, 0x01, 0xbb, // sport 50000, dport 443
            0x01, 0x02, 0x03, 0x04, // seq
            0x00, 0x00, 0x00, 0x00, // ack
            0x50, 0x02, 0xfa, 0xf0, // data offset 5, SYN, window
            0x00, 0x00, 0x00, 0x00, // cksum, urg
        ];
        let v4 = build_test_v4_packet(CLAT_LOCAL_V4, remote_v4, PROTO_TCP, &tcp_payload);
        let v6 = translate_v4_to_v6(&v4, clat_v6, prefix).unwrap();
        assert_eq!(v6[0] >> 4, 6);
        assert_eq!(v6[6], PROTO_TCP);
        assert_eq!(v6[7], 63); // TTL decremented
        assert_eq!(&v6[8..24], &clat_v6.octets());
        assert_eq!(&v6[24..40], &synthesize_nat64_v6(&prefix, remote_v4).octets());
        // Verify TCP checksum over IPv6 pseudo-header + TCP segment folds to 0!
        let tcp_v6_verify = full_l4_checksum_v6(
            clat_v6,
            synthesize_nat64_v6(&prefix, remote_v4),
            PROTO_TCP,
            &v6[40..],
        );
        assert_eq!(tcp_v6_verify, 0, "TCP IPv6 checksum mismatch");

        // Now reverse direction (swap src/dst as return packet from NAT64)
        let mut v6_ret = v6.clone();
        v6_ret[8..24].copy_from_slice(&v6[24..40]);
        v6_ret[24..40].copy_from_slice(&v6[8..24]);
        let v4_ret = translate_v6_to_v4(&v6_ret, CLAT_LOCAL_V4, prefix).unwrap();
        assert_eq!(v4_ret[0], 0x45);
        assert_eq!(v4_ret[8], 62);
        assert_eq!(v4_ret[9], PROTO_TCP);
        assert_eq!(internet_checksum(&v4_ret[..20]), 0);
        assert_eq!(&v4_ret[12..16], &remote_v4.octets());
        assert_eq!(&v4_ret[16..20], &CLAT_LOCAL_V4.octets());
        let tcp_v4_verify = !fold_u32(
            pseudo_sum_v4(remote_v4, CLAT_LOCAL_V4, PROTO_TCP, (v4_ret.len() - 20) as u16)
                + sum_ones_complement(&v4_ret[20..]),
        );
        assert_eq!(tcp_v4_verify, 0, "TCP IPv4 return checksum mismatch");

        // 2. UDP packet with zero IPv4 checksum (must get valid non-zero IPv6 checksum!)
        let mut udp_v4 = build_test_v4_packet(
            CLAT_LOCAL_V4,
            remote_v4,
            PROTO_UDP,
            &[0x13, 0x88, 0x00, 0x35, 0x00, 0x0c, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd],
        );
        udp_v4[26] = 0;
        udp_v4[27] = 0;
        let udp_v6 = translate_v4_to_v6(&udp_v4, clat_v6, prefix).unwrap();
        assert_ne!(&udp_v6[46..48], &[0, 0], "IPv6 UDP checksum must not be 0");
        assert_eq!(
            full_l4_checksum_v6(
                clat_v6,
                synthesize_nat64_v6(&prefix, remote_v4),
                PROTO_UDP,
                &udp_v6[40..],
            ),
            0
        );
    }

    #[test]
    fn translates_icmp_echo_and_packet_too_big_bidirectionally() {
        let clat_v6: Ipv6Addr = "2001:db8:1:2::464c:2".parse().unwrap();
        let remote_v4 = Ipv4Addr::new(8, 8, 8, 8);
        let prefix = WELL_KNOWN_NAT64_PREFIX;

        // ICMPv4 Echo Request -> ICMPv6 Echo Request (128)
        let echo_v4 = build_test_v4_packet(
            CLAT_LOCAL_V4,
            remote_v4,
            PROTO_ICMPV4,
            &[8, 0, 0, 0, 0x00, 0x42, 0x00, 0x07, b't', b'e', b's', b't'],
        );
        let echo_v6 = translate_v4_to_v6(&echo_v4, clat_v6, prefix).unwrap();
        assert_eq!(echo_v6[6], PROTO_ICMPV6);
        assert_eq!(echo_v6[40], 128);
        assert_eq!(echo_v6[41], 0);
        assert_eq!(
            full_l4_checksum_v6(
                clat_v6,
                synthesize_nat64_v6(&prefix, remote_v4),
                PROTO_ICMPV6,
                &echo_v6[40..],
            ),
            0
        );

        // ICMPv6 Packet Too Big (Type 2, MTU 1400) -> ICMPv4 Frag Needed (Type 3, Code 4, MTU 1380)
        let inner_v6 = echo_v6.clone();
        let mut ptb = vec![2u8, 0, 0, 0];
        ptb.extend_from_slice(&1400u32.to_be_bytes());
        ptb.extend_from_slice(&inner_v6);
        let src_v6 = synthesize_nat64_v6(&prefix, remote_v4);
        let ptb_ck = full_l4_checksum_v6(src_v6, clat_v6, PROTO_ICMPV6, &ptb);
        ptb[2..4].copy_from_slice(&ptb_ck.to_be_bytes());

        let mut pkt6 = Vec::with_capacity(40 + ptb.len());
        pkt6.extend_from_slice(&(6u32 << 28).to_be_bytes());
        pkt6.extend_from_slice(&(ptb.len() as u16).to_be_bytes());
        pkt6.push(PROTO_ICMPV6);
        pkt6.push(64);
        pkt6.extend_from_slice(&src_v6.octets());
        pkt6.extend_from_slice(&clat_v6.octets());
        pkt6.extend_from_slice(&ptb);

        let v4_ptb = translate_v6_to_v4(&pkt6, CLAT_LOCAL_V4, prefix).unwrap();
        assert_eq!(v4_ptb[9], PROTO_ICMPV4);
        assert_eq!(v4_ptb[20], 3); // Dest Unreachable
        assert_eq!(v4_ptb[21], 4); // Fragmentation Needed
        assert_eq!(u16::from_be_bytes([v4_ptb[26], v4_ptb[27]]), 1380); // 1400 - 20
        assert_eq!(internet_checksum(&v4_ptb[20..]), 0);
        // Embedded inner packet must be translated back to IPv4!
        assert_eq!(v4_ptb[28] >> 4, 4);
    }

    #[test]
    fn parses_rfc8781_pref64_and_rfc7050_ipv4only_aaaa() {
        // RFC 8781 PREF64 option: Type 38, Len 2, lifetime 1800s (scaled 225 << 3 | PLC 0 = 0x0708), 64:ff9b::/96
        let mut opts = vec![
            1, 1, 0, 0, 0, 0, 0, 0, // Dummy SLLAO option (8 bytes)
            RA_OPT_PREF64, 2, 0x07, 0x08,
        ];
        opts.extend_from_slice(&WELL_KNOWN_NAT64_PREFIX);
        let parsed = parse_ra_pref64_option(&opts).unwrap();
        assert_eq!(parsed.prefix_len, 96);
        assert_eq!(parsed.lifetime_secs, 1800);
        assert_eq!(parsed.prefix, "64:ff9b::".parse::<Ipv6Addr>().unwrap());

        // RFC 7050 ipv4only.arpa AAAA synthesis
        let a1: Ipv6Addr = "2001:db8:64::192.0.0.170".parse().unwrap();
        let a2: Ipv6Addr = "2001:db8:64::192.0.0.171".parse().unwrap();
        let p = parse_rfc7050_ipv4only_aaaa(&[a1, a2]).unwrap();
        assert_eq!(format_nat64_prefix_96(&p), "2001:db8:64::/96");

        // Mismatched prefixes rejected
        let bad: Ipv6Addr = "64:ff9b::192.0.0.171".parse().unwrap();
        assert!(parse_rfc7050_ipv4only_aaaa(&[a1, bad]).is_none());

        // MTU and CLAT IPv6 derivation
        assert_eq!(compute_clat_mtu(Some(1500)), 1452);
        assert_eq!(compute_clat_mtu(Some(1428)), 1408);
        assert_eq!(compute_clat_mtu(Some(1280)), 1280);
        assert_eq!(
            derive_clat_ipv6("2001:db8:abcd:ef01::1234".parse().unwrap()),
            "2001:db8:abcd:ef01::464c:2".parse::<Ipv6Addr>().unwrap()
        );
    }

    fn eval_test_bpf(prog: &[SockFilter], pkt: &[u8], pkt_type: u32) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < prog.len() {
            let insn = prog[pc];
            pc += 1;
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    if insn.k == SKF_AD_OFF.wrapping_add(SKF_AD_PKTTYPE) {
                        acc = pkt_type;
                    } else {
                        let off = insn.k as usize;
                        if off + 4 > pkt.len() {
                            return 0;
                        }
                        acc = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
                    }
                }
                c if c == (BPF_LD | BPF_B | BPF_ABS) => {
                    let off = insn.k as usize;
                    if off >= pkt.len() {
                        return 0;
                    }
                    acc = u32::from(pkt[off]);
                }
                c if c == (BPF_ALU | BPF_AND | BPF_K) => acc &= insn.k,
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    pc += usize::from(if acc == insn.k { insn.jt } else { insn.jf });
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("unexpected BPF opcode {other:#x}"),
            }
        }
        0
    }

    #[test]
    fn builds_and_executes_clat_rx_bpf_filter_accurately() {
        let clat_v6: Ipv6Addr = "2607:fb90:1234:5678::464c:2".parse().unwrap();
        let prog = build_clat_rx_bpf(clat_v6);
        assert_eq!(mem::size_of::<SockFilter>(), 8);
        assert_eq!(prog[0].k, SKF_AD_OFF.wrapping_add(SKF_AD_PKTTYPE));
        assert_eq!(prog[1].k, PACKET_OUTGOING);
        assert_eq!(prog[5].k, 24);
        assert_eq!(prog[6].k, 0x2607_fb90);
        assert_eq!(prog[7].k, 28);
        assert_eq!(prog[8].k, 0x1234_5678);
        assert_eq!(prog[9].k, 32);
        assert_eq!(prog[10].k, 0x0000_0000);
        assert_eq!(prog[11].k, 36);
        assert_eq!(prog[12].k, 0x464c_0002);
        assert_eq!(prog[13].k, CLAT_BPF_SNAPLEN);
        assert_eq!(prog[14].k, 0);

        let src: Ipv6Addr = "64:ff9b::c633:6401".parse().unwrap();
        let matching = build_test_v6_packet(src, clat_v6, PROTO_UDP, &[0; 12]);
        assert_eq!(eval_test_bpf(&prog, &matching, 0), CLAT_BPF_SNAPLEN);
        // Outgoing packet must be rejected to prevent TX loopback.
        assert_eq!(eval_test_bpf(&prog, &matching, PACKET_OUTGOING), 0);

        // Wrong destination IPv6 rejected.
        let other_dst: Ipv6Addr = "2607:fb90:1234:5678::1".parse().unwrap();
        let wrong_dst = build_test_v6_packet(src, other_dst, PROTO_UDP, &[0; 12]);
        assert_eq!(eval_test_bpf(&prog, &wrong_dst, 0), 0);

        // Non-IPv6 version nibble rejected.
        let mut bad_ver = matching.clone();
        bad_ver[0] = 0x45;
        assert_eq!(eval_test_bpf(&prog, &bad_ver, 0), 0);

        // Truncated packet (< 40 bytes) rejected.
        assert_eq!(eval_test_bpf(&prog, &matching[..36], 0), 0);
    }

    #[test]
    fn wire_loopback_selftest_passes_or_skips_when_unprivileged() {
        match run_wire_loopback_selftest() {
            Ok(res) => {
                assert!(res.wire_roundtrip_ok, "expected bidirectional wire roundtrip to pass");
                assert!(res.rx_v6_to_v4_packets >= 2);
                assert_eq!(res.kernel_tcp_rsts, 0);
            }
            Err(e)
                if e.contains("Operation not permitted")
                    || e.contains("Permission denied")
                    || e.contains("No such file or directory") =>
            {
                // Unprivileged build/test environment cannot create veth/TUN/AF_PACKET sockets.
            }
            Err(e) => panic!("unexpected wire loopback selftest error: {e}"),
        }
    }
}
