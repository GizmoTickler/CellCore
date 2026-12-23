//! QMI Wireless Data Service (`WDS`, `0x01`) client helpers for dual-stack
//! data session control, mux binding, runtime IP/DNS/MTU settings, and 3GPP
//! profile inspection.

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use serde::Serialize;

use super::{
    QmiClient, QmiError,
    codec::{TlvWriter, check_result_tlv, find_tlv, read_u8, read_u16_le, read_u32_le},
};

pub const WDS_START_NETWORK_INTERFACE: u16 = 0x0020;
pub const WDS_STOP_NETWORK_INTERFACE: u16 = 0x0021;
pub const WDS_GET_PKT_SRVC_STATUS: u16 = 0x0022;
pub const WDS_PKT_SRVC_STATUS_IND: u16 = 0x0022;
#[allow(dead_code)]
pub const WDS_GET_CURRENT_CHANNEL_RATE: u16 = 0x0023;
pub const WDS_GET_PKT_STATISTICS: u16 = 0x0024;
pub const WDS_CREATE_PROFILE: u16 = 0x0027;
pub const WDS_MODIFY_PROFILE_SETTINGS: u16 = 0x0028;
pub const WDS_DELETE_PROFILE: u16 = 0x0029;
pub const WDS_GET_PROFILE_LIST: u16 = 0x002A;
pub const WDS_GET_PROFILE_SETTINGS: u16 = 0x002B;
pub const WDS_GET_RUNTIME_SETTINGS: u16 = 0x002D;
pub const WDS_SET_CLIENT_IP_FAMILY_PREF: u16 = 0x004D;
pub const WDS_SET_AUTO_CONNECT: u16 = 0x0051;
pub const WDS_BIND_MUX_DATA_PORT: u16 = 0x00A2;

pub const RUNTIME_SETTINGS_MASK: u32 = 0x0000_6B10;
pub const PKT_STATS_MASK_ALL: u32 = 0x0000_03FF;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PktConnStatus {
    Disconnected,
    Connected,
    Suspended,
    Authenticating,
    Unknown(u8),
}

impl PktConnStatus {
    pub fn from_raw(v: u8) -> Self {
        match v {
            1 => Self::Disconnected,
            2 => Self::Connected,
            3 => Self::Suspended,
            4 => Self::Authenticating,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PktSrvcStatus {
    pub status: PktConnStatus,
    pub reconfig_required: bool,
    pub ip_family: Option<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WdsRuntimeSettings {
    pub ipv4_addr: Option<String>,
    pub ipv4_gateway: Option<String>,
    pub ipv4_netmask: Option<String>,
    pub ipv4_prefix_len: Option<u8>,
    pub ipv4_dns1: Option<String>,
    pub ipv4_dns2: Option<String>,
    pub ipv6_addr: Option<String>,
    pub ipv6_prefix_len: Option<u8>,
    pub ipv6_gateway: Option<String>,
    pub ipv6_dns1: Option<String>,
    pub ipv6_dns2: Option<String>,
    pub mtu: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WdsProfileSummary {
    pub index: u8,
    pub name: String,
    pub pdp_type: Option<&'static str>,
    pub apn: String,
    pub username: String,
    pub auth: Option<&'static str>,
    pub has_password: bool,
    pub cid: Option<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct StartParams<'a> {
    pub profile_index: u8,
    pub ip_family: u8, // 4 = IPv4, 6 = IPv6, 7 = IPv4v6
    pub apn: Option<&'a str>,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    pub auth: Option<u8>,
}

fn read_le_ipv4(tlvs: &[(u8, Vec<u8>)], tag: u8) -> Option<Ipv4Addr> {
    // QMI WDS encodes IPv4 addresses/masks/DNS as little-endian u32 scalars.
    read_u32_le(tlvs, tag).filter(|&v| v != 0).map(Ipv4Addr::from)
}

fn read_be_ipv6(bytes: &[u8]) -> Option<Ipv6Addr> {
    if bytes.len() < 16 {
        return None;
    }
    let arr: [u8; 16] = bytes[..16].try_into().ok()?;
    let addr = Ipv6Addr::from(arr);
    (!addr.is_unspecified()).then_some(addr)
}

pub fn parse_pkt_srvc_status_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Result<PktSrvcStatus, QmiError> {
    let raw = find_tlv(tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("WDS pkt_srvc_status missing TLV 0x01".into()))?;
    if raw.is_empty() {
        return Err(QmiError::Malformed("WDS pkt_srvc_status TLV 0x01 empty".into()));
    }
    Ok(PktSrvcStatus {
        status: PktConnStatus::from_raw(raw[0]),
        reconfig_required: raw.get(1).copied().unwrap_or(0) != 0,
        ip_family: read_u8(tlvs, 0x12),
    })
}

pub fn parse_runtime_settings_tlvs(tlvs: &[(u8, Vec<u8>)]) -> WdsRuntimeSettings {
    let ipv4 = read_le_ipv4(tlvs, 0x1E);
    let gw4 = read_le_ipv4(tlvs, 0x20);
    let mask4 = read_le_ipv4(tlvs, 0x21);
    let prefix4 = mask4.map(|m| u32::from(m).leading_ones() as u8);
    let dns4_1 = read_le_ipv4(tlvs, 0x15);
    let dns4_2 = read_le_ipv4(tlvs, 0x16);

    let (v6_addr, v6_plen) = match find_tlv(tlvs, 0x25) {
        Some(b) if b.len() >= 17 => (read_be_ipv6(&b[..16]), Some(b[16].min(128))),
        _ => (None, None),
    };
    let v6_gw = find_tlv(tlvs, 0x26).and_then(read_be_ipv6);
    let v6_dns1 = find_tlv(tlvs, 0x27).and_then(read_be_ipv6);
    let v6_dns2 = find_tlv(tlvs, 0x28).and_then(read_be_ipv6);
    let mtu = read_u32_le(tlvs, 0x29).filter(|&m| (576..=65535).contains(&m));

    WdsRuntimeSettings {
        ipv4_addr: ipv4.map(|a| a.to_string()),
        ipv4_gateway: gw4.map(|a| a.to_string()),
        ipv4_netmask: mask4.map(|a| a.to_string()),
        ipv4_prefix_len: prefix4,
        ipv4_dns1: dns4_1.map(|a| a.to_string()),
        ipv4_dns2: dns4_2.map(|a| a.to_string()),
        ipv6_addr: v6_addr.map(|a| a.to_string()),
        ipv6_prefix_len: v6_plen,
        ipv6_gateway: v6_gw.map(|a| a.to_string()),
        ipv6_dns1: v6_dns1.map(|a| a.to_string()),
        ipv6_dns2: v6_dns2.map(|a| a.to_string()),
        mtu,
    }
}

pub async fn bind_mux_data_port(
    client: &dyn QmiClient,
    ep_type: u32,
    iface_id: u32,
    mux_id: u8,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    let mut ep = Vec::with_capacity(8);
    ep.extend_from_slice(&ep_type.to_le_bytes());
    ep.extend_from_slice(&iface_id.to_le_bytes());
    w.push_bytes(0x10, &ep)?
        .push_u8(0x11, mux_id)
        .push_u32(0x13, 1); // 1 = tethered/RmNet client type
    let tlvs = client
        .rpc(WDS_BIND_MUX_DATA_PORT, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn set_client_ip_family_pref(client: &dyn QmiClient, ip_family: u8) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, ip_family);
    let tlvs = client
        .rpc(WDS_SET_CLIENT_IP_FAMILY_PREF, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)
}

#[allow(dead_code)]
pub async fn set_auto_connect(client: &dyn QmiClient, enabled: bool) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, if enabled { 1 } else { 0 });
    let tlvs = client
        .rpc(WDS_SET_AUTO_CONNECT, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)
}

/// What the network's own reason (3GPP TS 24.301 / 24.501) for refusing a session means.
fn refusal_text(cause: u16) -> &'static str {
    match cause {
        8 => "the carrier has barred it",
        26 | 34 | 38 | 42 => "the network cannot do it right now",
        27 | 54 => "the network does not know this APN",
        28 => "the network does not offer this kind of address",
        29 => "the user name or password was not accepted",
        32 | 33 => "the plan does not include this APN",
        50 => "only IPv4 is allowed for this APN",
        51 => "only IPv6 is allowed for this APN",
        55 => "the network allows one session for this APN, and it is in use",
        _ => "the network gave no further reason",
    }
}

/// A failed start in words, from the reasons in the answer (TLV 0x10, and 0x11 with type 6 for
/// the network's own).
/// Why the modem itself did not start a session, for its internal reasons that say something. The
/// rest (radio off, SIM not ready, already closing) is a matter of signal or timing.
fn modem_refusal_text(cause: u16) -> Option<&'static str> {
    Some(match cause {
        208 => "IPv4 is not allowed for this session",
        210 => "IPv6 is not allowed for this session",
        209 | 211 | 258 => "too many tries, it waits before the next one",
        220 | 225 => "this APN is switched off",
        228 | 229 | 262 => "no more sessions are possible at the same time",
        231 | 238 => "the data profile is for another kind of address",
        233 | 235 => "the data profile does not exist or is not valid",
        236 => "this APN is already connected in another session",
        237 | 241 => "another session uses this channel",
        239 | 246 | 255 => "not allowed while roaming",
        242 | 247 | 253 | 263 => "the APN is missing or not valid",
        243 => "it is too hot",
        245 => "mobile data is switched off",
        264 => "this network slice is not allowed",
        265 => "it has no route for this APN",
        _ => return None,
    })
}

fn start_failure(tlvs: &[(u8, Vec<u8>)], code: u16) -> Option<String> {
    let reason = read_u16_le(tlvs, 0x10);
    let detail = find_tlv(tlvs, 0x11).and_then(|v| match v {
        [a, b, c, d, ..] => Some((u16::from_le_bytes([*a, *b]), u16::from_le_bytes([*c, *d]))),
        _ => None,
    });
    let numbers = format!(
        "qmi={code:#x} call_end_reason={}{}",
        reason.map_or("none".into(), |r| r.to_string()),
        detail.map_or(String::new(), |(kind, r)| format!(" detail={kind}/{r}"))
    );
    match detail {
        Some((6, cause)) => Some(format!("Refused by the network: {} (cause {cause}; {numbers})", refusal_text(cause))),
        Some((2, cause)) if let Some(text) = modem_refusal_text(cause) => {
            Some(format!("Refused by the modem: {text} (reason {cause}; {numbers})"))
        }
        _ => reason.or(detail.map(|d| d.1)).map(|_| format!("WDS start failed: {numbers}")),
    }
}

pub async fn start_network_interface(
    client: &dyn QmiClient,
    p: &StartParams<'_>,
) -> Result<u32, QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x30, 1) // 3GPP technology preference
        .push_u8(0x31, p.profile_index)
        .push_u8(0x19, p.ip_family);
    if let Some(apn) = p.apn.filter(|s| !s.is_empty()) {
        w.push_str(0x14, apn)?;
    }
    if let Some(auth) = p.auth {
        w.push_u8(0x16, auth);
    }
    if let Some(u) = p.username.filter(|s| !s.is_empty()) {
        w.push_str(0x17, u)?;
    }
    if let Some(pw) = p.password.filter(|s| !s.is_empty()) {
        w.push_str(0x18, pw)?;
    }
    let tlvs = client
        .rpc(WDS_START_NETWORK_INTERFACE, w.finish(), Duration::from_secs(120))
        .await?;
    if let Err(e) = check_result_tlv(&tlvs) {
        return Err(match e {
            QmiError::Protocol { code } => match start_failure(&tlvs, code) {
                Some(why) => QmiError::Io(why),
                None => e,
            },
            other => other,
        });
    }
    read_u32_le(&tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("WDS start missing pkt_data_handle TLV 0x01".into()))
}

pub async fn stop_network_interface(client: &dyn QmiClient, handle: u32) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u32(0x01, handle);
    let tlvs = client
        .rpc(WDS_STOP_NETWORK_INTERFACE, w.finish(), Duration::from_secs(15))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn get_pkt_srvc_status(client: &dyn QmiClient) -> Result<PktSrvcStatus, QmiError> {
    let tlvs = client
        .rpc(WDS_GET_PKT_SRVC_STATUS, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    parse_pkt_srvc_status_tlvs(&tlvs)
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WdsChannelRate {
    pub tx_bps: u32,
    pub rx_bps: u32,
    pub max_tx_bps: u32,
    pub max_rx_bps: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WdsPktStatistics {
    pub tx_packets_ok: Option<u32>,
    pub rx_packets_ok: Option<u32>,
    pub tx_errors: Option<u32>,
    pub rx_errors: Option<u32>,
    pub tx_overflows: Option<u32>,
    pub rx_overflows: Option<u32>,
    pub tx_bytes_ok: Option<u64>,
    pub rx_bytes_ok: Option<u64>,
    pub tx_dropped: Option<u32>,
    pub rx_dropped: Option<u32>,
}

fn read_u64_le(tlvs: &[(u8, Vec<u8>)], tag: u8) -> Option<u64> {
    find_tlv(tlvs, tag).and_then(|v| {
        (v.len() >= 8)
            .then(|| u64::from_le_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]))
    })
}

#[allow(dead_code)]
pub fn parse_channel_rate_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Result<WdsChannelRate, QmiError> {
    let raw = find_tlv(tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("WDS current_channel_rate missing TLV 0x01".into()))?;
    if raw.len() < 16 {
        return Err(QmiError::Malformed(format!(
            "WDS current_channel_rate TLV 0x01 too short ({} bytes)",
            raw.len()
        )));
    }
    Ok(WdsChannelRate {
        tx_bps: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        rx_bps: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        max_tx_bps: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        max_rx_bps: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
    })
}

pub fn parse_pkt_statistics_tlvs(tlvs: &[(u8, Vec<u8>)]) -> WdsPktStatistics {
    // Per QMI WDS spec, 0xFFFF_FFFF (u32::MAX) and 0xFFFF_FFFF_FFFF_FFFF (u64::MAX)
    // mean "statistic not supported / unavailable" on the baseband (e.g. SDX75
    // tx/rx_overflows). Filter sentinels so metrics never export 4.29B fake counts.
    let valid_u32 = |tag| read_u32_le(tlvs, tag).filter(|&v| v != u32::MAX);
    let valid_u64 = |tag| read_u64_le(tlvs, tag).filter(|&v| v != u64::MAX);
    WdsPktStatistics {
        tx_packets_ok: valid_u32(0x10),
        rx_packets_ok: valid_u32(0x11),
        tx_errors: valid_u32(0x12),
        rx_errors: valid_u32(0x13),
        tx_overflows: valid_u32(0x14),
        rx_overflows: valid_u32(0x15),
        tx_bytes_ok: valid_u64(0x19),
        rx_bytes_ok: valid_u64(0x1A),
        tx_dropped: valid_u32(0x1B),
        rx_dropped: valid_u32(0x1C),
    }
}

#[allow(dead_code)]
pub async fn get_current_channel_rate(client: &dyn QmiClient) -> Result<WdsChannelRate, QmiError> {
    let tlvs = client
        .rpc(WDS_GET_CURRENT_CHANNEL_RATE, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    parse_channel_rate_tlvs(&tlvs)
}

pub async fn get_pkt_statistics(client: &dyn QmiClient) -> Result<WdsPktStatistics, QmiError> {
    let mut w = TlvWriter::new();
    w.push_u32(0x01, PKT_STATS_MASK_ALL);
    let tlvs = client
        .rpc(WDS_GET_PKT_STATISTICS, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(parse_pkt_statistics_tlvs(&tlvs))
}

pub async fn get_runtime_settings(client: &dyn QmiClient) -> Result<WdsRuntimeSettings, QmiError> {
    let mut w = TlvWriter::new();
    w.push_u32(0x10, RUNTIME_SETTINGS_MASK);
    let tlvs = client
        .rpc(WDS_GET_RUNTIME_SETTINGS, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(parse_runtime_settings_tlvs(&tlvs))
}

fn pdp_type_str(raw: u8) -> &'static str {
    match raw {
        0 => "IPV4",
        2 => "IPV6",
        3 => "IPV4V6",
        _ => "OTHER",
    }
}

fn auth_str(raw: u8) -> &'static str {
    match raw {
        0 => "NONE",
        1 => "PAP",
        2 => "CHAP",
        3 => "PAP_OR_CHAP",
        _ => "UNKNOWN",
    }
}

pub async fn get_profile_list(client: &dyn QmiClient) -> Result<Vec<(u8, String)>, QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x10, 0); // 3GPP profile type
    let tlvs = client
        .rpc(WDS_GET_PROFILE_LIST, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    let raw = find_tlv(&tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("WDS profile list missing TLV 0x01".into()))?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let count = raw[0] as usize;
    let mut pos = 1usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 3 > raw.len() {
            return Err(QmiError::Malformed("truncated WDS profile list entry".into()));
        }
        let _ptype = raw[pos];
        let pindex = raw[pos + 1];
        let name_len = raw[pos + 2] as usize;
        pos += 3;
        if pos + name_len > raw.len() {
            return Err(QmiError::Malformed("truncated WDS profile list name".into()));
        }
        let name = String::from_utf8_lossy(&raw[pos..pos + name_len])
            .trim_end_matches('\0')
            .to_string();
        pos += name_len;
        out.push((pindex, name));
    }
    Ok(out)
}

pub async fn get_profile_settings(
    client: &dyn QmiClient,
    profile_index: u8,
    fallback_name: String,
) -> Result<WdsProfileSummary, QmiError> {
    let mut w = TlvWriter::new();
    w.push_bytes(0x01, &[0u8, profile_index])?; // type=0 (3GPP), index
    let tlvs = client
        .rpc(WDS_GET_PROFILE_SETTINGS, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    let name = find_tlv(&tlvs, 0x10)
        .map(|b| String::from_utf8_lossy(b).trim_end_matches('\0').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_name);
    let pdp_type = read_u8(&tlvs, 0x11).map(pdp_type_str);
    let apn = find_tlv(&tlvs, 0x14)
        .map(|b| String::from_utf8_lossy(b).trim_end_matches('\0').to_string())
        .unwrap_or_default();
    let username = find_tlv(&tlvs, 0x1B)
        .map(|b| String::from_utf8_lossy(b).trim_end_matches('\0').to_string())
        .unwrap_or_default();
    let has_password = find_tlv(&tlvs, 0x1C).is_some_and(|b| !b.is_empty());
    let auth = read_u8(&tlvs, 0x1D).map(auth_str);
    let cid = read_u8(&tlvs, 0x25);
    Ok(WdsProfileSummary {
        index: profile_index,
        name,
        pdp_type,
        apn,
        username,
        auth,
        has_password,
        cid,
    })
}

pub async fn list_profiles(client: &dyn QmiClient) -> Result<Vec<WdsProfileSummary>, QmiError> {
    let list = get_profile_list(client).await?;
    let mut out = Vec::with_capacity(list.len());
    for (idx, name) in list {
        if let Ok(p) = get_profile_settings(client, idx, name).await {
            out.push(p);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub struct WdsProfileParams<'a> {
    pub name: Option<&'a str>,
    /// `0` = IPv4, `2` = IPv6, `3` = IPv4v6.
    pub pdp_type: Option<u8>,
    pub apn: Option<&'a str>,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    /// `0` = None, `1` = PAP, `2` = CHAP, `3` = PAP or CHAP.
    pub auth: Option<u8>,
}

fn write_profile_param_tlvs(w: &mut TlvWriter, p: &WdsProfileParams<'_>) -> Result<(), QmiError> {
    if let Some(name) = p.name {
        w.push_str(0x10, name)?;
    }
    if let Some(pdp) = p.pdp_type {
        w.push_u8(0x11, pdp);
    }
    if let Some(apn) = p.apn {
        w.push_str(0x14, apn)?;
    }
    if let Some(user) = p.username {
        w.push_str(0x1B, user)?;
    }
    if let Some(pass) = p.password {
        w.push_str(0x1C, pass)?;
    }
    if let Some(auth) = p.auth {
        w.push_u8(0x1D, auth);
    }
    Ok(())
}

/// Create a new 3GPP APN profile (`WDS_CREATE_PROFILE`, `0x0027`) and return its profile index.
pub async fn create_profile(
    client: &dyn QmiClient,
    params: &WdsProfileParams<'_>,
) -> Result<u8, QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, 0); // 0 = 3GPP profile type
    write_profile_param_tlvs(&mut w, params)?;
    let tlvs = client
        .rpc(WDS_CREATE_PROFILE, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)?;
    let raw = find_tlv(&tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("WDS create_profile missing TLV 0x01".into()))?;
    if raw.len() < 2 {
        return Err(QmiError::Malformed("WDS create_profile TLV 0x01 too short".into()));
    }
    Ok(raw[1])
}

/// Modify an existing 3GPP APN profile (`WDS_MODIFY_PROFILE_SETTINGS`, `0x0028`).
pub async fn modify_profile_settings(
    client: &dyn QmiClient,
    profile_index: u8,
    params: &WdsProfileParams<'_>,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_bytes(0x01, &[0u8, profile_index])?; // type=0 (3GPP), profile_index
    write_profile_param_tlvs(&mut w, params)?;
    let tlvs = client
        .rpc(WDS_MODIFY_PROFILE_SETTINGS, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)
}

/// Delete a 3GPP profile (`WDS_DELETE_PROFILE`, `0x0029`).
pub async fn delete_profile(client: &dyn QmiClient, profile_index: u8) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_bytes(0x01, &[0u8, profile_index])?;
    let tlvs = client.rpc(WDS_DELETE_PROFILE, w.finish(), Duration::from_secs(5)).await?;
    check_result_tlv(&tlvs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::{
        codec::{make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
    };

    #[tokio::test]
    async fn runtime_settings_decode_le32_v4_and_be_v6() {
        // 100.64.1.2 as LE32 u32 value: (100<<24)|(64<<16)|(1<<8)|2 = 0x64400102
        // Stored little-endian on wire -> [0x02, 0x01, 0x40, 0x64]
        let mock = MockQmiClient::new(|msg_id, req| {
            let mut w = TlvWriter::new();
            match msg_id {
                WDS_GET_RUNTIME_SETTINGS => {
                    let rtlvs = parse_tlvs(req)?;
                    assert_eq!(read_u32_le(&rtlvs, 0x10), Some(RUNTIME_SETTINGS_MASK));
                    w.push_u32(0x1E, u32::from(Ipv4Addr::new(100, 64, 1, 2)))
                        .push_u32(0x20, u32::from(Ipv4Addr::new(100, 64, 1, 1)))
                        .push_u32(0x21, u32::from(Ipv4Addr::new(255, 255, 255, 252)))
                        .push_u32(0x15, u32::from(Ipv4Addr::new(1, 1, 1, 1)))
                        .push_u32(0x16, u32::from(Ipv4Addr::new(1, 0, 0, 1)))
                        .push_u32(0x29, 1420);
                    let mut v6 = Ipv6Addr::new(0x2600, 0x1000, 0, 0, 0, 0, 0, 0x12).octets().to_vec();
                    v6.push(64);
                    w.push_bytes(0x25, &v6).unwrap();
                    let v6_dns: [u8; 16] = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets();
                    w.push_bytes(0x27, &v6_dns).unwrap();
                }
                WDS_GET_PKT_SRVC_STATUS => {
                    w.push_bytes(0x01, &[2, 0]).unwrap();
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let rt = get_runtime_settings(&mock).await.unwrap();
        assert_eq!(rt.ipv4_addr.as_deref(), Some("100.64.1.2"));
        assert_eq!(rt.ipv4_gateway.as_deref(), Some("100.64.1.1"));
        assert_eq!(rt.ipv4_netmask.as_deref(), Some("255.255.255.252"));
        assert_eq!(rt.ipv4_prefix_len, Some(30));
        assert_eq!(rt.ipv4_dns1.as_deref(), Some("1.1.1.1"));
        assert_eq!(rt.ipv4_dns2.as_deref(), Some("1.0.0.1"));
        assert_eq!(rt.ipv6_addr.as_deref(), Some("2600:1000::12"));
        assert_eq!(rt.ipv6_prefix_len, Some(64));
        assert_eq!(rt.ipv6_dns1.as_deref(), Some("2606:4700:4700::1111"));
        assert_eq!(rt.mtu, Some(1420));

        let st = get_pkt_srvc_status(&mock).await.unwrap();
        assert_eq!(st.status, PktConnStatus::Connected);
        assert!(!st.reconfig_required);
    }

    #[tokio::test]
    async fn profile_list_and_password_redaction() {
        let mock = MockQmiClient::new(|msg_id, _| {
            let mut w = TlvWriter::new();
            match msg_id {
                WDS_GET_PROFILE_LIST => {
                    // 1 entry: type=0, index=1, name="vzwinternet"
                    let mut raw = vec![1u8, 0, 1, 11];
                    raw.extend_from_slice(b"vzwinternet");
                    w.push_bytes(0x01, &raw).unwrap();
                }
                WDS_GET_PROFILE_SETTINGS => {
                    w.push_str(0x10, "profile1").unwrap();
                    w.push_u8(0x11, 3);
                    w.push_str(0x14, "vzwinternet").unwrap();
                    w.push_str(0x1B, "user1").unwrap();
                    w.push_str(0x1C, "SUPER_SECRET_PASSWORD").unwrap();
                    w.push_u8(0x1D, 1);
                    w.push_u8(0x25, 1);
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let profiles = list_profiles(&mock).await.unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].apn, "vzwinternet");
        assert_eq!(profiles[0].pdp_type, Some("IPV4V6"));
        assert_eq!(profiles[0].auth, Some("PAP"));
        assert!(profiles[0].has_password);
        let serialized = serde_json::to_string(&profiles).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_PASSWORD"));
    }

    #[test]
    fn reconfig_required_indication_detected() {
        let ind = parse_pkt_srvc_status_tlvs(&[(0x01, vec![2, 1])]).unwrap();
        assert_eq!(ind.status, PktConnStatus::Connected);
        assert!(ind.reconfig_required);
    }

    #[tokio::test]
    async fn decodes_current_channel_rate_and_pkt_statistics() {
        let mock = MockQmiClient::new(|msg_id, req| {
            let mut w = TlvWriter::new();
            match msg_id {
                WDS_GET_CURRENT_CHANNEL_RATE => {
                    let mut raw = Vec::with_capacity(16);
                    raw.extend_from_slice(&150_000_000u32.to_le_bytes());
                    raw.extend_from_slice(&1_200_000_000u32.to_le_bytes());
                    raw.extend_from_slice(&300_000_000u32.to_le_bytes());
                    raw.extend_from_slice(&2_500_000_000u32.to_le_bytes());
                    w.push_bytes(0x01, &raw).unwrap();
                }
                WDS_GET_PKT_STATISTICS => {
                    let rtlvs = parse_tlvs(req)?;
                    assert_eq!(read_u32_le(&rtlvs, 0x01), Some(PKT_STATS_MASK_ALL));
                    w.push_u32(0x10, 1000)
                        .push_u32(0x11, 2000)
                        .push_u32(0x12, 1)
                        .push_u32(0x13, 2)
                        .push_u32(0x14, 0)
                        .push_u32(0x15, 3)
                        .push_u32(0x1B, 4)
                        .push_u32(0x1C, 5);
                    w.push_bytes(0x19, &1_500_000u64.to_le_bytes()).unwrap();
                    w.push_bytes(0x1A, &9_876_543_210u64.to_le_bytes()).unwrap();
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let rate = get_current_channel_rate(&mock).await.unwrap();
        assert_eq!(rate.tx_bps, 150_000_000);
        assert_eq!(rate.rx_bps, 1_200_000_000);
        assert_eq!(rate.max_tx_bps, 300_000_000);
        assert_eq!(rate.max_rx_bps, 2_500_000_000);

        let stats = get_pkt_statistics(&mock).await.unwrap();
        assert_eq!(stats.tx_packets_ok, Some(1000));
        assert_eq!(stats.rx_packets_ok, Some(2000));
        assert_eq!(stats.tx_errors, Some(1));
        assert_eq!(stats.rx_errors, Some(2));
        assert_eq!(stats.tx_overflows, Some(0));
        assert_eq!(stats.rx_overflows, Some(3));
        assert_eq!(stats.tx_bytes_ok, Some(1_500_000));
        assert_eq!(stats.rx_bytes_ok, Some(9_876_543_210));
        assert_eq!(stats.tx_dropped, Some(4));
        assert_eq!(stats.rx_dropped, Some(5));
    }

    #[test]
    fn a_refused_session_says_why() {
        let answer = |detail: Option<[u8; 4]>| {
            let mut w = TlvWriter::new();
            w.push_u16(0x10, 11);
            if let Some(d) = detail {
                w.push_bytes(0x11, &d).unwrap();
            }
            start_failure(&parse_tlvs(&w.finish()).unwrap(), 0xe).unwrap()
        };
        let by_network = answer(Some([6, 0, 33, 0]));
        assert!(by_network.starts_with("Refused by the network: the plan does not include this APN (cause 33;"), "{by_network}");
        let by_modem = answer(Some([2, 0, 236, 0]));
        assert!(by_modem.starts_with("Refused by the modem: this APN is already connected in another session (reason 236;"), "{by_modem}");
        // The modem is switched off: that is no refusal.
        assert_eq!(answer(Some([2, 0, 219, 0])), "WDS start failed: qmi=0xe call_end_reason=11 detail=2/219");
        assert_eq!(answer(Some([3, 0, 0xd0, 0x07])), "WDS start failed: qmi=0xe call_end_reason=11 detail=3/2000");
        assert_eq!(answer(None), "WDS start failed: qmi=0xe call_end_reason=11");
        assert_eq!(start_failure(&[], 0xe), None);
    }

    #[test]
    fn pkt_statistics_filters_unavailable_max_sentinels() {
        let mut w = TlvWriter::new();
        w.push_u32(0x14, u32::MAX)
            .push_u32(0x15, u32::MAX)
            .push_u32(0x1B, 0)
            .push_u32(0x1C, u32::MAX);
        w.push_bytes(0x19, &u64::MAX.to_le_bytes()).unwrap();
        w.push_bytes(0x1A, &42u64.to_le_bytes()).unwrap();
        let tlvs = parse_tlvs(&w.finish()).unwrap();
        let stats = parse_pkt_statistics_tlvs(&tlvs);
        assert_eq!(stats.tx_overflows, None);
        assert_eq!(stats.rx_overflows, None);
        assert_eq!(stats.tx_dropped, Some(0));
        assert_eq!(stats.rx_dropped, None);
        assert_eq!(stats.tx_bytes_ok, None);
        assert_eq!(stats.rx_bytes_ok, Some(42));
    }

    #[tokio::test]
    async fn create_and_modify_3gpp_apn_profiles() {
        let mock = MockQmiClient::new(|msg_id, req| {
            let parsed = parse_tlvs(req)?;
            let mut w = TlvWriter::new();
            match msg_id {
                WDS_CREATE_PROFILE => {
                    assert_eq!(read_u8(&parsed, 0x01), Some(0));
                    assert_eq!(find_tlv(&parsed, 0x10), Some(b"carrier-5g".as_slice()));
                    assert_eq!(read_u8(&parsed, 0x11), Some(3));
                    assert_eq!(find_tlv(&parsed, 0x14), Some(b"fast.t-mobile.com".as_slice()));
                    w.push_bytes(0x01, &[0u8, 4u8]).unwrap();
                }
                WDS_MODIFY_PROFILE_SETTINGS => {
                    assert_eq!(find_tlv(&parsed, 0x01), Some(&[0u8, 4u8][..]));
                    assert_eq!(find_tlv(&parsed, 0x14), Some(b"internet".as_slice()));
                    assert_eq!(read_u8(&parsed, 0x1D), Some(1));
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let idx = create_profile(
            &mock,
            &WdsProfileParams {
                name: Some("carrier-5g"),
                pdp_type: Some(3),
                apn: Some("fast.t-mobile.com"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(idx, 4);

        modify_profile_settings(
            &mock,
            4,
            &WdsProfileParams {
                apn: Some("internet"),
                auth: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }
}
