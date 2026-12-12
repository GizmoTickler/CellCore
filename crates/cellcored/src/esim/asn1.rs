//! Pure-Rust GSMA `SGP.22 v2.x` ASN.1 DER codec (`ES10a` / `ES10b` / `ES10c`).

use std::fmt;

use serde::{Deserialize, Serialize};

// ── GSMA SGP.22 ES10x ASN.1 Tags ────────────────────────────────────────────

pub const TAG_GET_EUICC_INFO1: u32 = 0xBF20;
pub const TAG_PREPARE_DOWNLOAD: u32 = 0xBF21;
pub const TAG_INIT_SECURE_CHANNEL: u32 = 0xBF23;
pub const TAG_STORE_METADATA: u32 = 0xBF25;
pub const TAG_INSTALL_RESULT_DATA: u32 = 0xBF27;
pub const TAG_LIST_NOTIFICATION: u32 = 0xBF28;
pub const TAG_SET_NICKNAME: u32 = 0xBF29;
pub const TAG_RETRIEVE_NOTIFICATIONS_LIST: u32 = 0xBF2B;
pub const TAG_GET_PROFILES_INFO: u32 = 0xBF2D;
pub const TAG_GET_EUICC_CHALLENGE: u32 = 0xBF2E;
pub const TAG_NOTIFICATION_METADATA: u32 = 0xBF2F;
pub const TAG_REMOVE_NOTIFICATION: u32 = 0xBF30;
pub const TAG_ENABLE_PROFILE: u32 = 0xBF31;
pub const TAG_DISABLE_PROFILE: u32 = 0xBF32;
pub const TAG_DELETE_PROFILE: u32 = 0xBF33;
pub const TAG_BOUND_PROFILE_PACKAGE: u32 = 0xBF36;
pub const TAG_PROFILE_INSTALL_RESULT: u32 = 0xBF37;
pub const TAG_AUTHENTICATE_SERVER: u32 = 0xBF38;
pub const TAG_GET_EUICC_DATA: u32 = 0xBF3E;

pub const TAG_PROFILE_INFO: u32 = 0xE3;
pub const TAG_ICCID_OR_EID: u32 = 0x5A;
pub const TAG_ISDP_AID: u32 = 0x4F;
pub const TAG_TAG_LIST: u32 = 0x5C;
pub const TAG_PROFILE_STATE: u32 = 0x9F70;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asn1Error {
    Truncated,
    InvalidTag,
    InvalidLength,
    IndefiniteLength,
    UnexpectedTag { expected: u32, actual: u32 },
    MissingTag(u32),
    InvalidValue(String),
    EuiccError {
        op: &'static str,
        code: u64,
        detail: &'static str,
    },
}

impl fmt::Display for Asn1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated ASN.1 DER input"),
            Self::InvalidTag => write!(f, "invalid ASN.1 DER tag"),
            Self::InvalidLength => write!(f, "invalid ASN.1 DER length"),
            Self::IndefiniteLength => write!(f, "indefinite ASN.1 length not supported in DER"),
            Self::UnexpectedTag { expected, actual } => {
                write!(f, "unexpected ASN.1 tag {actual:#X} (expected {expected:#X})")
            }
            Self::MissingTag(t) => write!(f, "missing required ASN.1 tag {t:#X}"),
            Self::InvalidValue(m) => write!(f, "invalid ASN.1 value: {m}"),
            Self::EuiccError { op, code, detail } => {
                write!(f, "eUICC {op} failed (code {code}: {detail})")
            }
        }
    }
}

impl std::error::Error for Asn1Error {}

// ── Minimal ASN.1 DER Engine ────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerTlv<'a> {
    pub tag: u32,
    pub value: &'a [u8],
    /// Complete encoded TLV slice (`tag || length || value`) from the original input.
    pub raw: &'a [u8],
}

pub fn encode_tag(tag: u32, out: &mut Vec<u8>) {
    if tag <= 0xFF {
        out.push(tag as u8);
    } else if tag <= 0xFFFF {
        out.push((tag >> 8) as u8);
        out.push(tag as u8);
    } else if tag <= 0xFF_FFFF {
        out.push((tag >> 16) as u8);
        out.push((tag >> 8) as u8);
        out.push(tag as u8);
    } else {
        out.extend_from_slice(&tag.to_be_bytes());
    }
}

pub fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

pub fn encode_tlv(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + value.len());
    encode_tag(tag, &mut out);
    encode_len(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

pub fn encode_uint(tag: u32, val: u64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
    let mut bytes = Vec::with_capacity(9 - first_nz);
    if be[first_nz] & 0x80 != 0 {
        bytes.push(0x00);
    }
    bytes.extend_from_slice(&be[first_nz..]);
    encode_tlv(tag, &bytes)
}

pub fn encode_bool(tag: u32, val: bool) -> Vec<u8> {
    encode_tlv(tag, &[if val { 0xFF } else { 0x00 }])
}

pub fn encode_utf8(tag: u32, s: &str) -> Vec<u8> {
    encode_tlv(tag, s.as_bytes())
}

pub fn decode_tlv(input: &[u8]) -> Result<(DerTlv<'_>, &[u8]), Asn1Error> {
    if input.is_empty() {
        return Err(Asn1Error::Truncated);
    }
    let first = input[0];
    let (tag, mut pos) = if (first & 0x1F) != 0x1F {
        (u32::from(first), 1usize)
    } else {
        let mut t = u32::from(first);
        let mut idx = 1usize;
        loop {
            if idx >= input.len() {
                return Err(Asn1Error::Truncated);
            }
            if idx >= 4 {
                return Err(Asn1Error::InvalidTag);
            }
            let b = input[idx];
            t = (t << 8) | u32::from(b);
            idx += 1;
            if (b & 0x80) == 0 {
                break;
            }
        }
        (t, idx)
    };

    if pos >= input.len() {
        return Err(Asn1Error::Truncated);
    }
    let len_byte = input[pos];
    pos += 1;
    let len = if (len_byte & 0x80) == 0 {
        usize::from(len_byte)
    } else {
        let n = usize::from(len_byte & 0x7F);
        if n == 0 {
            return Err(Asn1Error::IndefiniteLength);
        }
        if n > 4 || pos + n > input.len() {
            return Err(Asn1Error::InvalidLength);
        }
        let mut acc = 0usize;
        for &b in &input[pos..pos + n] {
            acc = (acc << 8) | usize::from(b);
        }
        pos += n;
        acc
    };

    let end = pos.checked_add(len).ok_or(Asn1Error::InvalidLength)?;
    if end > input.len() {
        return Err(Asn1Error::Truncated);
    }
    Ok((
        DerTlv {
            tag,
            value: &input[pos..end],
            raw: &input[..end],
        },
        &input[end..],
    ))
}

pub fn decode_all_tlvs(mut input: &[u8]) -> Result<Vec<DerTlv<'_>>, Asn1Error> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (node, rest) = decode_tlv(input)?;
        out.push(node);
        input = rest;
    }
    Ok(out)
}

pub fn find_tag<'a, 'b>(tlvs: &'b [DerTlv<'a>], tag: u32) -> Option<&'b DerTlv<'a>> {
    tlvs.iter().find(|t| t.tag == tag)
}

pub fn decode_uint(bytes: &[u8]) -> Result<u64, Asn1Error> {
    if bytes.is_empty() {
        return Err(Asn1Error::InvalidValue("empty INTEGER".into()));
    }
    if bytes[0] & 0x80 != 0 {
        return Err(Asn1Error::InvalidValue("negative INTEGER".into()));
    }
    let trimmed = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    if trimmed.len() > 8 {
        return Err(Asn1Error::InvalidValue("INTEGER overflows u64".into()));
    }
    let mut acc = 0u64;
    for &b in trimmed {
        acc = (acc << 8) | u64::from(b);
    }
    Ok(acc)
}

fn expect_outer<'a>(der: &'a [u8], expected: u32) -> Result<DerTlv<'a>, Asn1Error> {
    let (node, _rest) = decode_tlv(der)?;
    if node.tag != expected {
        return Err(Asn1Error::UnexpectedTag {
            expected,
            actual: node.tag,
        });
    }
    Ok(node)
}

// ── BCD ICCID / TAC / IMEI Encoding ─────────────────────────────────────────

/// Decode ITU-T E.118 / SGP.22 swapped-nibble BCD ICCID (`0x98 0x10 ... -> "8901..."`).
pub fn decode_bcd_iccid(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for &b in raw {
        let lo = b & 0x0F;
        let hi = b >> 4;
        if lo <= 9 {
            out.push(char::from(b'0' + lo));
        }
        if hi <= 9 {
            out.push(char::from(b'0' + hi));
        }
    }
    out
}

/// Validate and encode an ICCID string (`18..=20` ASCII digits) into swapped-nibble
/// BCD bytes (`0xF` high-nibble padding for odd lengths).
pub fn encode_bcd_iccid(iccid: &str) -> Result<Vec<u8>, Asn1Error> {
    let s = iccid.trim();
    if !(18..=20).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Asn1Error::InvalidValue(
            "ICCID must be 18 to 20 ASCII digits".into(),
        ));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().div_ceil(2));
    let mut i = 0;
    while i < bytes.len() {
        let lo = bytes[i] - b'0';
        let hi = if i + 1 < bytes.len() {
            bytes[i + 1] - b'0'
        } else {
            0x0F
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn encode_bcd_tac(imei: Option<&str>) -> [u8; 4] {
    let mut tac = [0x35, 0x00, 0x00, 0x00];
    if let Some(s) = imei {
        let digits: Vec<u8> = s
            .bytes()
            .filter(|b| b.is_ascii_digit())
            .take(8)
            .map(|b| b - b'0')
            .collect();
        if digits.len() == 8 {
            for i in 0..4 {
                tac[i] = (digits[i * 2] << 4) | digits[i * 2 + 1];
            }
        }
    }
    tac
}

fn encode_bcd_imei(imei: &str) -> Option<[u8; 8]> {
    let digits: Vec<u8> = imei
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    if digits.len() != 15 {
        return None;
    }
    let mut out = [0u8; 8];
    for i in 0..7 {
        out[i] = (digits[i * 2 + 1] << 4) | digits[i * 2];
    }
    out[7] = 0xF0 | digits[14];
    Some(out)
}

// ── ES10c Local Profile Management Structures ───────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EuiccInfo1 {
    pub raw_der: Vec<u8>,
    pub svn: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimProfile {
    pub iccid: String,
    pub isdp_aid: String,
    pub profile_state: String,
    pub profile_nickname: Option<String>,
    pub service_provider_name: Option<String>,
    pub profile_name: Option<String>,
    pub profile_class: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationMetadata {
    pub seq_number: u64,
    pub profile_management_operation: u8,
    pub notification_address: String,
    pub iccid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingNotification {
    pub seq_number: u64,
    pub notification_address: String,
    pub iccid: Option<String>,
    pub raw_der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileMetadataPreview {
    pub iccid: Option<String>,
    pub service_provider_name: Option<String>,
    pub profile_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileInstallResult {
    pub aid: Option<String>,
}

// ── ES10c Encoders & Decoders ───────────────────────────────────────────────

/// `ES10c.GetEuiccData` (`BF3E`) requesting EID (`tagList = 5A`).
pub fn encode_get_euicc_data_req() -> Vec<u8> {
    let tag_list = encode_tlv(TAG_TAG_LIST, &[TAG_ICCID_OR_EID as u8]);
    encode_tlv(TAG_GET_EUICC_DATA, &tag_list)
}

/// Decode `ES10c.GetEuiccDataResponse` (`BF3E`) -> 32-character uppercase hex EID.
pub fn decode_get_euicc_data_resp(der: &[u8]) -> Result<String, Asn1Error> {
    let outer = expect_outer(der, TAG_GET_EUICC_DATA)?;
    let children = decode_all_tlvs(outer.value)?;
    let eid_tlv = find_tag(&children, TAG_ICCID_OR_EID)
        .ok_or(Asn1Error::MissingTag(TAG_ICCID_OR_EID))?;
    if eid_tlv.value.len() != 16 {
        return Err(Asn1Error::InvalidValue(format!(
            "EID must be 16 bytes (got {})",
            eid_tlv.value.len()
        )));
    }
    Ok(hex::encode_upper(eid_tlv.value))
}

/// `ES10b.GetEuiccInfo1` (`BF20`).
pub fn encode_get_euicc_info1_req() -> Vec<u8> {
    encode_tlv(TAG_GET_EUICC_INFO1, &[])
}

/// Decode `ES10b.EUICCInfo1` (`BF20`), preserving the full DER TLV for `ES9+`
/// and extracting the SGP.22 SVN (`82`, 3-byte `VersionType`).
pub fn decode_get_euicc_info1_resp(der: &[u8]) -> Result<EuiccInfo1, Asn1Error> {
    let outer = expect_outer(der, TAG_GET_EUICC_INFO1)?;
    let children = decode_all_tlvs(outer.value)?;
    let svn = find_tag(&children, 0x82).and_then(|t| {
        (t.value.len() >= 3).then(|| format!("{}.{}.{}", t.value[0], t.value[1], t.value[2]))
    });
    Ok(EuiccInfo1 {
        raw_der: outer.raw.to_vec(),
        svn,
    })
}

/// `ES10c.GetProfilesInfo` (`BF2D`, empty request lists all profiles and default tags).
pub fn encode_get_profiles_info_req() -> Vec<u8> {
    encode_tlv(TAG_GET_PROFILES_INFO, &[])
}

/// Decode `ES10c.ProfileInfoListResponse` (`BF2D`).
pub fn decode_get_profiles_info_resp(der: &[u8]) -> Result<Vec<EsimProfile>, Asn1Error> {
    let outer = expect_outer(der, TAG_GET_PROFILES_INFO)?;
    let children = decode_all_tlvs(outer.value)?;
    if let Some(err) = find_tag(&children, 0x81) {
        let code = decode_uint(err.value).unwrap_or(127);
        return Err(Asn1Error::EuiccError {
            op: "GetProfilesInfo",
            code,
            detail: match code {
                1 => "incorrectInputValues",
                _ => "undefinedError",
            },
        });
    }
    let Some(list_node) = find_tag(&children, 0xA0) else {
        return Ok(Vec::new());
    };
    let entries = decode_all_tlvs(list_node.value)?;
    let mut profiles = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.tag != TAG_PROFILE_INFO {
            continue;
        }
        let fields = decode_all_tlvs(entry.value)?;
        let iccid = find_tag(&fields, TAG_ICCID_OR_EID)
            .map(|t| decode_bcd_iccid(t.value))
            .unwrap_or_default();
        let isdp_aid = find_tag(&fields, TAG_ISDP_AID)
            .map(|t| hex::encode_upper(t.value))
            .unwrap_or_default();
        let state_num = find_tag(&fields, TAG_PROFILE_STATE)
            .and_then(|t| decode_uint(t.value).ok())
            .unwrap_or(0);
        let profile_state = if state_num == 1 {
            "enabled".to_string()
        } else {
            "disabled".to_string()
        };
        let utf8_opt = |tag: u32| -> Option<String> {
            find_tag(&fields, tag)
                .and_then(|t| std::str::from_utf8(t.value).ok())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
        };
        let profile_nickname = utf8_opt(0x90);
        let service_provider_name = utf8_opt(0x91);
        let profile_name = utf8_opt(0x92);
        let class_num = find_tag(&fields, 0x95)
            .and_then(|t| decode_uint(t.value).ok())
            .unwrap_or(2);
        let profile_class = match class_num {
            0 => "test",
            1 => "provisioning",
            2 => "operational",
            _ => "unknown",
        }
        .to_string();

        profiles.push(EsimProfile {
            iccid,
            isdp_aid,
            profile_state,
            profile_nickname,
            service_provider_name,
            profile_name,
            profile_class,
        });
    }
    Ok(profiles)
}

fn encode_profile_id_iccid(iccid: &str) -> Result<Vec<u8>, Asn1Error> {
    let bcd = encode_bcd_iccid(iccid)?;
    let inner = encode_tlv(TAG_ICCID_OR_EID, &bcd);
    Ok(encode_tlv(0xA0, &inner))
}

/// `ES10c.EnableProfile` (`BF31`).
pub fn encode_enable_profile_req(iccid: &str, refresh: bool) -> Result<Vec<u8>, Asn1Error> {
    let mut body = encode_profile_id_iccid(iccid)?;
    body.extend_from_slice(&encode_bool(0x81, refresh));
    Ok(encode_tlv(TAG_ENABLE_PROFILE, &body))
}

pub fn decode_enable_profile_resp(der: &[u8]) -> Result<(), Asn1Error> {
    let outer = expect_outer(der, TAG_ENABLE_PROFILE)?;
    let children = decode_all_tlvs(outer.value)?;
    let code = decode_uint(
        find_tag(&children, 0x80)
            .ok_or(Asn1Error::MissingTag(0x80))?
            .value,
    )?;
    if code == 0 {
        Ok(())
    } else {
        Err(Asn1Error::EuiccError {
            op: "EnableProfile",
            code,
            detail: match code {
                1 => "iccidOrAidNotFound",
                2 => "profileNotInDisabledState",
                3 => "disallowedByPolicy",
                4 => "wrongProfileReenabling",
                5 => "catBusy",
                _ => "undefinedError",
            },
        })
    }
}

/// `ES10c.DisableProfile` (`BF32`).
pub fn encode_disable_profile_req(iccid: &str, refresh: bool) -> Result<Vec<u8>, Asn1Error> {
    let mut body = encode_profile_id_iccid(iccid)?;
    body.extend_from_slice(&encode_bool(0x81, refresh));
    Ok(encode_tlv(TAG_DISABLE_PROFILE, &body))
}

pub fn decode_disable_profile_resp(der: &[u8]) -> Result<(), Asn1Error> {
    let outer = expect_outer(der, TAG_DISABLE_PROFILE)?;
    let children = decode_all_tlvs(outer.value)?;
    let code = decode_uint(
        find_tag(&children, 0x80)
            .ok_or(Asn1Error::MissingTag(0x80))?
            .value,
    )?;
    if code == 0 {
        Ok(())
    } else {
        Err(Asn1Error::EuiccError {
            op: "DisableProfile",
            code,
            detail: match code {
                1 => "iccidOrAidNotFound",
                2 => "profileNotInEnabledState",
                3 => "disallowedByPolicy",
                5 => "catBusy",
                _ => "undefinedError",
            },
        })
    }
}

/// `ES10c.DeleteProfile` (`BF33`, CHOICE directly under `BF33`).
pub fn encode_delete_profile_req(iccid: &str) -> Result<Vec<u8>, Asn1Error> {
    let bcd = encode_bcd_iccid(iccid)?;
    let inner = encode_tlv(TAG_ICCID_OR_EID, &bcd);
    Ok(encode_tlv(TAG_DELETE_PROFILE, &inner))
}

pub fn decode_delete_profile_resp(der: &[u8]) -> Result<(), Asn1Error> {
    let outer = expect_outer(der, TAG_DELETE_PROFILE)?;
    let children = decode_all_tlvs(outer.value)?;
    let code = decode_uint(
        find_tag(&children, 0x80)
            .ok_or(Asn1Error::MissingTag(0x80))?
            .value,
    )?;
    if code == 0 {
        Ok(())
    } else {
        Err(Asn1Error::EuiccError {
            op: "DeleteProfile",
            code,
            detail: match code {
                1 => "iccidOrAidNotFound",
                2 => "profileNotInDisabledState",
                3 => "disallowedByPolicy",
                _ => "undefinedError",
            },
        })
    }
}

/// `ES10c.SetNickname` (`BF29`, UTF-8 nickname up to 64 bytes per SGP.22).
pub fn encode_set_nickname_req(iccid: &str, nickname: &str) -> Result<Vec<u8>, Asn1Error> {
    if nickname.len() > 64 {
        return Err(Asn1Error::InvalidValue(
            "profileNickname exceeds 64 UTF-8 bytes".into(),
        ));
    }
    let bcd = encode_bcd_iccid(iccid)?;
    let mut body = encode_tlv(TAG_ICCID_OR_EID, &bcd);
    body.extend_from_slice(&encode_utf8(0x90, nickname));
    Ok(encode_tlv(TAG_SET_NICKNAME, &body))
}

pub fn decode_set_nickname_resp(der: &[u8]) -> Result<(), Asn1Error> {
    let outer = expect_outer(der, TAG_SET_NICKNAME)?;
    let children = decode_all_tlvs(outer.value)?;
    let code = decode_uint(
        find_tag(&children, 0x80)
            .ok_or(Asn1Error::MissingTag(0x80))?
            .value,
    )?;
    if code == 0 {
        Ok(())
    } else {
        Err(Asn1Error::EuiccError {
            op: "SetNickname",
            code,
            detail: match code {
                1 => "iccidNotFound",
                _ => "undefinedError",
            },
        })
    }
}

// ── Notifications (`BF28` / `BF2B` / `BF30`) ────────────────────────────────

fn parse_notification_metadata(value: &[u8]) -> Result<NotificationMetadata, Asn1Error> {
    let fields = decode_all_tlvs(value)?;
    let seq_number = decode_uint(
        find_tag(&fields, 0x80)
            .ok_or(Asn1Error::MissingTag(0x80))?
            .value,
    )?;
    let profile_management_operation = find_tag(&fields, 0x81)
        .and_then(|t| t.value.get(1).copied().or_else(|| t.value.first().copied()))
        .unwrap_or(0);
    let notification_address = find_tag(&fields, 0x0C)
        .and_then(|t| std::str::from_utf8(t.value).ok())
        .unwrap_or_default()
        .to_string();
    let iccid = find_tag(&fields, TAG_ICCID_OR_EID)
        .map(|t| decode_bcd_iccid(t.value))
        .filter(|s| !s.is_empty());
    Ok(NotificationMetadata {
        seq_number,
        profile_management_operation,
        notification_address,
        iccid,
    })
}

/// `ES10b.ListNotification` (`BF28`).
pub fn encode_list_notification_req() -> Vec<u8> {
    encode_tlv(TAG_LIST_NOTIFICATION, &[])
}

pub fn decode_list_notification_resp(der: &[u8]) -> Result<Vec<NotificationMetadata>, Asn1Error> {
    let outer = expect_outer(der, TAG_LIST_NOTIFICATION)?;
    let children = decode_all_tlvs(outer.value)?;
    if let Some(err) = find_tag(&children, 0x81) {
        let code = decode_uint(err.value).unwrap_or(127);
        return Err(Asn1Error::EuiccError {
            op: "ListNotification",
            code,
            detail: "undefinedError",
        });
    }
    let Some(list_node) = find_tag(&children, 0xA0) else {
        return Ok(Vec::new());
    };
    let entries = decode_all_tlvs(list_node.value)?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.tag == TAG_NOTIFICATION_METADATA {
            out.push(parse_notification_metadata(entry.value)?);
        }
    }
    Ok(out)
}

/// `ES10b.RetrieveNotificationsList` (`BF2B`).
pub fn encode_retrieve_notifications_req(seq_number: Option<u64>) -> Vec<u8> {
    match seq_number {
        None => encode_tlv(TAG_RETRIEVE_NOTIFICATIONS_LIST, &[]),
        Some(seq) => {
            let criteria = encode_tlv(0xA0, &encode_uint(0x80, seq));
            encode_tlv(TAG_RETRIEVE_NOTIFICATIONS_LIST, &criteria)
        }
    }
}

pub fn decode_retrieve_notifications_resp(
    der: &[u8],
) -> Result<Vec<PendingNotification>, Asn1Error> {
    let outer = expect_outer(der, TAG_RETRIEVE_NOTIFICATIONS_LIST)?;
    let children = decode_all_tlvs(outer.value)?;
    if let Some(err) = find_tag(&children, 0x81) {
        let code = decode_uint(err.value).unwrap_or(127);
        return Err(Asn1Error::EuiccError {
            op: "RetrieveNotificationsList",
            code,
            detail: "undefinedError",
        });
    }
    let Some(list_node) = find_tag(&children, 0xA0) else {
        return Ok(Vec::new());
    };
    let items = decode_all_tlvs(list_node.value)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let meta = match item.tag {
            TAG_PROFILE_INSTALL_RESULT => {
                // BF37 -> BF27 (profileInstallationResultData) -> BF2F (notificationMetadata)
                let inner = decode_all_tlvs(item.value)?;
                let data = find_tag(&inner, TAG_INSTALL_RESULT_DATA)
                    .ok_or(Asn1Error::MissingTag(TAG_INSTALL_RESULT_DATA))?;
                let data_children = decode_all_tlvs(data.value)?;
                let m = find_tag(&data_children, TAG_NOTIFICATION_METADATA)
                    .ok_or(Asn1Error::MissingTag(TAG_NOTIFICATION_METADATA))?;
                parse_notification_metadata(m.value)?
            }
            0x30 => {
                // OtherSignedNotification SEQUENCE -> BF2F (tbsOtherNotification)
                let inner = decode_all_tlvs(item.value)?;
                let m = find_tag(&inner, TAG_NOTIFICATION_METADATA)
                    .ok_or(Asn1Error::MissingTag(TAG_NOTIFICATION_METADATA))?;
                parse_notification_metadata(m.value)?
            }
            _ => continue,
        };
        out.push(PendingNotification {
            seq_number: meta.seq_number,
            notification_address: meta.notification_address,
            iccid: meta.iccid,
            raw_der: item.raw.to_vec(),
        });
    }
    Ok(out)
}

/// `ES10b.RemoveNotificationFromList` (`BF30`).
pub fn encode_remove_notification_req(seq_number: u64) -> Vec<u8> {
    encode_tlv(TAG_REMOVE_NOTIFICATION, &encode_uint(0x80, seq_number))
}

pub fn decode_remove_notification_resp(der: &[u8]) -> Result<(), Asn1Error> {
    let outer = expect_outer(der, TAG_REMOVE_NOTIFICATION)?;
    let children = decode_all_tlvs(outer.value)?;
    let code = decode_uint(
        find_tag(&children, 0x80)
            .ok_or(Asn1Error::MissingTag(0x80))?
            .value,
    )?;
    if code == 0 || code == 1 {
        // 0 = ok, 1 = nothingToDelete (idempotent)
        Ok(())
    } else {
        Err(Asn1Error::EuiccError {
            op: "RemoveNotificationFromList",
            code,
            detail: "undefinedError",
        })
    }
}

// ── ES10b Remote Provisioning Encoders & Decoders ───────────────────────────

/// `ES10b.GetEuiccChallenge` (`BF2E`).
pub fn encode_get_euicc_challenge_req() -> Vec<u8> {
    encode_tlv(TAG_GET_EUICC_CHALLENGE, &[])
}

pub fn decode_get_euicc_challenge_resp(der: &[u8]) -> Result<[u8; 16], Asn1Error> {
    let outer = expect_outer(der, TAG_GET_EUICC_CHALLENGE)?;
    let children = decode_all_tlvs(outer.value)?;
    let ch = find_tag(&children, 0x80).ok_or(Asn1Error::MissingTag(0x80))?;
    let arr: [u8; 16] = ch.value.try_into().map_err(|_| {
        Asn1Error::InvalidValue(format!(
            "euiccChallenge must be 16 bytes (got {})",
            ch.value.len()
        ))
    })?;
    Ok(arr)
}

/// `ES10b.AuthenticateServer` (`BF38`).
///
/// The four SM-DP+ parameters (`server_signed1`, `server_signature1`,
/// `euicc_ci_pk_id`, `server_cert`) are passed as complete DER TLVs directly
/// from `ES9+.InitiateAuthentication`.
pub fn encode_authenticate_server_req(
    server_signed1: &[u8],
    server_signature1: &[u8],
    euicc_ci_pk_id: &[u8],
    server_cert: &[u8],
    matching_id: &str,
    imei: Option<&str>,
) -> Vec<u8> {
    let mut device_info = Vec::new();
    let tac = encode_bcd_tac(imei);
    device_info.extend_from_slice(&encode_tlv(0x80, &tac));
    device_info.extend_from_slice(&encode_tlv(0xA1, &[])); // empty DeviceCapabilities
    if let Some(imei_bcd) = imei.and_then(encode_bcd_imei) {
        device_info.extend_from_slice(&encode_tlv(0x82, &imei_bcd));
    }

    let mut ctx_body = Vec::new();
    if !matching_id.is_empty() {
        ctx_body.extend_from_slice(&encode_utf8(0x80, matching_id));
    }
    ctx_body.extend_from_slice(&encode_tlv(0xA1, &device_info));
    let ctx_params1 = encode_tlv(0xA0, &ctx_body);

    let mut body = Vec::with_capacity(
        server_signed1.len()
            + server_signature1.len()
            + euicc_ci_pk_id.len()
            + server_cert.len()
            + ctx_params1.len(),
    );
    body.extend_from_slice(server_signed1);
    body.extend_from_slice(server_signature1);
    body.extend_from_slice(euicc_ci_pk_id);
    body.extend_from_slice(server_cert);
    body.extend_from_slice(&ctx_params1);
    encode_tlv(TAG_AUTHENTICATE_SERVER, &body)
}

/// Validate `ES10b.AuthenticateServerResponse` (`BF38`) and return its raw DER bytes
/// for `ES9+.AuthenticateClient`.
pub fn decode_authenticate_server_resp(der: &[u8]) -> Result<Vec<u8>, Asn1Error> {
    let outer = expect_outer(der, TAG_AUTHENTICATE_SERVER)?;
    let children = decode_all_tlvs(outer.value)?;
    if let Some(err_seq) = find_tag(&children, 0xA1) {
        let err_fields = decode_all_tlvs(err_seq.value)?;
        let code = find_tag(&err_fields, 0x81)
            .and_then(|t| decode_uint(t.value).ok())
            .unwrap_or(127);
        return Err(Asn1Error::EuiccError {
            op: "AuthenticateServer",
            code,
            detail: match code {
                1 => "incorrectInputValues",
                2 => "invalidSignature",
                3 => "invalidTransactionId",
                4 => "unsupportedCrtValues",
                5 => "unsupportedRemoteOperationType",
                6 => "unsupportedProfileClass",
                7 => "scp03tStructureError",
                8 => "scp03tSecurityError",
                9 => "installFailedDueToIccidAlreadyExistsOnEuicc",
                10 => "installFailedDueToInsufficientMemoryForProfile",
                11 => "installFailedDueToInterruption",
                12 => "installFailedDueToPEProcessingError",
                13 => "installFailedDueToDataMismatch",
                14 => "testProfileInstallFailedDueToInvalidNaaKey",
                15 => "pprNotAllowed",
                17 => "installFailedDueToUnknownError",
                _ => "authenticateError",
            },
        });
    }
    if find_tag(&children, 0xA0).is_none() {
        return Err(Asn1Error::MissingTag(0xA0));
    }
    Ok(outer.raw.to_vec())
}

/// Inspect `SmdpSigned2` (`SEQUENCE { transactionId [0], ccRequiredFlag BOOLEAN, ... }`)
/// to determine whether the SM-DP+ mandates a confirmation code.
pub fn decode_smdp_signed2_cc_required(smdp_signed2: &[u8]) -> bool {
    let Ok(outer) = expect_outer(smdp_signed2, 0x30) else {
        return false;
    };
    let Ok(fields) = decode_all_tlvs(outer.value) else {
        return false;
    };
    find_tag(&fields, 0x01)
        .and_then(|t| t.value.first().copied())
        .is_some_and(|b| b != 0)
}

/// Extract display preview metadata from `ES9+.AuthenticateClient`'s `profileMetadata` (`BF25`).
pub fn decode_store_metadata_preview(der: &[u8]) -> Option<ProfileMetadataPreview> {
    let outer = expect_outer(der, TAG_STORE_METADATA).ok()?;
    let fields = decode_all_tlvs(outer.value).ok()?;
    let iccid = find_tag(&fields, TAG_ICCID_OR_EID)
        .map(|t| decode_bcd_iccid(t.value))
        .filter(|s| !s.is_empty());
    let service_provider_name = find_tag(&fields, 0x91)
        .and_then(|t| std::str::from_utf8(t.value).ok())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    let profile_name = find_tag(&fields, 0x92)
        .and_then(|t| std::str::from_utf8(t.value).ok())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    Some(ProfileMetadataPreview {
        iccid,
        service_provider_name,
        profile_name,
    })
}

/// `ES10b.PrepareDownload` (`BF21`).
///
/// Note: per GSMA SGP.22, `hashCc` uses universal `OCTET STRING` tag `0x04`.
pub fn encode_prepare_download_req(
    smdp_signed2: &[u8],
    smdp_signature2: &[u8],
    hash_cc: Option<&[u8; 32]>,
    smdp_cert: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(
        smdp_signed2.len() + smdp_signature2.len() + smdp_cert.len() + 36,
    );
    body.extend_from_slice(smdp_signed2);
    body.extend_from_slice(smdp_signature2);
    if let Some(h) = hash_cc {
        body.extend_from_slice(&encode_tlv(0x04, h));
    }
    body.extend_from_slice(smdp_cert);
    encode_tlv(TAG_PREPARE_DOWNLOAD, &body)
}

/// Validate `ES10b.PrepareDownloadResponse` (`BF21`) and return its raw DER bytes
/// for `ES9+.GetBoundProfilePackage`.
pub fn decode_prepare_download_resp(der: &[u8]) -> Result<Vec<u8>, Asn1Error> {
    let outer = expect_outer(der, TAG_PREPARE_DOWNLOAD)?;
    let children = decode_all_tlvs(outer.value)?;
    if let Some(err_seq) = find_tag(&children, 0xA1) {
        let err_fields = decode_all_tlvs(err_seq.value)?;
        let code = find_tag(&err_fields, 0x81)
            .and_then(|t| decode_uint(t.value).ok())
            .unwrap_or(127);
        return Err(Asn1Error::EuiccError {
            op: "PrepareDownload",
            code,
            detail: match code {
                1 => "invalidCertificate",
                2 => "invalidSignature",
                3 => "unsupportedCurve",
                4 => "noSessionContext",
                5 => "invalidTransactionId",
                6 => "undefinedError",
                _ => "downloadError",
            },
        });
    }
    if find_tag(&children, 0xA0).is_none() {
        return Err(Asn1Error::MissingTag(0xA0));
    }
    Ok(outer.raw.to_vec())
}

/// Split a `BoundProfilePackage` (`BF36`) DER payload into GSMA SGP.22 §2.5.5
/// segmented `ES10b.LoadBoundProfilePackage` commands:
/// 1. `initialiseSecureChannel`: `BF36` header + `BF23` TLV
/// 2. `configureIsdp` (`firstSequenceOf87`, `A0`): `A0` header + first `87` TLV (then any extra `87`s)
/// 3. `storeMetadata` (`sequenceOf88`, `A1`): `A1` header, followed by each `88` TLV
/// 4. `replaceSessionKeys` (`secondSequenceOf87`, optional `A2`): `A2` header + first `87` TLV (then any extra `87`s)
/// 5. `bppProtection` (`sequenceOf86`, `A3`): `A3` header, followed by each `86` TLV
///
/// Concatenating all returned segments reproduces the original `BF36` byte-for-byte.
pub fn split_bpp_segments(bpp_der: &[u8]) -> Result<Vec<Vec<u8>>, Asn1Error> {
    let outer = expect_outer(bpp_der, TAG_BOUND_PROFILE_PACKAGE)?;
    let outer_hdr_len = outer.raw.len() - outer.value.len();
    let outer_hdr = &outer.raw[..outer_hdr_len];

    let children = decode_all_tlvs(outer.value)?;
    let init_sc = find_tag(&children, TAG_INIT_SECURE_CHANNEL)
        .ok_or(Asn1Error::MissingTag(TAG_INIT_SECURE_CHANNEL))?;
    let seq_a0 = find_tag(&children, 0xA0).ok_or(Asn1Error::MissingTag(0xA0))?;
    let seq_a1 = find_tag(&children, 0xA1).ok_or(Asn1Error::MissingTag(0xA1))?;
    let seq_a2 = find_tag(&children, 0xA2);
    let seq_a3 = find_tag(&children, 0xA3).ok_or(Asn1Error::MissingTag(0xA3))?;

    let mut segments = Vec::new();

    // 1. initialiseSecureChannel: BF36 header || BF23 TLV
    let mut seg1 = Vec::with_capacity(outer_hdr.len() + init_sc.raw.len());
    seg1.extend_from_slice(outer_hdr);
    seg1.extend_from_slice(init_sc.raw);
    segments.push(seg1);

    // 2. configureIsdp (A0): A0 header || first 87 TLV, then any remaining 87 TLVs
    let a0_hdr = &seq_a0.raw[..seq_a0.raw.len() - seq_a0.value.len()];
    let a0_items = decode_all_tlvs(seq_a0.value)?;
    if a0_items.is_empty() {
        segments.push(a0_hdr.to_vec());
    } else {
        let mut first = Vec::with_capacity(a0_hdr.len() + a0_items[0].raw.len());
        first.extend_from_slice(a0_hdr);
        first.extend_from_slice(a0_items[0].raw);
        segments.push(first);
        for item in &a0_items[1..] {
            segments.push(item.raw.to_vec());
        }
    }

    // 3. storeMetadata (A1): A1 header, then each 88 TLV
    let a1_hdr = &seq_a1.raw[..seq_a1.raw.len() - seq_a1.value.len()];
    segments.push(a1_hdr.to_vec());
    for item in decode_all_tlvs(seq_a1.value)? {
        segments.push(item.raw.to_vec());
    }

    // 4. replaceSessionKeys (optional A2): A2 header || first 87 TLV, then any remaining 87 TLVs
    if let Some(a2) = seq_a2 {
        let a2_hdr = &a2.raw[..a2.raw.len() - a2.value.len()];
        let a2_items = decode_all_tlvs(a2.value)?;
        if a2_items.is_empty() {
            segments.push(a2_hdr.to_vec());
        } else {
            let mut first = Vec::with_capacity(a2_hdr.len() + a2_items[0].raw.len());
            first.extend_from_slice(a2_hdr);
            first.extend_from_slice(a2_items[0].raw);
            segments.push(first);
            for item in &a2_items[1..] {
                segments.push(item.raw.to_vec());
            }
        }
    }

    // 5. bppProtection (A3): A3 header, then each 86 TLV
    let a3_hdr = &seq_a3.raw[..seq_a3.raw.len() - seq_a3.value.len()];
    segments.push(a3_hdr.to_vec());
    for item in decode_all_tlvs(seq_a3.value)? {
        segments.push(item.raw.to_vec());
    }

    Ok(segments)
}

/// Decode `ProfileInstallationResult` (`BF37`) returned by `ES10b.LoadBoundProfilePackage`.
pub fn decode_profile_installation_result(der: &[u8]) -> Result<ProfileInstallResult, Asn1Error> {
    let outer = expect_outer(der, TAG_PROFILE_INSTALL_RESULT)?;
    let children = decode_all_tlvs(outer.value)?;
    let data = find_tag(&children, TAG_INSTALL_RESULT_DATA)
        .ok_or(Asn1Error::MissingTag(TAG_INSTALL_RESULT_DATA))?;
    let data_fields = decode_all_tlvs(data.value)?;
    let final_res = find_tag(&data_fields, 0xA2).ok_or(Asn1Error::MissingTag(0xA2))?;
    let fr_children = decode_all_tlvs(final_res.value)?;
    if let Some(err_node) = find_tag(&fr_children, 0xA1) {
        let err_fields = decode_all_tlvs(err_node.value)?;
        let reason = find_tag(&err_fields, 0x81)
            .and_then(|t| decode_uint(t.value).ok())
            .unwrap_or(127);
        return Err(Asn1Error::EuiccError {
            op: "LoadBoundProfilePackage",
            code: reason,
            detail: match reason {
                1 => "incorrectInputValues",
                2 => "invalidSignature",
                3 => "invalidTransactionId",
                4 => "unsupportedCrtValues",
                5 => "unsupportedRemoteOperationType",
                6 => "unsupportedProfileClass",
                7 => "scp03tStructureError",
                8 => "scp03tSecurityError",
                9 => "iccidAlreadyExistsOnEuicc",
                10 => "insufficientMemoryForProfile",
                11 => "interruption",
                12 => "peProcessingError",
                13 => "dataMismatch",
                14 => "invalidNaaKey",
                15 => "pprNotAllowed",
                _ => "installError",
            },
        });
    }
    let ok_node = find_tag(&fr_children, 0xA0).ok_or(Asn1Error::MissingTag(0xA0))?;
    let ok_fields = decode_all_tlvs(ok_node.value)?;
    let aid = find_tag(&ok_fields, 0x4F)
        .or_else(|| find_tag(&ok_fields, 0x80))
        .map(|t| hex::encode_upper(t.value));
    Ok(ProfileInstallResult { aid })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_multi_byte_tags_and_long_lengths_roundtrip() {
        let big_payload = vec![0x5A; 300];
        let encoded = encode_tlv(TAG_BOUND_PROFILE_PACKAGE, &big_payload);
        assert_eq!(&encoded[..5], &[0xBF, 0x36, 0x82, 0x01, 0x2C]);
        let (tlv, rest) = decode_tlv(&encoded).unwrap();
        assert!(rest.is_empty());
        assert_eq!(tlv.tag, TAG_BOUND_PROFILE_PACKAGE);
        assert_eq!(tlv.value, big_payload.as_slice());
        assert_eq!(tlv.raw, encoded.as_slice());

        // Reject indefinite length
        assert_eq!(decode_tlv(&[0x30, 0x80, 0x00, 0x00]), Err(Asn1Error::IndefiniteLength));
    }

    #[test]
    fn bcd_iccid_encode_and_decode_swaps_nibbles() {
        // 19-digit ICCID (odd -> 0xF filler in final high nibble)
        let bcd19 = encode_bcd_iccid("8901260012345678901").unwrap();
        assert_eq!(
            bcd19,
            vec![0x98, 0x10, 0x62, 0x00, 0x21, 0x43, 0x65, 0x87, 0x09, 0xF1]
        );
        assert_eq!(decode_bcd_iccid(&bcd19), "8901260012345678901");

        // 20-digit ICCID (even -> full 10 bytes)
        let bcd20 = encode_bcd_iccid("89012600123456789012").unwrap();
        assert_eq!(
            bcd20,
            vec![0x98, 0x10, 0x62, 0x00, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21]
        );
        assert_eq!(decode_bcd_iccid(&bcd20), "89012600123456789012");

        // Invalid ICCID rejected
        assert!(encode_bcd_iccid("1234").is_err());
        assert!(encode_bcd_iccid("890126001234567890X").is_err());
    }

    #[test]
    fn es10c_get_euicc_data_and_info1() {
        assert_eq!(encode_get_euicc_data_req(), vec![0xBF, 0x3E, 0x03, 0x5C, 0x01, 0x5A]);
        let eid_bytes = [
            0x89, 0x04, 0x90, 0x32, 0x00, 0x10, 0x08, 0x88,
            0x26, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01,
        ];
        let resp = encode_tlv(TAG_GET_EUICC_DATA, &encode_tlv(TAG_ICCID_OR_EID, &eid_bytes));
        let eid = decode_get_euicc_data_resp(&resp).unwrap();
        assert_eq!(eid, "89049032001008882600012345678901");
        assert_eq!(eid.len(), 32);

        assert_eq!(encode_get_euicc_info1_req(), vec![0xBF, 0x20, 0x00]);
        let mut info1_body = encode_tlv(0x82, &[0x02, 0x02, 0x00]);
        info1_body.extend_from_slice(&encode_tlv(0xA9, &encode_tlv(0x04, &[0x11; 20])));
        let info1_der = encode_tlv(TAG_GET_EUICC_INFO1, &info1_body);
        let parsed = decode_get_euicc_info1_resp(&info1_der).unwrap();
        assert_eq!(parsed.svn.as_deref(), Some("2.2.0"));
        assert_eq!(parsed.raw_der, info1_der);
    }

    #[test]
    fn es10c_get_profiles_info_decodes_profiles() {
        let mut p1 = Vec::new();
        p1.extend_from_slice(&encode_tlv(
            TAG_ICCID_OR_EID,
            &encode_bcd_iccid("8901260012345678901").unwrap(),
        ));
        p1.extend_from_slice(&encode_tlv(TAG_ISDP_AID, &[0xA0, 0x00, 0x00, 0x05, 0x59, 0x10]));
        p1.extend_from_slice(&encode_uint(TAG_PROFILE_STATE, 1));
        p1.extend_from_slice(&encode_utf8(0x90, "Backup 5G"));
        p1.extend_from_slice(&encode_utf8(0x91, "Carrier One"));
        p1.extend_from_slice(&encode_utf8(0x92, "Data Plan"));
        p1.extend_from_slice(&encode_uint(0x95, 2));

        let mut p2 = Vec::new();
        p2.extend_from_slice(&encode_tlv(
            TAG_ICCID_OR_EID,
            &encode_bcd_iccid("89014103211118510720").unwrap(),
        ));
        p2.extend_from_slice(&encode_tlv(TAG_ISDP_AID, &[0xA0, 0x00, 0x00, 0x05, 0x59, 0x11]));
        p2.extend_from_slice(&encode_uint(TAG_PROFILE_STATE, 0));
        p2.extend_from_slice(&encode_utf8(0x91, "RoamNet"));
        p2.extend_from_slice(&encode_uint(0x95, 0));

        let mut list = encode_tlv(TAG_PROFILE_INFO, &p1);
        list.extend_from_slice(&encode_tlv(TAG_PROFILE_INFO, &p2));
        let resp = encode_tlv(TAG_GET_PROFILES_INFO, &encode_tlv(0xA0, &list));

        let profiles = decode_get_profiles_info_resp(&resp).unwrap();
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].iccid, "8901260012345678901");
        assert_eq!(profiles[0].isdp_aid, "A00000055910");
        assert_eq!(profiles[0].profile_state, "enabled");
        assert_eq!(profiles[0].profile_nickname.as_deref(), Some("Backup 5G"));
        assert_eq!(profiles[0].service_provider_name.as_deref(), Some("Carrier One"));
        assert_eq!(profiles[0].profile_name.as_deref(), Some("Data Plan"));
        assert_eq!(profiles[0].profile_class, "operational");

        assert_eq!(profiles[1].iccid, "89014103211118510720");
        assert_eq!(profiles[1].profile_state, "disabled");
        assert_eq!(profiles[1].profile_nickname, None);
        assert_eq!(profiles[1].profile_class, "test");
    }

    #[test]
    fn es10c_enable_disable_delete_nickname_and_notifications() {
        let iccid = "8901260012345678901";

        let en_req = encode_enable_profile_req(iccid, true).unwrap();
        let (outer, _) = decode_tlv(&en_req).unwrap();
        assert_eq!(outer.tag, TAG_ENABLE_PROFILE);
        let children = decode_all_tlvs(outer.value).unwrap();
        assert_eq!(children[0].tag, 0xA0);
        assert_eq!(children[1].tag, 0x81);
        assert_eq!(children[1].value, &[0xFF]);
        assert!(decode_enable_profile_resp(&encode_tlv(TAG_ENABLE_PROFILE, &encode_uint(0x80, 0))).is_ok());
        assert!(decode_enable_profile_resp(&encode_tlv(TAG_ENABLE_PROFILE, &encode_uint(0x80, 1))).is_err());

        let dis_req = encode_disable_profile_req(iccid, true).unwrap();
        assert_eq!(decode_tlv(&dis_req).unwrap().0.tag, TAG_DISABLE_PROFILE);
        assert!(decode_disable_profile_resp(&encode_tlv(TAG_DISABLE_PROFILE, &encode_uint(0x80, 0))).is_ok());

        let del_req = encode_delete_profile_req(iccid).unwrap();
        let (del_outer, _) = decode_tlv(&del_req).unwrap();
        assert_eq!(del_outer.tag, TAG_DELETE_PROFILE);
        assert_eq!(decode_tlv(del_outer.value).unwrap().0.tag, TAG_ICCID_OR_EID);
        assert!(decode_delete_profile_resp(&encode_tlv(TAG_DELETE_PROFILE, &encode_uint(0x80, 0))).is_ok());
        assert!(decode_delete_profile_resp(&encode_tlv(TAG_DELETE_PROFILE, &encode_uint(0x80, 2))).is_err());

        let nick_req = encode_set_nickname_req(iccid, "Primary").unwrap();
        assert_eq!(decode_tlv(&nick_req).unwrap().0.tag, TAG_SET_NICKNAME);
        assert!(decode_set_nickname_resp(&encode_tlv(TAG_SET_NICKNAME, &encode_uint(0x80, 0))).is_ok());
        assert!(encode_set_nickname_req(iccid, &"a".repeat(65)).is_err());

        // Notifications: ListNotification + RetrieveNotificationsList + RemoveNotificationFromList
        let mut meta = encode_uint(0x80, 42);
        meta.extend_from_slice(&encode_tlv(0x81, &[0x04, 0x80]));
        meta.extend_from_slice(&encode_utf8(0x0C, "smdp.example.com"));
        meta.extend_from_slice(&encode_tlv(TAG_ICCID_OR_EID, &encode_bcd_iccid(iccid).unwrap()));
        let meta_tlv = encode_tlv(TAG_NOTIFICATION_METADATA, &meta);

        let list_resp = encode_tlv(TAG_LIST_NOTIFICATION, &encode_tlv(0xA0, &meta_tlv));
        let listed = decode_list_notification_resp(&list_resp).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].seq_number, 42);
        assert_eq!(listed[0].notification_address, "smdp.example.com");
        assert_eq!(listed[0].iccid.as_deref(), Some(iccid));

        let other_signed = encode_tlv(0x30, &meta_tlv);
        let retr_resp = encode_tlv(
            TAG_RETRIEVE_NOTIFICATIONS_LIST,
            &encode_tlv(0xA0, &other_signed),
        );
        let pending = decode_retrieve_notifications_resp(&retr_resp).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].seq_number, 42);
        assert_eq!(pending[0].raw_der, other_signed);

        let rm_req = encode_remove_notification_req(42);
        assert_eq!(decode_tlv(&rm_req).unwrap().0.tag, TAG_REMOVE_NOTIFICATION);
        assert!(decode_remove_notification_resp(&encode_tlv(TAG_REMOVE_NOTIFICATION, &encode_uint(0x80, 0))).is_ok());
    }

    #[test]
    fn es10b_provisioning_and_bpp_segmentation_roundtrip() {
        // GetEuiccChallenge
        let ch_resp = encode_tlv(TAG_GET_EUICC_CHALLENGE, &encode_tlv(0x80, &[0xAB; 16]));
        assert_eq!(decode_get_euicc_challenge_resp(&ch_resp).unwrap(), [0xAB; 16]);

        // AuthenticateServer
        let auth_req = encode_authenticate_server_req(
            &encode_tlv(0x30, &[1, 2]),
            &encode_tlv(0x5F37, &[3, 4]),
            &encode_tlv(0x04, &[5, 6]),
            &encode_tlv(0x30, &[7, 8]),
            "MATCH-123",
            Some("359123456789012"),
        );
        assert_eq!(decode_tlv(&auth_req).unwrap().0.tag, TAG_AUTHENTICATE_SERVER);
        let auth_ok = encode_tlv(TAG_AUTHENTICATE_SERVER, &encode_tlv(0xA0, &[0x01, 0x02]));
        assert_eq!(decode_authenticate_server_resp(&auth_ok).unwrap(), auth_ok);

        // PrepareDownload with hashCc
        let hash_cc = [0xCC; 32];
        let prep_req = encode_prepare_download_req(
            &encode_tlv(0x30, &[1]),
            &encode_tlv(0x5F37, &[2]),
            Some(&hash_cc),
            &encode_tlv(0x30, &[3]),
        );
        let (prep_outer, _) = decode_tlv(&prep_req).unwrap();
        assert_eq!(prep_outer.tag, TAG_PREPARE_DOWNLOAD);
        let prep_children = decode_all_tlvs(prep_outer.value).unwrap();
        assert_eq!(prep_children[2].tag, 0x04);
        assert_eq!(prep_children[2].value, &hash_cc);

        // BPP segment splitter (SGP.22 §2.5.5) with optional A2 replaceSessionKeys
        let bf23 = encode_tlv(TAG_INIT_SECURE_CHANNEL, &[0x01; 20]);
        let a0 = encode_tlv(0xA0, &encode_tlv(0x87, &[0x02; 12]));
        let mut a1_body = encode_tlv(0x88, &[0x03; 10]);
        a1_body.extend_from_slice(&encode_tlv(0x88, &[0x04; 10]));
        let a1 = encode_tlv(0xA1, &a1_body);
        let a2 = encode_tlv(0xA2, &encode_tlv(0x87, &[0x05; 8]));
        let mut a3_body = encode_tlv(0x86, &[0x06; 100]);
        a3_body.extend_from_slice(&encode_tlv(0x86, &[0x07; 150]));
        let a3 = encode_tlv(0xA3, &a3_body);

        let mut bpp_body = Vec::new();
        bpp_body.extend_from_slice(&bf23);
        bpp_body.extend_from_slice(&a0);
        bpp_body.extend_from_slice(&a1);
        bpp_body.extend_from_slice(&a2);
        bpp_body.extend_from_slice(&a3);
        let bpp = encode_tlv(TAG_BOUND_PROFILE_PACKAGE, &bpp_body);

        let segments = split_bpp_segments(&bpp).unwrap();
        // 1 (BF36hdr+BF23) + 1 (A0hdr+87) + 1 (A1hdr) + 2 (88s) + 1 (A2hdr+87) + 1 (A3hdr) + 2 (86s) = 9
        assert_eq!(segments.len(), 9);
        let reassembled: Vec<u8> = segments.into_iter().flatten().collect();
        assert_eq!(reassembled, bpp);

        // ProfileInstallationResult success vs error
        let ok_res = encode_tlv(
            TAG_PROFILE_INSTALL_RESULT,
            &encode_tlv(
                TAG_INSTALL_RESULT_DATA,
                &encode_tlv(0xA2, &encode_tlv(0xA0, &encode_tlv(0x4F, &[0xA0, 0x01]))),
            ),
        );
        let parsed_ok = decode_profile_installation_result(&ok_res).unwrap();
        assert_eq!(parsed_ok.aid.as_deref(), Some("A001"));

        let err_res = encode_tlv(
            TAG_PROFILE_INSTALL_RESULT,
            &encode_tlv(
                TAG_INSTALL_RESULT_DATA,
                &encode_tlv(0xA2, &encode_tlv(0xA1, &encode_uint(0x81, 10))),
            ),
        );
        assert!(matches!(
            decode_profile_installation_result(&err_res),
            Err(Asn1Error::EuiccError { code: 10, .. })
        ));
    }
}
