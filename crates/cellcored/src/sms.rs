//! 3GPP TS 23.040 SMS TPDU codec (GSM-7, 8-bit, UCS-2), ISO-8601 SCTS timestamps,
//! UDH 8-bit/16-bit multipart reassembly, and AT (`/dev/smd11`) fallback transport.
//!
//! When QRTR `QMI_WMS` (`0x05`) is available, `crate::qmi::wms` uses these codecs
//! directly for zero-AT event-driven SMS and falls back to the AT helpers below
//! only when `SVC_WMS` is unavailable.

use std::{collections::BTreeMap, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{smd::Priority, state::AppState};

pub const TRANSPORT_QMI_WMS: &str = "qmi_wms";
pub const TRANSPORT_AT_FALLBACK: &str = "at_fallback";
pub const STORAGE_UIM: &str = "uim";
pub const STORAGE_NV: &str = "nv";
pub const STORAGE_AT: &str = "at";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultipartInfo {
    pub ref_num: u16,
    pub total: u8,
    pub parts_present: u8,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmsMessage {
    pub indices: Vec<i32>,
    pub sender: String,
    pub timestamp: String,
    pub text: String,
    pub reference: Option<String>,
    pub total_parts: u8,
    pub received_parts: u8,
    pub raw_pdu: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multipart: Option<MultipartInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcatUdh {
    pub ref_num: u16,
    pub total_parts: u8,
    pub part_num: u8,
}

#[derive(Debug, Clone)]
pub struct DecodedSegment {
    pub index: i32,
    pub sender: String,
    pub timestamp: String,
    pub text: String,
    pub concat: Option<ConcatUdh>,
    pub raw_pdu: String,
    pub storage: String,
    pub transport: String,
}

pub fn parse_cmgl_response(raw: &str) -> Vec<SmsMessage> {
    let mut segments = Vec::new();
    let lines: Vec<&str> = raw.lines().map(|l| l.trim()).collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if let Some(rest) = line.strip_prefix("+CMGL:") {
            let parts: Vec<&str> = rest.split(',').collect();
            let index = parts
                .first()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .unwrap_or(-1);
            let mut j = i + 1;
            while j < lines.len() && lines[j].is_empty() {
                j += 1;
            }
            if j < lines.len()
                && !lines[j].starts_with("+CMGL:")
                && lines[j].bytes().all(|b| b.is_ascii_hexdigit())
                && index >= 0
                && let Some(seg) = decode_deliver_pdu(index, lines[j])
            {
                segments.push(seg);
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    reassemble_segments(segments)
}

/// Reassemble decoded SMS segments into logical messages.
///
/// Multipart UDH segments matching `(sender, ref_num, total_parts)` are merged
/// in ascending `part_num` order while preserving every constituent storage
/// index so deletion cleans up all parts.
pub fn reassemble_segments(segments: Vec<DecodedSegment>) -> Vec<SmsMessage> {
    let mut grouped: BTreeMap<(String, u16, u8), Vec<DecodedSegment>> = BTreeMap::new();
    let mut singles = Vec::new();

    for seg in segments {
        if let Some(c) = seg.concat {
            grouped
                .entry((seg.sender.clone(), c.ref_num, c.total_parts))
                .or_default()
                .push(seg);
        } else {
            singles.push(SmsMessage {
                indices: vec![seg.index],
                sender: seg.sender,
                timestamp: seg.timestamp,
                text: seg.text,
                reference: None,
                total_parts: 1,
                received_parts: 1,
                raw_pdu: seg.raw_pdu,
                multipart: None,
                storage: Some(seg.storage),
                transport: Some(seg.transport),
            });
        }
    }

    for ((_, ref_id, total_parts), mut parts) in grouped {
        parts.sort_by_key(|p| p.concat.map(|c| c.part_num).unwrap_or(0));
        let received_parts = parts.len().min(u8::MAX as usize) as u8;
        let indices: Vec<i32> = parts.iter().map(|p| p.index).collect();
        let text: String = parts.iter().map(|p| p.text.as_str()).collect();
        let first = &parts[0];
        let complete = total_parts > 0 && received_parts >= total_parts;
        singles.push(SmsMessage {
            indices,
            sender: first.sender.clone(),
            timestamp: first.timestamp.clone(),
            text,
            reference: Some(format!("{ref_id}")),
            total_parts,
            received_parts,
            raw_pdu: first.raw_pdu.clone(),
            multipart: Some(MultipartInfo {
                ref_num: ref_id,
                total: total_parts,
                parts_present: received_parts,
                complete,
            }),
            storage: Some(first.storage.clone()),
            transport: Some(first.transport.clone()),
        });
    }

    singles.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    singles
}

/// Decode a hex-encoded 3GPP SMS-DELIVER/SMS-SUBMIT PDU (AT `+CMGL` format).
pub fn decode_deliver_pdu(index: i32, hex_str: &str) -> Option<DecodedSegment> {
    let bytes = hex::decode(hex_str).ok()?;
    let mut seg = decode_tpdu_bytes(index, &bytes, STORAGE_AT, TRANSPORT_AT_FALLBACK)?;
    seg.raw_pdu = hex_str.to_string();
    Some(seg)
}

/// Decode raw 3GPP TS 23.040 SMS-DELIVER/SMS-SUBMIT PDU bytes (with leading SMSC length byte),
/// as returned by both `QMI_WMS_RAW_READ` / `QMI_WMS_EVENT_REPORT_IND` and `AT+CMGL`.
pub fn decode_tpdu_bytes(
    index: i32,
    bytes: &[u8],
    storage: &str,
    transport: &str,
) -> Option<DecodedSegment> {
    if bytes.is_empty() {
        return None;
    }
    let smsc_len = bytes[0] as usize;
    let mut pos = 1 + smsc_len;
    if pos >= bytes.len() {
        return None;
    }

    let first_octet = bytes[pos];
    pos += 1;
    let mti = first_octet & 0x03;
    let udhi = (first_octet & 0x40) != 0;

    // 0x00 = SMS-DELIVER, 0x01 = SMS-SUBMIT (skip TP-MR), ignore status reports gracefully.
    if mti == 0x01 {
        pos += 1;
    } else if mti != 0x00 {
        return None;
    }

    if pos + 2 > bytes.len() {
        return None;
    }
    let addr_len_digits = bytes[pos] as usize;
    let addr_toa = bytes[pos + 1];
    pos += 2;
    let addr_octets = addr_len_digits.div_ceil(2);
    if pos + addr_octets > bytes.len() {
        return None;
    }
    let sender = decode_address(&bytes[pos..pos + addr_octets], addr_len_digits, addr_toa);
    pos += addr_octets;

    if pos + 2 > bytes.len() {
        return None;
    }
    let _pid = bytes[pos];
    let dcs = bytes[pos + 1];
    pos += 2;

    let timestamp = if mti == 0x00 {
        if pos + 7 > bytes.len() {
            return None;
        }
        let ts = decode_scts(&bytes[pos..pos + 7]);
        pos += 7;
        ts
    } else {
        let vpf = (first_octet >> 3) & 0x03;
        let vp_len = match vpf {
            2 => 1,
            1 | 3 => 7,
            _ => 0,
        };
        pos = pos.saturating_add(vp_len).min(bytes.len());
        "Sent".into()
    };

    if pos >= bytes.len() {
        return None;
    }
    let udl = bytes[pos] as usize;
    pos += 1;
    let ud = bytes.get(pos..)?;

    let coding = decode_dcs(dcs);

    let mut udhl = 0usize;
    let mut concat = None;
    if udhi && !ud.is_empty() {
        udhl = 1 + (ud[0] as usize);
        if udhl <= ud.len() {
            concat = parse_concat_udh(&ud[1..udhl]);
        } else {
            udhl = 0;
        }
    }

    let text = match coding {
        Coding::Gsm7 => decode_gsm7_with_udhl(ud, udl, udhl),
        Coding::Ucs2 => {
            let body_end = udl.min(ud.len());
            let body = ud.get(udhl..body_end).unwrap_or(&[]);
            let units: Vec<u16> = body
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        }
        Coding::Octets => {
            let body_end = udl.min(ud.len());
            String::from_utf8_lossy(ud.get(udhl..body_end).unwrap_or(&[])).to_string()
        }
    };

    Some(DecodedSegment {
        index,
        sender,
        timestamp,
        text,
        concat,
        raw_pdu: hex::encode_upper(bytes),
        storage: storage.to_string(),
        transport: transport.to_string(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Coding {
    Gsm7,
    Ucs2,
    Octets,
}

/// 3GPP TS 23.038 §4 Data Coding Scheme decoding.
fn decode_dcs(dcs: u8) -> Coding {
    let group = dcs & 0xF0;
    if (dcs & 0xC0) == 0x00 {
        // General Data Coding indication: bits 3..2 select alphabet
        match (dcs >> 2) & 0x03 {
            0 => Coding::Gsm7,
            1 => Coding::Octets,
            2 => Coding::Ucs2,
            _ => Coding::Gsm7,
        }
    } else if group == 0xC0 || group == 0xD0 {
        Coding::Gsm7
    } else if group == 0xE0 {
        Coding::Ucs2
    } else if group == 0xF0 {
        if (dcs & 0x04) != 0 {
            Coding::Octets
        } else {
            Coding::Gsm7
        }
    } else {
        Coding::Gsm7
    }
}

pub fn parse_concat_udh(udh: &[u8]) -> Option<ConcatUdh> {
    let mut i = 0;
    while i + 2 <= udh.len() {
        let iei = udh[i];
        let ielen = udh[i + 1] as usize;
        let data = udh.get(i + 2..i + 2 + ielen)?;
        if iei == 0x00 && data.len() == 3 && data[1] > 0 && data[2] > 0 {
            return Some(ConcatUdh {
                ref_num: data[0] as u16,
                total_parts: data[1],
                part_num: data[2],
            });
        }
        if iei == 0x08 && data.len() == 4 && data[2] > 0 && data[3] > 0 {
            let ref16 = u16::from_be_bytes([data[0], data[1]]);
            return Some(ConcatUdh {
                ref_num: ref16,
                total_parts: data[2],
                part_num: data[3],
            });
        }
        i += 2 + ielen;
    }
    None
}

fn decode_bcd_digits(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        let lo = b & 0x0F;
        let hi = (b >> 4) & 0x0F;
        if lo < 10 {
            out.push((b'0' + lo) as char);
        }
        if hi < 10 {
            out.push((b'0' + hi) as char);
        }
    }
    out
}

fn decode_address(bytes: &[u8], digit_len: usize, toa: u8) -> String {
    let ton = (toa >> 4) & 0x07;
    if ton == 0x05 {
        // Alphanumeric sender encoded as packed GSM-7 septets
        let septets = (digit_len * 4) / 7;
        return decode_gsm7_with_udhl(bytes, septets, 0);
    }
    let mut digits = decode_bcd_digits(bytes);
    digits.truncate(digit_len);
    if ton == 0x01 && !digits.is_empty() {
        format!("+{digits}")
    } else {
        digits
    }
}

/// True when `ts` is a valid decoded SCTS timestamp — either ISO-8601
/// (`YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DDTHH:MM:SS+HH:MM` / `-HH:MM`)
/// or the legacy space-separated form (`YYYY-MM-DD hh:mm:ss`).
pub fn is_valid_sms_timestamp(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() < 19 {
        return false;
    }
    let date_time_ok = b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b' ' || b[10] == b'T')
        && b[13] == b':'
        && b[16] == b':'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .into_iter()
            .all(|i| b[i].is_ascii_digit());
    if !date_time_ok {
        return false;
    }
    match b.len() {
        19 => true,
        20 => b[10] == b'T' && b[19] == b'Z',
        25 => {
            b[10] == b'T'
                && (b[19] == b'+' || b[19] == b'-')
                && b[22] == b':'
                && [20, 21, 23, 24].into_iter().all(|i| b[i].is_ascii_digit())
        }
        _ => false,
    }
}

/// Decode 3GPP TS 23.040 §9.2.3.11 7-byte swapped-BCD TP-SCTS into an ISO-8601
/// timestamp with explicit UTC offset (`YYYY-MM-DDTHH:MM:SS+HH:MM` / `-HH:MM`).
///
/// Returns an empty string when any date/time digit is non-BCD (e.g. `0xFF` filler)
/// or out of calendar range so corrupt PDUs never produce bogus dates.
pub fn decode_scts(bytes: &[u8]) -> String {
    if bytes.len() < 7 {
        return String::new();
    }
    let dec = |b: u8| -> Option<u8> {
        let (lo, hi) = (b & 0x0F, (b >> 4) & 0x0F);
        (lo < 10 && hi < 10).then_some(lo * 10 + hi)
    };
    let fields: Option<Vec<u8>> = bytes.iter().take(6).map(|&b| dec(b)).collect();
    let Some(f) = fields.filter(|f| f.len() == 6) else {
        return String::new();
    };
    let (yr, mo, day, hr, min, sec) = (f[0], f[1], f[2], f[3], f[4], f[5]);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&day) || hr > 23 || min > 59 || sec > 59 {
        return String::new();
    }
    // Byte 6: Time Zone in quarters of an hour (swapped-nibble signed BCD):
    // bit 3 (0x08) = sign (0 = '+', 1 = '-'), bits 2..0 = tens digit, bits 7..4 = units digit.
    let tz_raw = bytes[6];
    let neg = (tz_raw & 0x08) != 0;
    let tz_tens = tz_raw & 0x07;
    let tz_units = (tz_raw >> 4) & 0x0F;
    let (sign, tz_h, tz_m) = if tz_units < 10 {
        let quarters = tz_tens * 10 + tz_units;
        if quarters <= 56 {
            let mins_total = u16::from(quarters) * 15;
            (if neg && quarters > 0 { '-' } else { '+' }, mins_total / 60, mins_total % 60)
        } else {
            ('+', 0, 0)
        }
    } else {
        ('+', 0, 0)
    };
    format!("20{yr:02}-{mo:02}-{day:02}T{hr:02}:{min:02}:{sec:02}{sign}{tz_h:02}:{tz_m:02}")
}

const GSM7_BASIC: [char; 128] = [
    '@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å',
    'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', '\u{1B}', 'Æ', 'æ', 'ß', 'É',
    ' ', '!', '"', '#', '¤', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/',
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?',
    '¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
    'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§',
    '¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
    'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
];

fn gsm7_ext_decode(code: u8) -> Option<char> {
    match code {
        0x0A => Some('\u{000C}'),
        0x14 => Some('^'),
        0x28 => Some('{'),
        0x29 => Some('}'),
        0x2F => Some('\\'),
        0x3C => Some('['),
        0x3D => Some('~'),
        0x3E => Some(']'),
        0x40 => Some('|'),
        0x65 => Some('€'),
        _ => None,
    }
}

fn gsm7_encode_char(ch: char) -> Option<(Option<u8>, u8)> {
    if let Some(pos) = GSM7_BASIC.iter().position(|&c| c == ch && c != '\u{1B}') {
        return Some((None, pos as u8));
    }
    let ext = match ch {
        '^' => 0x14,
        '{' => 0x28,
        '}' => 0x29,
        '\\' => 0x2F,
        '[' => 0x3C,
        '~' => 0x3D,
        ']' => 0x3E,
        '|' => 0x40,
        '€' => 0x65,
        _ => return None,
    };
    Some((Some(0x1B), ext))
}

fn decode_gsm7_with_udhl(ud: &[u8], udl_septets: usize, udhl_bytes: usize) -> String {
    let skip_septets = (udhl_bytes * 8).div_ceil(7);
    let mut out = String::new();
    let mut esc = false;

    for s_idx in skip_septets..udl_septets {
        let bit_pos = s_idx * 7;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;
        if byte_idx >= ud.len() {
            break;
        }
        let low = ud[byte_idx] >> bit_off;
        let high = if bit_off > 1 && byte_idx + 1 < ud.len() {
            ud[byte_idx + 1] << (8 - bit_off)
        } else {
            0
        };
        let septet = (low | high) & 0x7F;
        if esc {
            esc = false;
            out.push(gsm7_ext_decode(septet).unwrap_or(' '));
        } else if septet == 0x1B {
            esc = true;
        } else {
            out.push(GSM7_BASIC[septet as usize]);
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct EncodedSmsPdu {
    pub tpdu_len: usize,
    pub raw_bytes: Vec<u8>,
    pub hex_pdu: String,
}

pub fn validate_phone_number(phone: &str) -> Result<String, String> {
    let clean: String = phone.trim().chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() || clean.len() > 20 {
        return Err("Invalid phone number length".into());
    }
    let rest = clean.strip_prefix('+').unwrap_or(&clean);
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Phone number must contain only digits and optional leading +".into());
    }
    Ok(clean)
}

pub fn encode_submit_pdus(phone: &str, message: &str, concat_ref: u8) -> Result<Vec<EncodedSmsPdu>, String> {
    let valid_phone = validate_phone_number(phone)?;
    if message.is_empty() {
        return Err("Message body cannot be empty".into());
    }
    let (da_bytes, da_len, da_toa) = encode_phone_address(&valid_phone);

    // Check whether full message fits GSM-7
    let mut septets = Vec::new();
    let mut is_gsm7 = true;
    for ch in message.chars() {
        if let Some((ext, code)) = gsm7_encode_char(ch) {
            if let Some(e) = ext {
                septets.push(e);
            }
            septets.push(code);
        } else {
            is_gsm7 = false;
            break;
        }
    }

    let mut pdus = Vec::new();
    if is_gsm7 {
        if septets.len() <= 160 {
            let packed = pack_gsm7(&septets, 0);
            pdus.push(build_tpdu(&da_bytes, da_len, da_toa, false, 0x00, septets.len() as u8, &packed));
        } else {
            let chunks: Vec<&[u8]> = septets.chunks(153).collect();
            let total = chunks.len();
            if total > 10 {
                return Err("Message exceeds maximum 10 segments".into());
            }
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let udh = [0x05u8, 0x00, 0x03, concat_ref, total as u8, (idx + 1) as u8];
                // UDH is 6 bytes = 48 bits; pad 1 bit to reach 49 bits (7 septets)
                let packed_body = pack_gsm7(chunk, 1);
                let mut ud = Vec::with_capacity(udh.len() + packed_body.len());
                ud.extend_from_slice(&udh);
                ud.extend_from_slice(&packed_body);
                let udl = (7 + chunk.len()) as u8;
                pdus.push(build_tpdu(&da_bytes, da_len, da_toa, true, 0x00, udl, &ud));
            }
        }
    } else {
        let units: Vec<u16> = message.encode_utf16().collect();
        if units.len() <= 70 {
            let body: Vec<u8> = units.iter().flat_map(|u| u.to_be_bytes()).collect();
            pdus.push(build_tpdu(&da_bytes, da_len, da_toa, false, 0x08, body.len() as u8, &body));
        } else {
            let chunks: Vec<&[u16]> = units.chunks(67).collect();
            let total = chunks.len();
            if total > 10 {
                return Err("Message exceeds maximum 10 UCS-2 segments".into());
            }
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let mut ud = vec![0x05u8, 0x00, 0x03, concat_ref, total as u8, (idx + 1) as u8];
                for &u in chunk {
                    ud.extend_from_slice(&u.to_be_bytes());
                }
                pdus.push(build_tpdu(&da_bytes, da_len, da_toa, true, 0x08, ud.len() as u8, &ud));
            }
        }
    }
    Ok(pdus)
}

fn encode_phone_address(phone: &str) -> (Vec<u8>, u8, u8) {
    let (toa, digits) = if let Some(rest) = phone.strip_prefix('+') {
        (0x91u8, rest)
    } else {
        (0x81u8, phone)
    };
    let len = digits.len() as u8;
    let b: Vec<u8> = digits.bytes().map(|c| c - b'0').collect();
    let mut octets = Vec::with_capacity(b.len().div_ceil(2));
    for pair in b.chunks(2) {
        let lo = pair[0];
        let hi = if pair.len() == 2 { pair[1] } else { 0x0F };
        octets.push((hi << 4) | lo);
    }
    (octets, len, toa)
}

fn pack_gsm7(septets: &[u8], initial_bit_offset: usize) -> Vec<u8> {
    let total_bits = initial_bit_offset + septets.len() * 7;
    let mut out = vec![0u8; total_bits.div_ceil(8)];
    for (idx, &s) in septets.iter().enumerate() {
        let bit_pos = initial_bit_offset + idx * 7;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;
        out[byte_idx] |= (s & 0x7F) << bit_off;
        if bit_off > 1 && byte_idx + 1 < out.len() {
            out[byte_idx + 1] |= (s & 0x7F) >> (8 - bit_off);
        }
    }
    out
}

fn build_tpdu(
    da_bytes: &[u8],
    da_len: u8,
    da_toa: u8,
    udhi: bool,
    dcs: u8,
    udl: u8,
    ud: &[u8],
) -> EncodedSmsPdu {
    let mut tpdu = Vec::with_capacity(8 + da_bytes.len() + ud.len());
    tpdu.push(if udhi { 0x41 } else { 0x01 }); // SMS-SUBMIT, no VPF
    tpdu.push(0x00); // MR
    tpdu.push(da_len);
    tpdu.push(da_toa);
    tpdu.extend_from_slice(da_bytes);
    tpdu.push(0x00); // PID
    tpdu.push(dcs);
    tpdu.push(udl);
    tpdu.extend_from_slice(ud);

    let tpdu_len = tpdu.len();
    let mut full = Vec::with_capacity(1 + tpdu_len);
    full.push(0x00); // use stored SMSC
    full.extend_from_slice(&tpdu);
    let hex_pdu = hex::encode_upper(&full);
    EncodedSmsPdu {
        tpdu_len,
        raw_bytes: full,
        hex_pdu,
    }
}

/// Fallback `/dev/smd11` AT inbox read (`AT+CMGL=4`). Used strictly when QRTR
/// `QMI_WMS` (`0x05`) is unavailable. Returns an empty list gracefully when no
/// SIM is inserted or AT storage is unreadable.
#[allow(dead_code)]
pub async fn at_list_inbox(app: &AppState) -> Vec<SmsMessage> {
    at_poll_inbox(app, Priority::Interactive).await.unwrap_or_default()
}

/// `None`: the modem did not answer, which is not an empty inbox.
pub async fn at_poll_inbox(app: &AppState, prio: Priority) -> Option<Vec<SmsMessage>> {
    let cmds = vec![
        ("AT+CMGF=0".into(), Duration::from_secs(4)),
        ("AT+CPMS=\"ME\",\"ME\",\"ME\"".into(), Duration::from_secs(4)),
        ("AT+CMGL=4".into(), Duration::from_secs(10)),
    ];
    let res = app.smd.exec_batch(cmds, prio).await.ok()?;
    let cmgl = res.get(2)?.as_ref().ok()?;
    Some(parse_cmgl_response(&cmgl.body))
}

/// Fallback `/dev/smd11` AT SMS send (`AT+CMGS`). Used strictly when QRTR `QMI_WMS` is unavailable.
#[allow(dead_code)]
pub async fn at_send_sms(app: &AppState, pdus: &[EncodedSmsPdu]) -> Result<usize, String> {
    let _ = app
        .smd
        .exec("AT+CMGF=0", Priority::Interactive, Duration::from_secs(4))
        .await;
    for pdu in pdus {
        let cmgs = format!("AT+CMGS={}", pdu.tpdu_len);
        match app
            .smd
            .exec_pdu(cmgs, &pdu.hex_pdu, Priority::Interactive, Duration::from_secs(20))
            .await
        {
            Ok(r) if r.ok => {}
            Ok(r) => return Err(format!("Modem SMS error: {}", r.body)),
            Err(e) => return Err(e),
        }
    }
    Ok(pdus.len())
}

/// Fallback `/dev/smd11` AT SMS delete (`AT+CMGD`). Used strictly when QRTR `QMI_WMS` is unavailable.
#[allow(dead_code)]
pub async fn at_delete_sms(app: &AppState, indices: &[i32]) -> Vec<i32> {
    let _ = app
        .smd
        .exec("AT+CMGF=0", Priority::Interactive, Duration::from_secs(4))
        .await;
    let mut deleted = Vec::new();
    for &idx in indices {
        if idx >= 0
            && app
                .smd
                .exec(format!("AT+CMGD={idx}"), Priority::Interactive, Duration::from_secs(5))
                .await
                .is_ok_and(|r| r.ok)
        {
            deleted.push(idx);
        }
    }
    deleted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sms_gsm7_and_ucs2_roundtrip() {
        let single = encode_submit_pdus("+15551234567", "Hello 5G! {€}^~", 1).unwrap();
        assert_eq!(single.len(), 1);
        let decoded = decode_deliver_pdu(0, &single[0].hex_pdu).unwrap();
        assert_eq!(decoded.sender, "+15551234567");
        assert_eq!(decoded.text, "Hello 5G! {€}^~");
        assert_eq!(decoded.storage, STORAGE_AT);
        assert_eq!(decoded.transport, TRANSPORT_AT_FALLBACK);

        let long_gsm: String = "A".repeat(180);
        let multi = encode_submit_pdus("5551234567", &long_gsm, 42).unwrap();
        assert_eq!(multi.len(), 2);
        let s1 = decode_deliver_pdu(1, &multi[0].hex_pdu).unwrap();
        let s2 = decode_deliver_pdu(2, &multi[1].hex_pdu).unwrap();
        // Reverse order to prove reassembler orders parts by part_num
        let combined = reassemble_segments(vec![s2, s1]);
        assert_eq!(combined.len(), 1);
        assert_eq!(combined[0].text, long_gsm);
        assert_eq!(combined[0].total_parts, 2);
        assert_eq!(combined[0].received_parts, 2);
        assert_eq!(combined[0].indices, vec![1, 2]);
        assert_eq!(
            combined[0].multipart,
            Some(MultipartInfo {
                ref_num: 42,
                total: 2,
                parts_present: 2,
                complete: true,
            })
        );

        let ucs = encode_submit_pdus("+15551234567", "Signal OK 📶🚀", 7).unwrap();
        assert_eq!(ucs.len(), 1);
        let d_ucs = decode_deliver_pdu(3, &ucs[0].hex_pdu).unwrap();
        assert_eq!(d_ucs.text, "Signal OK 📶🚀");
    }

    #[test]
    fn udh_16bit_multipart_reassembly_and_incomplete_detection() {
        // Build two SMS-DELIVER UCS-2 PDUs with 16-bit concat ref 0x1234 (IEI 0x08, len 4)
        let make_deliver_16bit = |part_num: u8, total: u8, text: &str| -> Vec<u8> {
            let mut pdu = vec![
                0x00, // SMSC len 0
                0x44, // SMS-DELIVER (0x00) | UDHI (0x40) | MMS (0x04)
                0x04, 0x81, 0x21, 0x43, // sender "1234"
                0x00, // PID
                0x08, // DCS = UCS-2
                0x62, 0x11, 0x81, 0x21, 0x12, 0x24, 0x0A, // 2026-11-18T12:21:42-05:00
            ];
            let mut ud = vec![0x06, 0x08, 0x04, 0x12, 0x34, total, part_num];
            for u in text.encode_utf16() {
                ud.extend_from_slice(&u.to_be_bytes());
            }
            pdu.push(ud.len() as u8);
            pdu.extend_from_slice(&ud);
            pdu
        };

        let p2 = decode_tpdu_bytes(11, &make_deliver_16bit(2, 3, " world"), STORAGE_UIM, TRANSPORT_QMI_WMS).unwrap();
        let p1 = decode_tpdu_bytes(10, &make_deliver_16bit(1, 3, "Hello"), STORAGE_UIM, TRANSPORT_QMI_WMS).unwrap();
        assert_eq!(p1.timestamp, "2026-11-18T12:21:42-05:00");
        assert_eq!(p1.concat, Some(ConcatUdh { ref_num: 0x1234, total_parts: 3, part_num: 1 }));

        // Only 2 of 3 parts arrived -> complete == false
        let partial = reassemble_segments(vec![p2.clone(), p1.clone()]);
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].text, "Hello world");
        assert_eq!(partial[0].indices, vec![10, 11]);
        assert_eq!(partial[0].storage.as_deref(), Some(STORAGE_UIM));
        assert_eq!(partial[0].transport.as_deref(), Some(TRANSPORT_QMI_WMS));
        assert_eq!(
            partial[0].multipart,
            Some(MultipartInfo {
                ref_num: 0x1234,
                total: 3,
                parts_present: 2,
                complete: false,
            })
        );

        let p3 = decode_tpdu_bytes(12, &make_deliver_16bit(3, 3, "!"), STORAGE_UIM, TRANSPORT_QMI_WMS).unwrap();
        let full = reassemble_segments(vec![p3, p1, p2]);
        assert_eq!(full[0].text, "Hello world!");
        assert_eq!(full[0].indices, vec![10, 11, 12]);
        assert!(full[0].multipart.as_ref().unwrap().complete);
    }

    #[test]
    fn scts_valid_decodes_iso8601_with_timezone() {
        // 2026-11-18 12:21:42 UTC (+00:00)
        assert_eq!(
            decode_scts(&[0x62, 0x11, 0x81, 0x21, 0x12, 0x24, 0x00]),
            "2026-11-18T12:21:42+00:00"
        );
        // -05:00 (-20 quarters: tens=2|sign(8)=0xA, units=0 -> 0x0A)
        assert_eq!(
            decode_scts(&[0x62, 0x11, 0x81, 0x21, 0x12, 0x24, 0x0A]),
            "2026-11-18T12:21:42-05:00"
        );
        // -04:00 (-16 quarters: tens=1|sign(8)=0x9, units=6 -> 0x69)
        assert_eq!(
            decode_scts(&[0x62, 0x11, 0x81, 0x21, 0x12, 0x24, 0x69]),
            "2026-11-18T12:21:42-04:00"
        );
        // +05:30 (+22 quarters: tens=2, units=2 -> 0x22)
        assert_eq!(
            decode_scts(&[0x62, 0x11, 0x81, 0x21, 0x12, 0x24, 0x22]),
            "2026-11-18T12:21:42+05:30"
        );
    }

    #[test]
    fn scts_non_bcd_is_unknown_not_a_bogus_date() {
        // All-0xFF SCTS must never produce a fabricated date
        assert_eq!(decode_scts(&[0xFF; 7]), "");
        // A single non-BCD nibble in date/time is enough to reject it
        assert_eq!(decode_scts(&[0x62, 0x11, 0x81, 0x2F, 0x12, 0x24, 0x00]), "");
    }

    #[test]
    fn scts_out_of_range_fields_are_unknown() {
        assert_eq!(decode_scts(&[0x62, 0x31, 0x81, 0x21, 0x12, 0x24, 0x00]), ""); // month 13
        assert_eq!(decode_scts(&[0x62, 0x11, 0x00, 0x21, 0x12, 0x24, 0x00]), ""); // day 0
        assert_eq!(decode_scts(&[0x62, 0x11, 0x81, 0x42, 0x12, 0x24, 0x00]), ""); // hour 24
        assert_eq!(decode_scts(&[0x62, 0x11, 0x81, 0x21, 0x06, 0x24, 0x00]), ""); // minute 60
    }

    #[test]
    fn sms_message_json_shape_is_the_ui_contract() {
        // Preserves all legacy UI keys + adds optional multipart/storage/transport enrichment.
        let m = SmsMessage {
            indices: vec![3, 4],
            sender: "+15555550100".into(),
            timestamp: "2026-11-18T12:21:42+00:00".into(),
            text: "hi".into(),
            reference: Some("7".into()),
            total_parts: 2,
            received_parts: 2,
            raw_pdu: String::new(),
            multipart: Some(MultipartInfo {
                ref_num: 7,
                total: 2,
                parts_present: 2,
                complete: true,
            }),
            storage: Some(STORAGE_UIM.into()),
            transport: Some(TRANSPORT_QMI_WMS.into()),
        };
        let v = serde_json::to_value(&m).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "indices",
                "multipart",
                "rawPdu",
                "receivedParts",
                "reference",
                "sender",
                "storage",
                "text",
                "timestamp",
                "totalParts",
                "transport",
            ]
        );
        assert_eq!(v["multipart"]["refNum"], 7);
        assert_eq!(v["multipart"]["total"], 2);
        assert_eq!(v["multipart"]["partsPresent"], 2);
        assert_eq!(v["multipart"]["complete"], true);
    }

    #[test]
    fn sms_timestamp_validator_accepts_legacy_and_iso8601() {
        assert!(is_valid_sms_timestamp("2026-11-23 21:15:00"));
        assert!(is_valid_sms_timestamp("2026-11-23T21:15:00Z"));
        assert!(is_valid_sms_timestamp("2026-11-23T21:15:00+00:00"));
        assert!(is_valid_sms_timestamp("2026-11-23T21:15:00-05:00"));
        assert!(!is_valid_sms_timestamp(""));
        assert!(!is_valid_sms_timestamp("Sent"));
        assert!(!is_valid_sms_timestamp("2026/11/23 21:15:00"));
    }
}
