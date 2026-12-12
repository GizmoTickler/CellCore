//! QMI User Identity Module (`UIM`, `0x0B`) client helpers.

use std::time::Duration;

use serde::Serialize;

use super::{
    QmiClient, QmiError,
    codec::{TlvWriter, check_result_tlv, find_tlv},
};

pub const UIM_READ_TRANSPARENT: u16 = 0x0020;
pub const UIM_VERIFY_PIN: u16 = 0x0026;
pub const UIM_GET_CARD_STATUS: u16 = 0x002F;
pub const UIM_POWER_DOWN: u16 = 0x0030;
pub const UIM_POWER_UP: u16 = 0x0031;
pub const UIM_SWITCH_SLOT: u16 = 0x0046;
pub const UIM_GET_SLOTS_STATUS: u16 = 0x0047;

/// Standard `EF-ICCID` file ID under MF (`0x3F00`).
pub const EF_ICCID_FILE_ID: u16 = 0x2FE2;
/// Session type `6` = Card on Slot 1, `7` = Card on Slot 2 (QMI UIM spec).
pub const SESSION_CARD_SLOT_1: u8 = 0x06;
pub const SESSION_CARD_SLOT_2: u8 = 0x07;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalSlotStatus {
    pub physical_slot: u8,
    pub card_state: &'static str,
    pub slot_state: &'static str,
    pub logical_slot: Option<u8>,
    pub iccid: Option<String>,
    pub is_euicc: bool,
    pub atr: Option<String>,
    pub eid: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UimSlotStatus {
    pub slot: u8,
    pub card_state: &'static str,
    pub pin1_state: &'static str,
    pub app_type: &'static str,
    pub app_state: &'static str,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UimCardStatus {
    pub num_slots: u8,
    pub slots: Vec<UimSlotStatus>,
}

fn card_state_str(v: u8) -> &'static str {
    match v {
        0 => "absent",
        1 => "present",
        2 => "error",
        _ => "unknown",
    }
}

fn pin_state_str(v: u8) -> &'static str {
    match v {
        1 => "enabled-not-verified",
        2 => "enabled-verified",
        3 => "disabled",
        4 => "blocked",
        5 => "perm-blocked",
        _ => "unknown",
    }
}

fn app_type_str(v: u8) -> &'static str {
    match v {
        0 => "none",
        1 => "sim",
        2 => "usim",
        3 => "ruim",
        4 => "csim",
        5 => "isim",
        _ => "unknown",
    }
}

fn app_state_str(v: u8) -> &'static str {
    match v {
        1 => "detected",
        2 => "pin1-req",
        3 => "puk1-req",
        7 => "ready",
        _ => "unknown",
    }
}

/// Parse TLV `0x10` (`card_status`) from `QMI_UIM_GET_CARD_STATUS_RESP`.
pub fn parse_card_status_tlv(data: &[u8]) -> Result<UimCardStatus, QmiError> {
    if data.len() < 5 {
        return Err(QmiError::Malformed(format!(
            "UIM card_status TLV 0x10 too short ({} bytes)",
            data.len()
        )));
    }
    // Layout: [index_gw_pri:u16 LE, index_1x_pri:u16 LE, num_slots:u8, slots...]
    let num_slots = data[4];
    let mut pos = 5usize;
    let mut slots = Vec::with_capacity(num_slots as usize);
    for idx in 0..num_slots {
        // Per slot header: [card_state:u8, upin_state:u8, upin_retries:u8, upuk_retries:u8, error_code:u8, num_apps:u8]
        if pos + 6 > data.len() {
            return Err(QmiError::Malformed("truncated UIM slot header".into()));
        }
        let card_state = data[pos];
        let num_apps = data[pos + 5];
        pos += 6;
        let mut first_pin1 = 0u8;
        let mut first_app_type = 0u8;
        let mut first_app_state = 0u8;
        for a_idx in 0..num_apps {
            // App fixed fields (10 bytes): [app_type:u8, app_state:u8, perso_state:u8, perso_feat:u8, perso_retries:u8, perso_unblock:u8, aid_len:u8, ...]
            // Followed by aid[aid_len], upin1_replaced:u8, pin1_state:u8, pin1_retries:u8, puk1_retries:u8, pin2_state:u8, pin2_retries:u8, puk2_retries:u8
            if pos + 7 > data.len() {
                return Err(QmiError::Malformed("truncated UIM app header".into()));
            }
            let app_type = data[pos];
            let app_state = data[pos + 1];
            let aid_len = data[pos + 6] as usize;
            pos += 7;
            if pos + aid_len + 7 > data.len() {
                return Err(QmiError::Malformed("truncated UIM app tail".into()));
            }
            pos += aid_len;
            let pin1_state = data[pos + 1];
            pos += 7;
            if a_idx == 0 {
                first_pin1 = pin1_state;
                first_app_type = app_type;
                first_app_state = app_state;
            }
        }
        slots.push(UimSlotStatus {
            slot: idx + 1,
            card_state: card_state_str(card_state),
            pin1_state: pin_state_str(first_pin1),
            app_type: app_type_str(first_app_type),
            app_state: app_state_str(first_app_state),
        });
    }
    Ok(UimCardStatus { num_slots, slots })
}

pub async fn get_card_status(client: &dyn QmiClient) -> Result<UimCardStatus, QmiError> {
    let tlvs = client
        .rpc(UIM_GET_CARD_STATUS, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    let raw = find_tlv(&tlvs, 0x10)
        .ok_or_else(|| QmiError::Malformed("UIM get_card_status missing TLV 0x10".into()))?;
    parse_card_status_tlv(raw)
}

/// Decode 3GPP swapped-nibble BCD ICCID bytes (`0x98 0x10 ... -> "8901..."`).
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

fn slot_state_str(v: u8) -> &'static str {
    match v {
        0 => "inactive",
        1 => "active",
        _ => "unknown",
    }
}

/// Parse `QMI_UIM_GET_SLOTS_STATUS` (`0x0047`) response TLVs:
/// - TLV `0x10`: physical slots status `[num_slots: u8, (physical_card_status: u8, physical_slot_status: u8, logical_slot: u8, iccid_len: u8, iccid[iccid_len])*]`
/// - TLV `0x11`: extended slot info (optional, eUICC flag per slot)
/// - TLV `0x12`: ATR list (optional, `[num_slots: u8, (atr_len: u8, atr[atr_len])*]`)
/// - TLV `0x13`: EID list (optional, `[num_slots: u8, (eid_len: u8, eid[eid_len])*]`)
pub fn parse_slots_status_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Result<Vec<PhysicalSlotStatus>, QmiError> {
    let raw = find_tlv(tlvs, 0x10)
        .ok_or_else(|| QmiError::Malformed("UIM get_slots_status missing TLV 0x10".into()))?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let count = raw[0] as usize;
    let mut pos = 1usize;
    let mut slots = Vec::with_capacity(count);
    for idx in 0..count {
        if pos + 4 > raw.len() {
            return Err(QmiError::Malformed("truncated UIM physical slot entry".into()));
        }
        let card_st = raw[pos];
        let slot_st = raw[pos + 1];
        let logical = raw[pos + 2];
        let iccid_len = raw[pos + 3] as usize;
        pos += 4;
        if pos + iccid_len > raw.len() {
            return Err(QmiError::Malformed("truncated UIM physical slot ICCID".into()));
        }
        let iccid = if iccid_len > 0 {
            let dec = decode_bcd_iccid(&raw[pos..pos + iccid_len]);
            (!dec.is_empty()).then_some(dec)
        } else {
            None
        };
        pos += iccid_len;
        slots.push(PhysicalSlotStatus {
            physical_slot: (idx + 1) as u8,
            card_state: card_state_str(card_st),
            slot_state: slot_state_str(slot_st),
            logical_slot: (slot_st == 1 && logical > 0).then_some(logical),
            iccid,
            is_euicc: false,
            atr: None,
            eid: None,
        });
    }

    // Optional TLV 0x11: Slot Info / eUICC flags ([count: u8, (card_protocol: u8, num_slots: u8, is_euicc: u8, ...)])
    if let Some(ext) = find_tlv(tlvs, 0x11)
        && !ext.is_empty()
    {
        let n = (ext[0] as usize).min(slots.len());
        let stride = (ext.len() - 1).checked_div(n).unwrap_or(0);
        if stride >= 1 {
            for (i, slot) in slots.iter_mut().take(n).enumerate() {
                let off = 1 + i * stride;
                // libqmi uim_slot_info_type: byte 0 = card_protocol (or is_euicc in compact 1-byte form)
                slot.is_euicc = if stride >= 3 {
                    ext[off + 2] != 0
                } else {
                    ext[off] != 0
                };
            }
        }
    }

    // Optional TLV 0x12: ATR bytes per slot ([count: u8, (len: u8, bytes[len])*])
    if let Some(atrs) = find_tlv(tlvs, 0x12)
        && !atrs.is_empty()
    {
        let n = (atrs[0] as usize).min(slots.len());
        let mut apos = 1usize;
        for slot in slots.iter_mut().take(n) {
            if apos >= atrs.len() {
                break;
            }
            let len = atrs[apos] as usize;
            apos += 1;
            if apos + len > atrs.len() {
                break;
            }
            if len > 0 {
                slot.atr = Some(hex::encode_upper(&atrs[apos..apos + len]));
            }
            apos += len;
        }
    }

    // Optional TLV 0x13: EID bytes per slot ([count: u8, (len: u8, bytes[len])*])
    if let Some(eids) = find_tlv(tlvs, 0x13)
        && !eids.is_empty()
    {
        let n = (eids[0] as usize).min(slots.len());
        let mut epos = 1usize;
        for slot in slots.iter_mut().take(n) {
            if epos >= eids.len() {
                break;
            }
            let len = eids[epos] as usize;
            epos += 1;
            if epos + len > eids.len() {
                break;
            }
            if len > 0 {
                slot.eid = Some(hex::encode_upper(&eids[epos..epos + len]));
                slot.is_euicc = true;
            }
            epos += len;
        }
    }

    Ok(slots)
}

pub async fn get_slots_status(client: &dyn QmiClient) -> Result<Vec<PhysicalSlotStatus>, QmiError> {
    let tlvs = client
        .rpc(UIM_GET_SLOTS_STATUS, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    parse_slots_status_tlvs(&tlvs)
}

/// Switch active physical SIM slot mapped to `logical_slot` (typically `1`).
pub async fn switch_slot(
    client: &dyn QmiClient,
    logical_slot: u8,
    physical_slot: u32,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, logical_slot);
    w.push_u32(0x10, physical_slot);
    let tlvs = client
        .rpc(UIM_SWITCH_SLOT, w.finish(), Duration::from_secs(10))
        .await?;
    check_result_tlv(&tlvs)
}

/// Read a transparent elementary file from the UICC (`UIM_READ_TRANSPARENT`, `0x0020`).
pub async fn read_transparent(
    client: &dyn QmiClient,
    session_type: u8,
    file_id: u16,
    path: &[u8],
) -> Result<Vec<u8>, QmiError> {
    let mut w = TlvWriter::new();
    // TLV 0x01: Session Information ([session_type: u8, aid_len: u8])
    w.push_bytes(0x01, &[session_type, 0])?;
    // TLV 0x02: File ID ([file_id: u16 LE, path_len: u8, path...])
    let mut fbuf = Vec::with_capacity(3 + path.len());
    fbuf.extend_from_slice(&file_id.to_le_bytes());
    fbuf.push(path.len() as u8);
    fbuf.extend_from_slice(path);
    w.push_bytes(0x02, &fbuf)?;
    // TLV 0x03: Read Transparent ([offset: u16 LE = 0, length: u16 LE = 0 (read all)])
    w.push_bytes(0x03, &[0, 0, 0, 0])?;

    let tlvs = client
        .rpc(UIM_READ_TRANSPARENT, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)?;
    // TLV 0x11: Read Result ([content_len: u16 LE, content...])
    let raw = find_tlv(&tlvs, 0x11)
        .ok_or_else(|| QmiError::Malformed("UIM read_transparent missing TLV 0x11".into()))?;
    if raw.len() < 2 {
        return Err(QmiError::Malformed("UIM read_transparent TLV 0x11 too short".into()));
    }
    let len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    if raw.len() < 2 + len {
        return Err(QmiError::Malformed("UIM read_transparent content truncated".into()));
    }
    Ok(raw[2..2 + len].to_vec())
}

/// Read `EF-ICCID` (`0x2FE2` under MF `0x3F00`) and decode swapped-nibble BCD digits.
pub async fn read_iccid(client: &dyn QmiClient, slot: u8) -> Result<String, QmiError> {
    let session = if slot == 2 {
        SESSION_CARD_SLOT_2
    } else {
        SESSION_CARD_SLOT_1
    };
    let bytes = read_transparent(client, session, EF_ICCID_FILE_ID, &[0x00, 0x3F]).await?;
    Ok(decode_bcd_iccid(&bytes))
}

/// Verify SIM PIN (`UIM_VERIFY_PIN`, `0x0026`). `pin_id`: `1` = PIN1, `2` = PIN2.
pub async fn verify_pin(
    client: &dyn QmiClient,
    session_type: u8,
    pin_id: u8,
    pin: &str,
) -> Result<(), QmiError> {
    let pin_bytes = pin.as_bytes();
    let len = u8::try_from(pin_bytes.len())
        .map_err(|_| QmiError::Malformed("PIN exceeds 255 bytes".into()))?;
    let mut w = TlvWriter::new();
    w.push_bytes(0x01, &[session_type, 0])?;
    let mut info = Vec::with_capacity(2 + pin_bytes.len());
    info.push(pin_id);
    info.push(len);
    info.extend_from_slice(pin_bytes);
    w.push_bytes(0x02, &info)?;
    let tlvs = client
        .rpc(UIM_VERIFY_PIN, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn power_down(client: &dyn QmiClient, slot: u8) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, slot);
    let tlvs = client
        .rpc(UIM_POWER_DOWN, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn power_up(client: &dyn QmiClient, slot: u8) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, slot);
    let tlvs = client
        .rpc(UIM_POWER_UP, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::{
        codec::{TlvWriter, make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
    };

    #[tokio::test]
    async fn parses_dual_slot_card_status() {
        let mut raw = vec![0x00, 0x00, 0xFF, 0xFF, 2];
        // Slot 1: present, 1 USIM ready app with 3-byte AID and disabled PIN1 (3)
        raw.extend_from_slice(&[1, 3, 3, 10, 0, 1]);
        raw.extend_from_slice(&[2, 7, 0, 0, 0, 0, 3, 0xA0, 0x00, 0x01, 0, 3, 3, 10, 3, 3, 10]);
        // Slot 2: absent, 0 apps
        raw.extend_from_slice(&[0, 0, 0, 0, 0, 0]);

        let mock = MockQmiClient::new(move |msg_id, _| {
            assert_eq!(msg_id, UIM_GET_CARD_STATUS);
            let mut w = TlvWriter::new();
            w.push_bytes(0x10, &raw).unwrap();
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });
        let st = get_card_status(&mock).await.unwrap();
        assert_eq!(st.num_slots, 2);
        assert_eq!(st.slots[0].card_state, "present");
        assert_eq!(st.slots[0].app_type, "usim");
        assert_eq!(st.slots[0].app_state, "ready");
        assert_eq!(st.slots[0].pin1_state, "disabled");
        assert_eq!(st.slots[1].card_state, "absent");
    }

    #[tokio::test]
    async fn slots_status_iccid_switch_pin_and_power() {
        let mock = MockQmiClient::new(|msg_id, req| {
            let mut w = TlvWriter::new();
            match msg_id {
                UIM_GET_SLOTS_STATUS => {
                    // 2 physical slots: slot 1 active with ICCID 89012600123456789012; slot 2 inactive eUICC
                    let mut raw = vec![2u8];
                    let bcd: [u8; 10] = [0x98, 0x10, 0x62, 0x00, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21];
                    raw.extend_from_slice(&[1, 1, 1, 10]);
                    raw.extend_from_slice(&bcd);
                    raw.extend_from_slice(&[1, 0, 0, 0]);
                    w.push_bytes(0x10, &raw).unwrap();

                    // ATR for slot 1 and slot 2
                    let mut atr = vec![2u8, 2, 0x3B, 0x9F, 0];
                    w.push_bytes(0x12, &atr).unwrap();
                    // EID for slot 2 (marks slot 2 as eUICC)
                    let mut eid = vec![2u8, 0, 4, 0x89, 0x04, 0x90, 0x32];
                    w.push_bytes(0x13, &eid).unwrap();
                    let _ = (&mut atr, &mut eid);
                }
                UIM_SWITCH_SLOT => {
                    let parsed = parse_tlvs(req)?;
                    assert_eq!(find_tlv(&parsed, 0x01), Some(&[1u8][..]));
                    assert_eq!(find_tlv(&parsed, 0x10), Some(&2u32.to_le_bytes()[..]));
                }
                UIM_READ_TRANSPARENT => {
                    let bcd: [u8; 10] = [0x98, 0x10, 0x62, 0x00, 0x21, 0x43, 0x65, 0x87, 0x09, 0xF1];
                    let mut res = Vec::new();
                    res.extend_from_slice(&(bcd.len() as u16).to_le_bytes());
                    res.extend_from_slice(&bcd);
                    w.push_bytes(0x11, &res).unwrap();
                }
                UIM_VERIFY_PIN => {
                    let parsed = parse_tlvs(req)?;
                    assert_eq!(find_tlv(&parsed, 0x02), Some(&[1u8, 4, b'1', b'2', b'3', b'4'][..]));
                }
                UIM_POWER_DOWN | UIM_POWER_UP => {
                    let parsed = parse_tlvs(req)?;
                    assert_eq!(find_tlv(&parsed, 0x01), Some(&[1u8][..]));
                }
                other => return Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let slots = get_slots_status(&mock).await.unwrap();
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[0].physical_slot, 1);
        assert_eq!(slots[0].slot_state, "active");
        assert_eq!(slots[0].logical_slot, Some(1));
        assert_eq!(slots[0].iccid.as_deref(), Some("89012600123456789012"));
        assert_eq!(slots[0].atr.as_deref(), Some("3B9F"));
        assert!(!slots[0].is_euicc);
        assert!(slots[1].is_euicc);
        assert_eq!(slots[1].eid.as_deref(), Some("89049032"));

        switch_slot(&mock, 1, 2).await.unwrap();
        let iccid = read_iccid(&mock, 1).await.unwrap();
        assert_eq!(iccid, "8901260012345678901");
        verify_pin(&mock, SESSION_CARD_SLOT_1, 1, "1234").await.unwrap();
        power_down(&mock, 1).await.unwrap();
        power_up(&mock, 1).await.unwrap();
    }
}
