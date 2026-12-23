//! QMI User Identity Module (`UIM`, `0x0B`) client helpers.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::Serialize;

use super::{
    QmiClient, QmiError,
    codec::{TlvWriter, check_result_tlv, find_tlv, read_u8},
};

pub const UIM_READ_TRANSPARENT: u16 = 0x0020;
pub const UIM_VERIFY_PIN: u16 = 0x0026;
pub const UIM_GET_CARD_STATUS: u16 = 0x002F;
pub const UIM_POWER_DOWN: u16 = 0x0030;
pub const UIM_POWER_UP: u16 = 0x0031;
pub const UIM_SEND_APDU: u16 = 0x003B;
pub const UIM_CLOSE_LOGICAL_CHANNEL: u16 = 0x003F;
pub const UIM_OPEN_LOGICAL_CHANNEL: u16 = 0x0042;
pub const UIM_SWITCH_SLOT: u16 = 0x0046;
pub const UIM_GET_SLOTS_STATUS: u16 = 0x0047;

/// GSMA SGP.22 `ISD-R` Application Identifier (`A0000005591010FFFFFFFF8900000100`).
pub const GSMA_ISDR_AID: &[u8] = &[
    0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF,
    0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00,
];

static DROPPED_CHANNELS_CLOSED: AtomicU64 = AtomicU64::new(0);

/// Number of UIM logical channels closed via the `Drop` fallback path.
pub fn dropped_channels_closed_total() -> u64 {
    DROPPED_CHANNELS_CLOSED.load(Ordering::Relaxed)
}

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
    // Layout: [index_gw_pri, index_1x_pri, index_gw_sec, index_1x_sec: u16 LE each,
    //          num_slots:u8, slots...]. An index is slot << 8 | app, 0xFFFF when unset.
    if data.len() < 9 {
        return Err(QmiError::Malformed(format!(
            "UIM card_status TLV 0x10 too short ({} bytes)",
            data.len()
        )));
    }
    let (gw_app, gw_slot) = (data[0], data[1]);
    let num_slots = data[8];
    let mut pos = 9usize;
    let mut slots = Vec::new();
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
            // The slot's primary 3GPP application if the modem names one, else the first.
            if a_idx == 0 || (idx == gw_slot && a_idx == gw_app) {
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

/// `QmiUimPhysicalCardState`: not the numbering of `card_state_str`.
fn physical_card_state_str(v: u32) -> &'static str {
    match v {
        1 => "absent",
        2 => "present",
        _ => "unknown",
    }
}

fn slot_state_str(v: u32) -> &'static str {
    match v {
        0 => "inactive",
        1 => "active",
        _ => "unknown",
    }
}

/// Reads the counted lists of `QMI_UIM_GET_SLOTS_STATUS`; `None` once the data runs out.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Bytes with a one-byte length in front.
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }
}

/// Parse `QMI_UIM_GET_SLOTS_STATUS` (`0x0047`) response TLVs, each a counted list with one
/// entry per physical slot (layout as in libqmi, checked against a live RM551E-GL):
/// - `0x10`: `card_state: u32, slot_state: u32, logical_slot: u8, iccid: len8 + bytes`
/// - `0x11` (optional): `card_protocol: u32, applications: u8, atr: len8 + bytes, is_euicc: u8`
/// - `0x12` (optional): `eid: len8 + bytes`
pub fn parse_slots_status_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Result<Vec<PhysicalSlotStatus>, QmiError> {
    let raw = find_tlv(tlvs, 0x10)
        .ok_or_else(|| QmiError::Malformed("UIM get_slots_status missing TLV 0x10".into()))?;
    let mut f = Fields(raw);
    let count = f.u8().unwrap_or(0);
    let mut slots = Vec::with_capacity(usize::from(count.min(8)));
    for idx in 0..count {
        let entry = (|| Some((f.u32()?, f.u32()?, f.u8()?, f.bytes()?)))();
        let Some((card, state, logical, iccid)) = entry else {
            return Err(QmiError::Malformed("truncated UIM physical slot entry".into()));
        };
        let iccid = decode_bcd_iccid(iccid);
        slots.push(PhysicalSlotStatus {
            physical_slot: idx + 1,
            card_state: physical_card_state_str(card),
            slot_state: slot_state_str(state),
            // The modem names a logical slot for an unused slot too; it reaches another card.
            logical_slot: (state == 1 && logical > 0).then_some(logical),
            iccid: (!iccid.is_empty()).then_some(iccid),
            is_euicc: false,
            atr: None,
            eid: None,
        });
    }

    if let Some(raw) = find_tlv(tlvs, 0x11) {
        let mut f = Fields(raw);
        let n = usize::from(f.u8().unwrap_or(0));
        for slot in slots.iter_mut().take(n) {
            let entry = (|| Some((f.u32()?, f.u8()?, f.bytes()?, f.u8()?)))();
            let Some((_, _, atr, euicc)) = entry else { break };
            slot.atr = (!atr.is_empty()).then(|| hex::encode_upper(atr));
            slot.is_euicc = euicc != 0;
        }
    }

    if let Some(raw) = find_tlv(tlvs, 0x12) {
        let mut f = Fields(raw);
        let n = usize::from(f.u8().unwrap_or(0));
        for slot in slots.iter_mut().take(n) {
            let Some(eid) = f.bytes() else { break };
            if !eid.is_empty() {
                slot.eid = Some(hex::encode_upper(eid));
                slot.is_euicc = true;
            }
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
    w.push_u32(0x02, physical_slot);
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

/// Decoded response from `QMI_UIM_OPEN_LOGICAL_CHANNEL` (`0x0042`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenLogicalChannelResult {
    pub channel_id: u8,
    pub card_result: Option<[u8; 2]>,
    pub select_response: Vec<u8>,
}

impl OpenLogicalChannelResult {
    /// Returns `true` when `card_result` is absent or reports ISO 7816-4 success
    /// (`90 00` or `61 XX` more-data-available).
    pub fn is_ok_sw(&self) -> bool {
        matches!(self.card_result, None | Some([0x90, 0x00]) | Some([0x61, _]))
    }
}

fn validate_slot(slot: u8) -> Result<(), QmiError> {
    if slot == 1 || slot == 2 {
        Ok(())
    } else {
        Err(QmiError::Malformed(format!(
            "invalid UIM slot {slot} (expected 1 or 2)"
        )))
    }
}

/// Open an ISO 7816-4 logical channel on `slot` (`1` or `2`) selecting `aid`
/// via `QMI_UIM_OPEN_LOGICAL_CHANNEL` (`0x0042`).
pub async fn open_logical_channel(
    client: &dyn QmiClient,
    slot: u8,
    aid: &[u8],
) -> Result<OpenLogicalChannelResult, QmiError> {
    validate_slot(slot)?;
    let mut w = TlvWriter::new();
    w.push_u8(0x01, slot);
    if !aid.is_empty() {
        let aid_len = u8::try_from(aid.len())
            .map_err(|_| QmiError::Malformed("AID exceeds 255 bytes".into()))?;
        let mut buf = Vec::with_capacity(1 + aid.len());
        buf.push(aid_len);
        buf.extend_from_slice(aid);
        w.push_bytes(0x10, &buf)?;
    }

    let tlvs = client
        .rpc(UIM_OPEN_LOGICAL_CHANNEL, w.finish(), Duration::from_secs(10))
        .await?;
    check_result_tlv(&tlvs)?;

    let channel_id = read_u8(&tlvs, 0x10).ok_or_else(|| {
        QmiError::Malformed("UIM open_logical_channel missing TLV 0x10 (channel_id)".into())
    })?;
    let card_result = find_tlv(&tlvs, 0x11).and_then(|v| (v.len() >= 2).then_some([v[0], v[1]]));
    let select_response = match find_tlv(&tlvs, 0x12) {
        Some(raw) if !raw.is_empty() && raw[0] as usize == raw.len() - 1 => raw[1..].to_vec(),
        Some(raw) => raw.to_vec(),
        None => Vec::new(),
    };
    Ok(OpenLogicalChannelResult {
        channel_id,
        card_result,
        select_response,
    })
}

/// Close an ISO 7816-4 logical channel via `QMI_UIM_LOGICAL_CHANNEL` (`0x003F`).
pub async fn close_logical_channel(
    client: &dyn QmiClient,
    slot: u8,
    channel_id: u8,
) -> Result<(), QmiError> {
    validate_slot(slot)?;
    let mut w = TlvWriter::new();
    w.push_u8(0x01, slot);
    w.push_u8(0x11, channel_id);
    let tlvs = client
        .rpc(UIM_CLOSE_LOGICAL_CHANNEL, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)
}

/// Transmit a single ISO 7816-4 APDU over `channel_id` via `QMI_UIM_SEND_APDU` (`0x003B`).
///
/// Request TLVs:
/// - `0x01`: slot (`u8`)
/// - `0x02`: `[len: u16 LE, apdu...]`
/// - `0x10`: channel_id (`u8`)
///
/// Response TLV `0x10`: `[len: u16 LE, response_apdu...]`.
pub async fn send_apdu(
    client: &dyn QmiClient,
    slot: u8,
    channel_id: u8,
    apdu: &[u8],
) -> Result<Vec<u8>, QmiError> {
    validate_slot(slot)?;
    let apdu_len = u16::try_from(apdu.len())
        .map_err(|_| QmiError::Malformed("APDU exceeds u16 length".into()))?;
    let mut w = TlvWriter::new();
    w.push_u8(0x01, slot);
    let mut apdu_buf = Vec::with_capacity(2 + apdu.len());
    apdu_buf.extend_from_slice(&apdu_len.to_le_bytes());
    apdu_buf.extend_from_slice(apdu);
    w.push_bytes(0x02, &apdu_buf)?;
    w.push_u8(0x10, channel_id);

    let tlvs = client
        .rpc(UIM_SEND_APDU, w.finish(), Duration::from_secs(30))
        .await?;
    check_result_tlv(&tlvs)?;

    let raw = find_tlv(&tlvs, 0x10)
        .ok_or_else(|| QmiError::Malformed("UIM send_apdu missing TLV 0x10 (response)".into()))?;
    if raw.len() < 2 {
        return Err(QmiError::Malformed(
            "UIM send_apdu TLV 0x10 too short".into(),
        ));
    }
    let resp_len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    if raw.len() < 2 + resp_len {
        return Err(QmiError::Malformed(format!(
            "UIM send_apdu response truncated: declared {resp_len}, have {}",
            raw.len() - 2
        )));
    }
    Ok(raw[2..2 + resp_len].to_vec())
}

/// RAII guard for an open UICC logical channel.
///
/// Call [`LogicalChannelGuard::close`] on the normal completion path to await
/// the `QMI_UIM_CLOSE_LOGICAL_CHANNEL` response. If the guard is dropped without
/// calling `close()` (for example on `?` error return or task cancellation),
/// `Drop` spawns an asynchronous cleanup close on the active Tokio runtime so
/// scarce UICC logical channel slots never leak.
pub struct LogicalChannelGuard {
    client: Arc<dyn QmiClient>,
    slot: u8,
    channel_id: u8,
    card_result: Option<[u8; 2]>,
    select_response: Vec<u8>,
    closed: bool,
    op_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl LogicalChannelGuard {
    /// Open a logical channel without checking `card_result` SW1/SW2.
    /// Callers inspecting non-`9000` select status words should still close the
    /// guard if a channel was allocated.
    pub async fn open_raw(
        client: Arc<dyn QmiClient>,
        slot: u8,
        aid: &[u8],
    ) -> Result<Self, QmiError> {
        let res = open_logical_channel(client.as_ref(), slot, aid).await?;
        Ok(Self {
            client,
            slot,
            channel_id: res.channel_id,
            card_result: res.card_result,
            select_response: res.select_response,
            closed: false,
            op_guard: None,
        })
    }

    /// Attach an owned operation mutex guard so that if this channel guard is
    /// dropped without calling [`LogicalChannelGuard::close`] (e.g. abrupt
    /// future cancellation), the mutex remains strictly held across the spawned
    /// `QMI_UIM_CLOSE_LOGICAL_CHANNEL` cleanup task until it completes.
    pub fn with_op_guard(mut self, guard: tokio::sync::OwnedMutexGuard<()>) -> Self {
        self.op_guard = Some(guard);
        self
    }

    /// Open a logical channel and verify `card_result` reports success (`90 00` or `61 XX`).
    /// If the card rejects the AID select after opening a channel, the channel is closed
    /// immediately before returning `Err(QmiError::Protocol { code })`.
    pub async fn open(
        client: Arc<dyn QmiClient>,
        slot: u8,
        aid: &[u8],
    ) -> Result<Self, QmiError> {
        let guard = Self::open_raw(client, slot, aid).await?;
        if let Some([sw1, sw2]) = guard.card_result
            && !(sw1 == 0x90 && sw2 == 0x00)
            && sw1 != 0x61
        {
            let _ = guard.close().await;
            return Err(QmiError::Protocol {
                code: u16::from_be_bytes([sw1, sw2]),
            });
        }
        Ok(guard)
    }

    pub fn slot(&self) -> u8 {
        self.slot
    }

    pub fn channel_id(&self) -> u8 {
        self.channel_id
    }

    pub fn card_result(&self) -> Option<[u8; 2]> {
        self.card_result
    }

    pub fn select_response(&self) -> &[u8] {
        &self.select_response
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub(crate) fn client(&self) -> &dyn QmiClient {
        self.client.as_ref()
    }

    pub async fn send_apdu(&self, apdu: &[u8]) -> Result<Vec<u8>, QmiError> {
        if self.closed {
            return Err(QmiError::Malformed(
                "attempted to send APDU on closed logical channel".into(),
            ));
        }
        send_apdu(self.client.as_ref(), self.slot, self.channel_id, apdu).await
    }

    pub async fn close(mut self) -> Result<(), QmiError> {
        if self.closed {
            return Ok(());
        }
        let res = close_logical_channel(self.client.as_ref(), self.slot, self.channel_id).await;
        self.closed = true;
        drop(self.op_guard.take());
        res
    }
}

impl Drop for LogicalChannelGuard {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        DROPPED_CHANNELS_CLOSED.fetch_add(1, Ordering::Relaxed);
        let client = Arc::clone(&self.client);
        let slot = self.slot;
        let channel_id = self.channel_id;
        let op_guard = self.op_guard.take();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _op_guard = op_guard;
                let _ = close_logical_channel(client.as_ref(), slot, channel_id).await;
            });
        }
    }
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
        // Primary 3GPP app = slot 0 / app 0; no 3GPP2 or secondary apps.
        let mut raw = vec![0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 2];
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

    #[test]
    fn card_status_reports_the_primary_3gpp_app_and_rejects_short_data() {
        // Primary 3GPP app = slot 0 / app 1: the ISIM listed first is not the answer.
        let mut raw = vec![0x01, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 1];
        raw.extend_from_slice(&[1, 0, 0, 0, 0, 2]);
        raw.extend_from_slice(&[5, 1, 0, 0, 0, 0, 0, 0, 3, 3, 10, 3, 3, 10]);
        raw.extend_from_slice(&[2, 7, 0, 0, 0, 0, 0, 0, 3, 3, 10, 3, 3, 10]);
        let st = parse_card_status_tlv(&raw).unwrap();
        assert_eq!((st.slots[0].app_type, st.slots[0].app_state), ("usim", "ready"));
        assert!(parse_card_status_tlv(&raw[..8]).is_err());
        assert!(parse_card_status_tlv(&raw[..raw.len() - 1]).is_err());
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
                    raw.extend_from_slice(&[2, 0, 0, 0, 1, 0, 0, 0, 1, 10]);
                    raw.extend_from_slice(&bcd);
                    raw.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
                    w.push_bytes(0x10, &raw).unwrap();
                    // Slot 1: a USIM with its ATR. Slot 2: no ATR while it is not powered.
                    w.push_bytes(0x11, &[2, 2, 0, 0, 0, 1, 2, 0x3B, 0x9F, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
                    // EID for slot 2 (marks slot 2 as eUICC)
                    w.push_bytes(0x12, &[2, 0, 4, 0x89, 0x04, 0x90, 0x32]).unwrap();
                }
                UIM_SWITCH_SLOT => {
                    let parsed = parse_tlvs(req)?;
                    assert_eq!(find_tlv(&parsed, 0x01), Some(&[1u8][..]));
                    assert_eq!(find_tlv(&parsed, 0x02), Some(&2u32.to_le_bytes()[..]));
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
        assert_eq!((slots[0].card_state, slots[1].card_state), ("present", "present"));
        assert_eq!((slots[1].slot_state, slots[1].logical_slot), ("inactive", None));

        switch_slot(&mock, 1, 2).await.unwrap();
        let iccid = read_iccid(&mock, 1).await.unwrap();
        assert_eq!(iccid, "8901260012345678901");
        verify_pin(&mock, SESSION_CARD_SLOT_1, 1, "1234").await.unwrap();
        power_down(&mock, 1).await.unwrap();
        power_up(&mock, 1).await.unwrap();
    }

    /// Shape of the reply of both gateways on 2026-12-23 (one SIM, second slot empty), with
    /// the ICCID and ATR replaced. Read with one-byte fields it said: only slot 2 has a card.
    #[test]
    fn slot_status_of_a_live_modem_with_one_sim() {
        let mut slots = vec![2u8, 2, 0, 0, 0, 1, 0, 0, 0, 1, 10];
        slots.extend_from_slice(&[0x98, 0x10, 0x62, 0x00, 0x21, 0x43, 0x65, 0x87, 0x09, 0xF1]);
        slots.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        let mut info = vec![2u8, 2, 0, 0, 0, 0, 22];
        info.extend_from_slice(&[0x3B; 22]);
        info.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!((slots.len(), info.len()), (31, 37));
        let tlvs = vec![(0x12, vec![2, 0, 0]), (0x11, info), (0x10, slots.clone())];
        let got = parse_slots_status_tlvs(&tlvs).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].card_state, got[0].slot_state, got[0].logical_slot), ("present", "active", Some(1)));
        assert_eq!(got[0].iccid.as_deref(), Some("8901260012345678901"));
        assert_eq!((got[1].card_state, got[1].slot_state, got[1].logical_slot), ("absent", "inactive", None));
        assert!(!got[0].is_euicc && !got[1].is_euicc && got[1].eid.is_none());

        slots.truncate(25);
        assert!(parse_slots_status_tlvs(&[(0x10, slots)]).is_err());
        // Optional lists that end early leave the rest unknown instead of failing.
        let short = vec![(0x10, vec![1, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0]), (0x11, vec![1, 2, 0]), (0x12, vec![1])];
        assert!(!parse_slots_status_tlvs(&short).unwrap()[0].is_euicc);
    }

    #[tokio::test]
    async fn logical_channel_open_send_apdu_and_explicit_close() {
        let mock = Arc::new(MockQmiClient::new(|msg_id, req| {
            let parsed = parse_tlvs(req)?;
            let mut w = TlvWriter::new();
            match msg_id {
                UIM_OPEN_LOGICAL_CHANNEL => {
                    assert_eq!(find_tlv(&parsed, 0x01), Some(&[1u8][..]));
                    let aid_tlv = find_tlv(&parsed, 0x10).expect("AID TLV 0x10");
                    assert_eq!(aid_tlv[0] as usize, GSMA_ISDR_AID.len());
                    assert_eq!(&aid_tlv[1..], GSMA_ISDR_AID);
                    w.push_u8(0x10, 2); // channel_id = 2
                    w.push_bytes(0x11, &[0x90, 0x00]).unwrap();
                    w.push_bytes(0x12, &[4, 0x6F, 0x02, 0x84, 0x00]).unwrap();
                }
                UIM_SEND_APDU => {
                    assert_eq!(find_tlv(&parsed, 0x01), Some(&[1u8][..]));
                    assert_eq!(find_tlv(&parsed, 0x10), Some(&[2u8][..]));
                    let apdu_tlv = find_tlv(&parsed, 0x02).expect("APDU TLV 0x02");
                    let apdu_len = u16::from_le_bytes([apdu_tlv[0], apdu_tlv[1]]) as usize;
                    assert_eq!(&apdu_tlv[2..2 + apdu_len], &[0x82, 0xE2, 0x91, 0x00, 0x03, 0xBF, 0x3E, 0x00]);
                    let resp = [0xBF, 0x3E, 0x02, 0x5A, 0x00, 0x90, 0x00];
                    let mut rbuf = Vec::new();
                    rbuf.extend_from_slice(&(resp.len() as u16).to_le_bytes());
                    rbuf.extend_from_slice(&resp);
                    w.push_bytes(0x10, &rbuf).unwrap();
                }
                UIM_CLOSE_LOGICAL_CHANNEL => {
                    assert_eq!(find_tlv(&parsed, 0x01), Some(&[1u8][..]));
                    assert_eq!(find_tlv(&parsed, 0x11), Some(&[2u8][..]));
                }
                other => return Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        }));

        let guard = LogicalChannelGuard::open(mock.clone(), 1, GSMA_ISDR_AID)
            .await
            .unwrap();
        assert_eq!(guard.slot(), 1);
        assert_eq!(guard.channel_id(), 2);
        assert_eq!(guard.card_result(), Some([0x90, 0x00]));
        assert_eq!(guard.select_response(), &[0x6F, 0x02, 0x84, 0x00]);

        let resp = guard
            .send_apdu(&[0x82, 0xE2, 0x91, 0x00, 0x03, 0xBF, 0x3E, 0x00])
            .await
            .unwrap();
        assert_eq!(resp, vec![0xBF, 0x3E, 0x02, 0x5A, 0x00, 0x90, 0x00]);
        guard.close().await.unwrap();

        let calls = mock.calls.lock().unwrap();
        let ids: Vec<u16> = calls.iter().map(|(id, _)| *id).collect();
        assert_eq!(
            ids,
            vec![UIM_OPEN_LOGICAL_CHANNEL, UIM_SEND_APDU, UIM_CLOSE_LOGICAL_CHANNEL]
        );
    }

    #[tokio::test]
    async fn logical_channel_guard_drop_closes_leaked_channel() {
        let closed_tx = Arc::new(tokio::sync::Notify::new());
        let closed_rx = Arc::clone(&closed_tx);
        let mock = Arc::new(MockQmiClient::new(move |msg_id, req| {
            let parsed = parse_tlvs(req)?;
            let mut w = TlvWriter::new();
            match msg_id {
                UIM_OPEN_LOGICAL_CHANNEL => {
                    w.push_u8(0x10, 3);
                    w.push_bytes(0x11, &[0x90, 0x00]).unwrap();
                }
                UIM_CLOSE_LOGICAL_CHANNEL => {
                    assert_eq!(find_tlv(&parsed, 0x01), Some(&[2u8][..]));
                    assert_eq!(find_tlv(&parsed, 0x11), Some(&[3u8][..]));
                    closed_tx.notify_one();
                }
                other => return Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        }));

        let before = dropped_channels_closed_total();
        {
            let guard = LogicalChannelGuard::open(mock.clone(), 2, GSMA_ISDR_AID)
                .await
                .unwrap();
            assert_eq!(guard.channel_id(), 3);
            // Drop without calling close().await
        }
        tokio::time::timeout(Duration::from_secs(2), closed_rx.notified())
            .await
            .expect("Drop fallback must invoke UIM_CLOSE_LOGICAL_CHANNEL");
        assert!(dropped_channels_closed_total() > before);
    }

    #[tokio::test]
    async fn open_logical_channel_closes_on_failed_select_sw() {
        let mock = Arc::new(MockQmiClient::new(|msg_id, _| {
            let mut w = TlvWriter::new();
            match msg_id {
                UIM_OPEN_LOGICAL_CHANNEL => {
                    w.push_u8(0x10, 1);
                    w.push_bytes(0x11, &[0x6A, 0x82]).unwrap();
                }
                UIM_CLOSE_LOGICAL_CHANNEL => {}
                other => return Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        }));

        let err = LogicalChannelGuard::open(mock.clone(), 1, GSMA_ISDR_AID)
            .await
            .err()
            .expect("6A82 must fail");
        assert_eq!(err, QmiError::Protocol { code: 0x6A82 });
        let ids: Vec<u16> = mock.calls.lock().unwrap().iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, vec![UIM_OPEN_LOGICAL_CHANNEL, UIM_CLOSE_LOGICAL_CHANNEL]);
    }

    #[tokio::test]
    async fn logical_channel_guard_drop_holds_op_guard_until_close_completes() {
        let op_mutex = Arc::new(tokio::sync::Mutex::new(()));
        let mutex_for_mock = Arc::clone(&op_mutex);
        let close_saw_locked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let close_saw_locked_mock = Arc::clone(&close_saw_locked);
        let closed_tx = Arc::new(tokio::sync::Notify::new());
        let closed_rx = Arc::clone(&closed_tx);

        let mock = Arc::new(MockQmiClient::new(move |msg_id, _| {
            let mut w = TlvWriter::new();
            match msg_id {
                UIM_OPEN_LOGICAL_CHANNEL => {
                    w.push_u8(0x10, 4);
                    w.push_bytes(0x11, &[0x90, 0x00]).unwrap();
                }
                UIM_CLOSE_LOGICAL_CHANNEL => {
                    // Must still be locked while UIM_CLOSE_LOGICAL_CHANNEL executes!
                    close_saw_locked_mock
                        .store(mutex_for_mock.try_lock().is_err(), Ordering::SeqCst);
                    closed_tx.notify_one();
                }
                other => return Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        }));

        {
            let op_guard = Arc::clone(&op_mutex).lock_owned().await;
            let guard = LogicalChannelGuard::open(mock.clone(), 1, GSMA_ISDR_AID)
                .await
                .unwrap()
                .with_op_guard(op_guard);
            assert_eq!(guard.channel_id(), 4);
            // Drop abruptly without close().await
        }
        // Immediately after drop, mutex must remain held until the background close finishes
        tokio::time::timeout(Duration::from_secs(2), closed_rx.notified())
            .await
            .expect("Drop fallback must invoke UIM_CLOSE_LOGICAL_CHANNEL");
        assert!(
            close_saw_locked.load(Ordering::SeqCst),
            "op_guard mutex must remain held across UIM_CLOSE_LOGICAL_CHANNEL"
        );
        // Once the spawned task finishes, the next caller can acquire the mutex cleanly
        let _next_guard = tokio::time::timeout(
            Duration::from_secs(2),
            Arc::clone(&op_mutex).lock_owned(),
        )
        .await
        .expect("op_guard mutex must be released after UIM_CLOSE_LOGICAL_CHANNEL finishes");
    }
}
