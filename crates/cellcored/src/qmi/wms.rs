//! Native `QMI_WMS` (`0x05`) event-driven SMS client & hub over `AF_QIPCRTR`.
//!
//! Prefers zero-AT binary `QMI_WMS` (`WMS_SET_EVENT_REPORT`, `WMS_LIST_MESSAGES`,
//! `WMS_RAW_READ`, `WMS_RAW_SEND`, `WMS_DELETE`) whenever QRTR `SVC_WMS` is
//! available, falling back strictly to `crate::sms::at_*` (`/dev/smd11`) when
//! QRTR WMS is unavailable. Handles SIM-less devices gracefully (empty inbox,
//! never HTTP 500).

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock, mpsc};

use super::{
    QmiClient, QmiError, QmiIndication, SVC_WMS,
    codec::{TlvWriter, check_result_tlv, find_tlv},
    qrtr::{QrtrServiceClient, shared_bus},
};
use crate::{
    auth::now_secs,
    http::HttpCtx,
    sms::{
        DecodedSegment, SmsMessage, STORAGE_NV, STORAGE_UIM, TRANSPORT_AT_FALLBACK,
        TRANSPORT_QMI_WMS, at_delete_sms, at_list_inbox, at_send_sms, decode_tpdu_bytes,
        encode_submit_pdus, reassemble_segments,
    },
    state::AppState,
};

pub const WMS_SET_EVENT_REPORT: u16 = 0x0001;
pub const WMS_EVENT_REPORT_IND: u16 = 0x0001;
pub const WMS_RAW_SEND: u16 = 0x0020;
pub const WMS_RAW_READ: u16 = 0x0022;
pub const WMS_DELETE: u16 = 0x0024;
pub const WMS_LIST_MESSAGES: u16 = 0x0031;
/// `QMI_WMS_SEND_ACK` (`0x0037` per upstream `libqmi/data/qmi-service-wms.json`).
pub const WMS_SEND_ACK: u16 = 0x0037;

/// `QMI_WMS_ACK_INDICATOR_SEND_ACK` (`0x00`): modem expects a `WMS_SEND_ACK` for transfer-route MT SMS.
pub const WMS_ACK_INDICATOR_SEND: u8 = 0x00;
/// `QMI_WMS_MESSAGE_PROTOCOL_WCDMA` (`0x01`): 3GPP GSM/WCDMA/LTE/NR message protocol.
pub const WMS_PROTOCOL_3GPP: u8 = 0x01;
/// 3GPP GSM/WCDMA/LTE/NR point-to-point raw format.
pub const WMS_FORMAT_3GPP: u8 = 0x06;
/// 3GPP GW message mode (`0x01`).
pub const WMS_MODE_GW: u8 = 0x01;

const QMI_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DIRECT_SEGMENTS: usize = 64;
const MAX_READ_PER_STORAGE: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WmsStorage {
    Uim = 0x00,
    Nv = 0x01,
}

impl WmsStorage {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uim => STORAGE_UIM,
            Self::Nv => STORAGE_NV,
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::Uim),
            0x01 => Some(Self::Nv),
            _ => None,
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "uim" | "sim" | "sm" => Some(Self::Uim),
            "nv" | "me" => Some(Self::Nv),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmsListEntry {
    pub memory_index: u32,
    pub message_tag: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmsRawMessage {
    pub message_tag: u8,
    pub format: u8,
    pub raw_data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WmsEventReport {
    /// TLV `0x10`: MT message stored in UIM/NV memory.
    StoredMtMessage {
        storage: WmsStorage,
        memory_index: u32,
    },
    /// TLV `0x11`: Transfer-route MT message delivered directly in the indication.
    TransferRouteMtMessage {
        ack_indicator: u8,
        transaction_id: u32,
        format: u8,
        raw_data: Vec<u8>,
    },
}

// ───────────────────────────── TLV Codecs ─────────────────────────────

/// Encode `WMS_SET_EVENT_REPORT` (`0x0001`) request TLVs.
pub fn encode_set_event_report(new_mt_indicator: bool) -> Vec<u8> {
    let mut w = TlvWriter::new();
    w.push_u8(0x10, u8::from(new_mt_indicator));
    w.finish()
}

/// Encode `WMS_LIST_MESSAGES` (`0x0031`) request TLVs.
pub fn encode_list_messages(storage: WmsStorage, tag: Option<u8>) -> Vec<u8> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, storage.as_u8());
    if let Some(t) = tag {
        w.push_u8(0x10, t);
    }
    w.push_u8(0x11, WMS_MODE_GW);
    w.finish()
}

/// Decode `WMS_LIST_MESSAGES` (`0x0031`) response TLV `0x01`.
/// Layout: `[count: u32 LE] repeat { [memory_index: u32 LE, message_tag: u8] }`.
pub fn parse_list_messages_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Vec<WmsListEntry> {
    let Some(raw) = find_tlv(tlvs, 0x01) else {
        return Vec::new();
    };
    if raw.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let mut out = Vec::with_capacity(count.min(MAX_READ_PER_STORAGE));
    let mut pos = 4usize;
    for _ in 0..count {
        if pos + 5 > raw.len() {
            break;
        }
        let memory_index = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        let message_tag = raw[pos + 4];
        out.push(WmsListEntry {
            memory_index,
            message_tag,
        });
        pos += 5;
    }
    out
}

/// Encode `WMS_RAW_READ` (`0x0022`) request TLVs.
pub fn encode_raw_read(storage: WmsStorage, memory_index: u32) -> Result<Vec<u8>, QmiError> {
    let mut id = [0u8; 5];
    id[0] = storage.as_u8();
    id[1..5].copy_from_slice(&memory_index.to_le_bytes());
    let mut w = TlvWriter::new();
    w.push_bytes(0x01, &id)?;
    w.push_u8(0x10, WMS_MODE_GW);
    Ok(w.finish())
}

/// Decode `WMS_RAW_READ` (`0x0022`) response TLV `0x01`.
/// Layout: `[message_tag: u8, format: u8, raw_data_len: u16 LE, raw_data: [u8; len]]`.
pub fn parse_raw_read_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Result<WmsRawMessage, QmiError> {
    let raw = find_tlv(tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("WMS_RAW_READ missing TLV 0x01".into()))?;
    if raw.len() < 4 {
        return Err(QmiError::Malformed("WMS_RAW_READ TLV 0x01 too short".into()));
    }
    let message_tag = raw[0];
    let format = raw[1];
    let len = u16::from_le_bytes([raw[2], raw[3]]) as usize;
    if 4 + len > raw.len() {
        return Err(QmiError::Malformed(format!(
            "WMS_RAW_READ truncated raw_data: declared {len}, have {}",
            raw.len() - 4
        )));
    }
    Ok(WmsRawMessage {
        message_tag,
        format,
        raw_data: raw[4..4 + len].to_vec(),
    })
}

/// Encode `WMS_RAW_SEND` (`0x0020`) request TLVs for a 3GPP (`0x06`) SMS-SUBMIT PDU.
/// TLV `0x01`: `[format: u8 (0x06), raw_data_len: u16 LE, raw_data: [u8; len]]`.
pub fn encode_raw_send(raw_pdu: &[u8]) -> Result<Vec<u8>, QmiError> {
    let len = u16::try_from(raw_pdu.len())
        .map_err(|_| QmiError::Malformed("WMS_RAW_SEND PDU exceeds u16 length".into()))?;
    let mut payload = Vec::with_capacity(3 + raw_pdu.len());
    payload.push(WMS_FORMAT_3GPP);
    payload.extend_from_slice(&len.to_le_bytes());
    payload.extend_from_slice(raw_pdu);
    let mut w = TlvWriter::new();
    w.push_bytes(0x01, &payload)?;
    Ok(w.finish())
}

/// Encode `WMS_DELETE` (`0x0024`) request TLVs for a single storage index.
pub fn encode_delete(storage: WmsStorage, memory_index: u32) -> Vec<u8> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, storage.as_u8());
    w.push_u32(0x10, memory_index);
    w.push_u8(0x12, WMS_MODE_GW);
    w.finish()
}

/// Encode `WMS_SEND_ACK` (`0x0037`, libqmi `qmi-service-wms.json`) request TLV `0x01` (6 bytes):
/// `[transaction_id: u32 LE, message_protocol: u8, success: u8]`.
pub fn encode_send_ack(transaction_id: u32, protocol: u8, success: bool) -> Vec<u8> {
    let mut payload = [0u8; 6];
    payload[0..4].copy_from_slice(&transaction_id.to_le_bytes());
    payload[4] = protocol;
    payload[5] = u8::from(success);
    let mut w = TlvWriter::new();
    let _ = w.push_bytes(0x01, &payload);
    w.finish()
}

/// Decode `WMS_EVENT_REPORT_IND` (`0x0001`) TLVs (`0x10` stored MT or `0x11` transfer-route MT).
pub fn parse_event_report_ind(tlvs: &[(u8, Vec<u8>)]) -> Option<WmsEventReport> {
    if let Some(mt) = find_tlv(tlvs, 0x10)
        && mt.len() >= 5
        && let Some(storage) = WmsStorage::from_u8(mt[0])
    {
        let memory_index = u32::from_le_bytes([mt[1], mt[2], mt[3], mt[4]]);
        return Some(WmsEventReport::StoredMtMessage {
            storage,
            memory_index,
        });
    }
    if let Some(tr) = find_tlv(tlvs, 0x11)
        && tr.len() >= 8
    {
        let ack_indicator = tr[0];
        let transaction_id = u32::from_le_bytes([tr[1], tr[2], tr[3], tr[4]]);
        let format = tr[5];
        let len = u16::from_le_bytes([tr[6], tr[7]]) as usize;
        if 8 + len <= tr.len() {
            return Some(WmsEventReport::TransferRouteMtMessage {
                ack_indicator,
                transaction_id,
                format,
                raw_data: tr[8..8 + len].to_vec(),
            });
        }
    }
    None
}

// ───────────────────────────── QMI RPCs ─────────────────────────────

pub async fn set_event_report(client: &dyn QmiClient, enable_mt: bool) -> Result<(), QmiError> {
    let tlvs = client
        .rpc(
            WMS_SET_EVENT_REPORT,
            encode_set_event_report(enable_mt),
            QMI_TIMEOUT,
        )
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn list_messages(
    client: &dyn QmiClient,
    storage: WmsStorage,
    tag: Option<u8>,
) -> Result<Vec<WmsListEntry>, QmiError> {
    let tlvs = client
        .rpc(
            WMS_LIST_MESSAGES,
            encode_list_messages(storage, tag),
            QMI_TIMEOUT,
        )
        .await?;
    match check_result_tlv(&tlvs) {
        Ok(()) => Ok(parse_list_messages_tlvs(&tlvs)),
        // On SIM-less modems or empty/uninitialized stores, QMI returns
        // a protocol error; treat gracefully as an empty store rather than a transport failure.
        Err(QmiError::Protocol { .. }) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

pub async fn raw_read(
    client: &dyn QmiClient,
    storage: WmsStorage,
    memory_index: u32,
) -> Result<WmsRawMessage, QmiError> {
    let req = encode_raw_read(storage, memory_index)?;
    let tlvs = client.rpc(WMS_RAW_READ, req, QMI_TIMEOUT).await?;
    check_result_tlv(&tlvs)?;
    parse_raw_read_tlvs(&tlvs)
}

pub async fn raw_send(client: &dyn QmiClient, raw_pdu: &[u8]) -> Result<Option<u16>, QmiError> {
    let req = encode_raw_send(raw_pdu)?;
    let tlvs = client
        .rpc(WMS_RAW_SEND, req, Duration::from_secs(20))
        .await?;
    check_result_tlv(&tlvs)?;
    let msg_id = find_tlv(&tlvs, 0x01)
        .and_then(|v| (v.len() >= 2).then(|| u16::from_le_bytes([v[0], v[1]])));
    Ok(msg_id)
}

pub async fn delete_message(
    client: &dyn QmiClient,
    storage: WmsStorage,
    memory_index: u32,
) -> Result<(), QmiError> {
    let tlvs = client
        .rpc(
            WMS_DELETE,
            encode_delete(storage, memory_index),
            QMI_TIMEOUT,
        )
        .await?;
    check_result_tlv(&tlvs)
}

/// Acknowledge a transfer-route MT SMS (`WMS_SEND_ACK`, `0x0037`) so the carrier
/// SMSC marks the message delivered and does not redeliver duplicates.
pub async fn send_ack(
    client: &dyn QmiClient,
    transaction_id: u32,
    success: bool,
) -> Result<(), QmiError> {
    let tlvs = client
        .rpc(
            WMS_SEND_ACK,
            encode_send_ack(transaction_id, WMS_PROTOCOL_3GPP, success),
            QMI_TIMEOUT,
        )
        .await?;
    check_result_tlv(&tlvs)
}

/// Read and reassemble all messages across UIM and NV storages over a `QmiClient`.
pub async fn read_all_messages_from_client(
    client: &dyn QmiClient,
) -> Result<(Vec<SmsMessage>, HashMap<i32, WmsStorage>), QmiError> {
    let mut segments: Vec<DecodedSegment> = Vec::new();
    let mut index_storage: HashMap<i32, WmsStorage> = HashMap::new();

    for storage in [WmsStorage::Nv, WmsStorage::Uim] {
        let entries = list_messages(client, storage, None).await?;
        for entry in entries.into_iter().take(MAX_READ_PER_STORAGE) {
            let Ok(idx_i32) = i32::try_from(entry.memory_index) else {
                continue;
            };
            match raw_read(client, storage, entry.memory_index).await {
                Ok(raw_msg) if raw_msg.format == WMS_FORMAT_3GPP => {
                    if let Some(seg) = decode_tpdu_bytes(
                        idx_i32,
                        &raw_msg.raw_data,
                        storage.as_str(),
                        TRANSPORT_QMI_WMS,
                    ) {
                        index_storage.insert(idx_i32, storage);
                        segments.push(seg);
                    }
                }
                Ok(_) | Err(QmiError::Protocol { .. }) | Err(QmiError::Malformed(_)) => {}
                Err(e) => return Err(e),
            }
        }
    }

    Ok((reassemble_segments(segments), index_storage))
}

// ───────────────────────────── Shared WmsHub ─────────────────────────────

struct ActiveWmsClient {
    ssr_epoch: u64,
    client: Arc<QrtrServiceClient>,
    ind_task: tokio::task::JoinHandle<()>,
}

pub struct WmsHub {
    active: Mutex<Option<ActiveWmsClient>>,
    dirty: AtomicBool,
    cached_messages: RwLock<Vec<SmsMessage>>,
    index_storage: RwLock<HashMap<i32, WmsStorage>>,
    direct_segments: RwLock<VecDeque<DecodedSegment>>,
}

static WMS_HUB: OnceLock<WmsHub> = OnceLock::new();

pub fn hub() -> &'static WmsHub {
    WMS_HUB.get_or_init(|| WmsHub {
        active: Mutex::new(None),
        dirty: AtomicBool::new(true),
        cached_messages: RwLock::new(Vec::new()),
        index_storage: RwLock::new(HashMap::new()),
        direct_segments: RwLock::new(VecDeque::new()),
    })
}

fn wms_service_available() -> bool {
    shared_bus()
        .ok()
        .is_some_and(|b| b.endpoint_for(SVC_WMS).is_some())
}

impl WmsHub {
    async fn ensure_client(&self) -> Result<Arc<QrtrServiceClient>, QmiError> {
        let bus = shared_bus()?;
        let ssr_epoch = bus.snapshot().ssr_count;
        let mut g = self.active.lock().await;
        if let Some(a) = g.as_ref()
            && a.ssr_epoch == ssr_epoch
            && a.client.is_alive()
            && !a.ind_task.is_finished()
        {
            return Ok(Arc::clone(&a.client));
        }
        if let Some(stale) = g.take() {
            stale.ind_task.abort();
        }

        let (ind_tx, ind_rx) = mpsc::channel(32);
        let client = bus
            .open_service(SVC_WMS, "WMS", ind_tx, Duration::from_secs(2))
            .await?;
        let _ = set_event_report(client.as_ref(), true).await;
        self.dirty.store(true, Ordering::Release);

        let ind_client: Arc<dyn QmiClient> = Arc::clone(&client) as Arc<dyn QmiClient>;
        let ind_task = tokio::spawn(run_wms_ind_loop(ind_rx, ind_client));
        let ret = Arc::clone(&client);
        *g = Some(ActiveWmsClient {
            ssr_epoch,
            client,
            ind_task,
        });
        Ok(ret)
    }

    async fn invalidate_client(&self) {
        if let Some(stale) = self.active.lock().await.take() {
            stale.ind_task.abort();
        }
        self.dirty.store(true, Ordering::Release);
    }

    async fn refresh_if_dirty(&self, client: &dyn QmiClient) -> Result<Vec<SmsMessage>, QmiError> {
        if !self.dirty.load(Ordering::Acquire) {
            return Ok(self.cached_messages.read().await.clone());
        }
        let (mut msgs, idx_map) = read_all_messages_from_client(client).await?;
        let direct: Vec<DecodedSegment> = self.direct_segments.read().await.iter().cloned().collect();
        if !direct.is_empty() {
            msgs.extend(reassemble_segments(direct));
            msgs.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        }
        *self.cached_messages.write().await = msgs.clone();
        *self.index_storage.write().await = idx_map;
        self.dirty.store(false, Ordering::Release);
        Ok(msgs)
    }
}

/// Messages handed over directly are in no modem storage: they get a number below zero, so each
/// can still be deleted.
static NEXT_DIRECT_INDEX: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Drop directly delivered messages; returns the numbers that were there.
async fn delete_direct(segments: &RwLock<VecDeque<DecodedSegment>>, indices: &[i32]) -> Vec<i32> {
    let mut gone = Vec::new();
    segments.write().await.retain(|s| {
        let hit = s.index < 0 && indices.contains(&s.index);
        if hit {
            gone.push(s.index);
        }
        !hit
    });
    gone
}

async fn run_wms_ind_loop(mut ind_rx: mpsc::Receiver<QmiIndication>, client: Arc<dyn QmiClient>) {
    let h = hub();
    while let Some(ind) = ind_rx.recv().await {
        if ind.msg_id != WMS_EVENT_REPORT_IND {
            continue;
        }
        match parse_event_report_ind(&ind.tlvs) {
            Some(WmsEventReport::StoredMtMessage { .. }) => {
                h.dirty.store(true, Ordering::Release);
            }
            Some(WmsEventReport::TransferRouteMtMessage {
                ack_indicator,
                transaction_id,
                format: WMS_FORMAT_3GPP,
                raw_data,
            }) => {
                let index = NEXT_DIRECT_INDEX.fetch_sub(1, Ordering::Relaxed);
                if let Some(seg) = decode_tpdu_bytes(index, &raw_data, STORAGE_NV, TRANSPORT_QMI_WMS) {
                    let mut q = h.direct_segments.write().await;
                    if q.len() >= MAX_DIRECT_SEGMENTS {
                        q.pop_front();
                    }
                    q.push_back(seg);
                    h.dirty.store(true, Ordering::Release);
                }
                if ack_indicator == WMS_ACK_INDICATOR_SEND {
                    let ack_client = Arc::clone(&client);
                    tokio::spawn(async move {
                        let _ = send_ack(ack_client.as_ref(), transaction_id, true).await;
                    });
                }
            }
            _ => {}
        }
    }
}

// ───────────────────────────── High-Level QMI-First / AT-Fallback API ─────────────────────────────

/// List SMS messages: prefers zero-AT `QMI_WMS` (`0x05`) whenever QRTR `SVC_WMS` is
/// registered; falls back strictly to `/dev/smd11` `AT+CMGL` when unavailable.
/// Always returns cleanly (empty list on SIM-less devices, never HTTP 500).
pub async fn list_inbox(app: &AppState) -> (Vec<SmsMessage>, &'static str) {
    if wms_service_available() {
        let h = hub();
        if let Ok(client) = h.ensure_client().await {
            match h.refresh_if_dirty(client.as_ref()).await {
                Ok(msgs) => return (msgs, TRANSPORT_QMI_WMS),
                Err(QmiError::Io(_) | QmiError::Timeout | QmiError::Ssr) => {
                    h.invalidate_client().await;
                }
                Err(_) => return (Vec::new(), TRANSPORT_QMI_WMS),
            }
        }
    }
    (at_list_inbox(app).await, TRANSPORT_AT_FALLBACK)
}

/// The inbox for a background look. `None`: it could not be read. The modem announces new messages,
/// but an announcement can get lost, so the list is read again after two minutes in any case.
pub async fn poll_inbox(app: &AppState) -> Option<Vec<SmsMessage>> {
    const READ_AGAIN_MS: u64 = 120_000;
    static READ_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if !wms_service_available() {
        return crate::sms::at_poll_inbox(app, crate::smd::Priority::Background).await;
    }
    let h = hub();
    let client = h.ensure_client().await.ok()?;
    let now = crate::state::mono_ms();
    if now.saturating_sub(READ_AT.load(Ordering::Acquire)) >= READ_AGAIN_MS {
        h.dirty.store(true, Ordering::Release);
        READ_AT.store(now, Ordering::Release);
    }
    match h.refresh_if_dirty(client.as_ref()).await {
        Ok(msgs) => Some(msgs),
        Err(e) => {
            if matches!(e, QmiError::Io(_) | QmiError::Timeout | QmiError::Ssr) {
                h.invalidate_client().await;
            }
            None
        }
    }
}

/// Send an SMS (single or multipart GSM-7 / UCS-2): prefers `QMI_WMS_RAW_SEND`,
/// falling back to `AT+CMGS` strictly when QRTR `SVC_WMS` is unavailable.
pub async fn send_sms(
    app: &AppState,
    phone: &str,
    message: &str,
) -> Result<(usize, &'static str), String> {
    let ref_byte = (now_secs() & 0xFF) as u8;
    let pdus = encode_submit_pdus(phone, message, ref_byte)?;

    if wms_service_available() {
        let h = hub();
        if let Ok(client) = h.ensure_client().await {
            for pdu in &pdus {
                match raw_send(client.as_ref(), &pdu.raw_bytes).await {
                    Ok(_) => {}
                    Err(e @ (QmiError::Io(_) | QmiError::Timeout | QmiError::Ssr)) => {
                        h.invalidate_client().await;
                        return Err(format!("QMI WMS send error: {e}"));
                    }
                    Err(e) => return Err(format!("QMI WMS send error: {e}")),
                }
            }
            return Ok((pdus.len(), TRANSPORT_QMI_WMS));
        }
    }

    let count = at_send_sms(app, &pdus).await?;
    Ok((count, TRANSPORT_AT_FALLBACK))
}

/// Delete SMS storage indices: prefers `QMI_WMS_DELETE`, falling back to `AT+CMGD`
/// strictly when QRTR `SVC_WMS` is unavailable.
pub async fn delete_sms(
    app: &AppState,
    indices: &[i32],
    storage_hint: Option<&str>,
) -> (&'static str, Vec<i32>) {
    if wms_service_available() {
        let h = hub();
        if let Ok(client) = h.ensure_client().await {
            let explicit_storage = storage_hint.and_then(WmsStorage::from_name);
            let idx_map = h.index_storage.read().await.clone();
            let mut deleted = delete_direct(&h.direct_segments, indices).await;
            for &idx in indices {
                let Ok(idx_u32) = u32::try_from(idx) else {
                    continue;
                };
                let candidates: Vec<WmsStorage> = if let Some(st) = explicit_storage {
                    vec![st]
                } else if let Some(&st) = idx_map.get(&idx) {
                    vec![st]
                } else {
                    vec![WmsStorage::Nv, WmsStorage::Uim]
                };
                for st in candidates {
                    if delete_message(client.as_ref(), st, idx_u32).await.is_ok() {
                        deleted.push(idx);
                        break;
                    }
                }
            }
            h.dirty.store(true, Ordering::Release);
            return (TRANSPORT_QMI_WMS, deleted);
        }
    }
    let deleted = at_delete_sms(app, indices).await;
    (TRANSPORT_AT_FALLBACK, deleted)
}

#[derive(Deserialize)]
pub struct SendSmsReq {
    pub phone: String,
    pub message: String,
}

#[derive(Deserialize)]
pub struct DeleteSmsReq {
    pub indices: Vec<i32>,
    #[serde(default)]
    pub storage: Option<String>,
}

pub async fn get_sms_inbox(State(ctx): State<HttpCtx>) -> Response {
    let (msgs, transport) = list_inbox(&ctx.app).await;
    Json(serde_json::json!({
        "messages": msgs,
        "transport": transport,
    }))
    .into_response()
}

pub async fn post_sms_send(State(ctx): State<HttpCtx>, Json(body): Json<SendSmsReq>) -> Response {
    match send_sms(&ctx.app, &body.phone, &body.message).await {
        Ok((segments, transport)) => Json(serde_json::json!({
            "status": "success",
            "segments": segments,
            "transport": transport,
        }))
        .into_response(),
        Err(e) => {
            let code = if e.contains("Invalid phone") || e.contains("cannot be empty") || e.contains("exceeds maximum") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::BAD_GATEWAY
            };
            (code, Json(serde_json::json!({ "status": "error", "error": e }))).into_response()
        }
    }
}

pub async fn delete_sms_handler(State(ctx): State<HttpCtx>, Json(body): Json<DeleteSmsReq>) -> Response {
    let (transport, deleted) = delete_sms(&ctx.app, &body.indices, body.storage.as_deref()).await;
    Json(serde_json::json!({
        "status": "success",
        "deleted": deleted,
        "transport": transport,
    }))
    .into_response()
}

pub fn routes() -> Router<HttpCtx> {
    Router::new().route(
        "/api/v1/sms",
        get(get_sms_inbox)
            .post(post_sms_send)
            .delete(delete_sms_handler),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::{
        codec::{make_result_err_tlv, make_result_ok_tlv, parse_tlvs, read_u8, read_u32_le},
        test_support::MockQmiClient,
    };

    fn make_deliver_pdu_bytes(sender_digits: &str, text: &str, concat: Option<(u8, u8, u8)>) -> Vec<u8> {
        let mut pdu = vec![0x00]; // SMSC len 0
        pdu.push(if concat.is_some() { 0x44 } else { 0x04 }); // SMS-DELIVER
        pdu.push(sender_digits.len() as u8);
        pdu.push(0x91); // international
        let digits: Vec<u8> = sender_digits.bytes().map(|b| b - b'0').collect();
        for pair in digits.chunks(2) {
            let lo = pair[0];
            let hi = if pair.len() == 2 { pair[1] } else { 0x0F };
            pdu.push((hi << 4) | lo);
        }
        pdu.push(0x00); // PID
        pdu.push(0x08); // UCS-2
        pdu.extend_from_slice(&[0x62, 0x11, 0x81, 0x21, 0x12, 0x24, 0x00]); // 2026-11-18T12:21:42+00:00
        let mut ud = Vec::new();
        if let Some((r, total, part)) = concat {
            ud.extend_from_slice(&[0x05, 0x00, 0x03, r, total, part]);
        }
        for u in text.encode_utf16() {
            ud.extend_from_slice(&u.to_be_bytes());
        }
        pdu.push(ud.len() as u8);
        pdu.extend_from_slice(&ud);
        pdu
    }

    #[tokio::test]
    async fn a_directly_delivered_message_can_be_deleted_by_its_own_number() {
        let seg = |index| DecodedSegment {
            index,
            sender: "+1".into(),
            timestamp: String::new(),
            text: String::new(),
            concat: None,
            raw_pdu: String::new(),
            storage: String::new(),
            transport: String::new(),
        };
        let q = RwLock::new(VecDeque::from([seg(-1), seg(-2), seg(-3)]));
        assert_eq!(delete_direct(&q, &[-2, 7, -9]).await, [-2]);
        let left: Vec<i32> = q.read().await.iter().map(|s| s.index).collect();
        assert_eq!(left, [-1, -3]);
    }

    #[tokio::test]
    async fn mock_qmi_wms_full_roundtrip_and_simless_uim_graceful() {
        let pdu_part1 = make_deliver_pdu_bytes("15551234567", "Part one ", Some((0x5A, 2, 1)));
        let pdu_part2 = make_deliver_pdu_bytes("15551234567", "Part two!", Some((0x5A, 2, 2)));
        let p1 = pdu_part1.clone();
        let p2 = pdu_part2.clone();

        let mock = MockQmiClient::new(move |msg_id, req_bytes| {
            let req = parse_tlvs(req_bytes)?;
            let mut w = TlvWriter::new();
            match msg_id {
                WMS_SET_EVENT_REPORT => {
                    assert_eq!(read_u8(&req, 0x10), Some(1));
                }
                WMS_LIST_MESSAGES => {
                    let storage = read_u8(&req, 0x01).unwrap();
                    if storage == WmsStorage::Uim.as_u8() {
                        // Simulate SIM-less modem protocol error on UIM
                        return parse_tlvs(&make_result_err_tlv(0x000E));
                    }
                    // NV has 2 multipart segments at indices 4 and 5
                    let mut list = Vec::new();
                    list.extend_from_slice(&2u32.to_le_bytes());
                    list.extend_from_slice(&4u32.to_le_bytes());
                    list.push(0x01); // MT_NOT_READ
                    list.extend_from_slice(&5u32.to_le_bytes());
                    list.push(0x01);
                    w.push_bytes(0x01, &list)?;
                }
                WMS_RAW_READ => {
                    let id = find_tlv(&req, 0x01).unwrap();
                    assert_eq!(id[0], WmsStorage::Nv.as_u8());
                    let idx = u32::from_le_bytes([id[1], id[2], id[3], id[4]]);
                    let body = if idx == 4 { &p1 } else { &p2 };
                    let mut raw = vec![0x01, WMS_FORMAT_3GPP];
                    raw.extend_from_slice(&(body.len() as u16).to_le_bytes());
                    raw.extend_from_slice(body);
                    w.push_bytes(0x01, &raw)?;
                }
                WMS_RAW_SEND => {
                    let raw = find_tlv(&req, 0x01).unwrap();
                    assert_eq!(raw[0], WMS_FORMAT_3GPP);
                    let len = u16::from_le_bytes([raw[1], raw[2]]) as usize;
                    assert_eq!(raw.len(), 3 + len);
                    w.push_u16(0x01, 42);
                }
                WMS_DELETE => {
                    assert_eq!(read_u8(&req, 0x01), Some(WmsStorage::Nv.as_u8()));
                    assert_eq!(read_u32_le(&req, 0x10), Some(4));
                }
                other => return Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        set_event_report(&mock, true).await.unwrap();
        let (msgs, idx_map) = read_all_messages_from_client(&mock).await.unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].sender, "+15551234567");
        assert_eq!(msgs[0].text, "Part one Part two!");
        assert_eq!(msgs[0].timestamp, "2026-11-18T12:21:42+00:00");
        assert_eq!(msgs[0].indices, vec![4, 5]);
        assert_eq!(msgs[0].storage.as_deref(), Some(STORAGE_NV));
        assert_eq!(msgs[0].transport.as_deref(), Some(TRANSPORT_QMI_WMS));
        assert!(msgs[0].multipart.as_ref().unwrap().complete);
        assert_eq!(idx_map.get(&4), Some(&WmsStorage::Nv));
        assert_eq!(idx_map.get(&5), Some(&WmsStorage::Nv));

        let submit = encode_submit_pdus("+15559990000", "Ping over QMI_WMS", 1).unwrap();
        let sent_id = raw_send(&mock, &submit[0].raw_bytes).await.unwrap();
        assert_eq!(sent_id, Some(42));

        delete_message(&mock, WmsStorage::Nv, 4).await.unwrap();
    }

    #[test]
    fn parses_wms_event_report_ind_stored_and_transfer_route() {
        // Stored MT message (TLV 0x10)
        let mut w1 = TlvWriter::new();
        let mut mt = vec![WmsStorage::Uim.as_u8()];
        mt.extend_from_slice(&7u32.to_le_bytes());
        w1.push_bytes(0x10, &mt).unwrap();
        let ev1 = parse_event_report_ind(&parse_tlvs(&w1.finish()).unwrap());
        assert_eq!(
            ev1,
            Some(WmsEventReport::StoredMtMessage {
                storage: WmsStorage::Uim,
                memory_index: 7,
            })
        );

        // Transfer-route MT message (TLV 0x11)
        let pdu = make_deliver_pdu_bytes("15550001111", "Direct push!", None);
        let mut tr = vec![0x00]; // ack_ind
        tr.extend_from_slice(&0x1020_3040u32.to_le_bytes());
        tr.push(WMS_FORMAT_3GPP);
        tr.extend_from_slice(&(pdu.len() as u16).to_le_bytes());
        tr.extend_from_slice(&pdu);
        let mut w2 = TlvWriter::new();
        w2.push_bytes(0x11, &tr).unwrap();
        let ev2 = parse_event_report_ind(&parse_tlvs(&w2.finish()).unwrap());
        match ev2 {
            Some(WmsEventReport::TransferRouteMtMessage {
                transaction_id,
                format,
                raw_data,
                ..
            }) => {
                assert_eq!(transaction_id, 0x1020_3040);
                assert_eq!(format, WMS_FORMAT_3GPP);
                let dec = decode_tpdu_bytes(-1, &raw_data, STORAGE_NV, TRANSPORT_QMI_WMS).unwrap();
                assert_eq!(dec.text, "Direct push!");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn encodes_and_dispatches_wms_send_ack_0x0037() {
        assert_eq!(WMS_SEND_ACK, 0x0037);
        assert_eq!(WMS_ACK_INDICATOR_SEND, 0x00);
        assert_eq!(WMS_PROTOCOL_3GPP, 0x01);

        let encoded = encode_send_ack(0x1020_3040, WMS_PROTOCOL_3GPP, true);
        assert_eq!(
            encoded,
            vec![0x01, 0x06, 0x00, 0x40, 0x30, 0x20, 0x10, 0x01, 0x01]
        );
        let encoded_fail = encode_send_ack(0x0000_0007, WMS_PROTOCOL_3GPP, false);
        assert_eq!(
            encoded_fail,
            vec![0x01, 0x06, 0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00]
        );

        let acked = Arc::new(tokio::sync::Notify::new());
        let acked_tx = Arc::clone(&acked);
        let mock = Arc::new(MockQmiClient::new(move |msg_id, req_bytes| {
            assert_eq!(msg_id, WMS_SEND_ACK);
            let req = parse_tlvs(req_bytes)?;
            let tlv = find_tlv(&req, 0x01).expect("TLV 0x01");
            assert_eq!(tlv, &[0x40, 0x30, 0x20, 0x10, WMS_PROTOCOL_3GPP, 1]);
            acked_tx.notify_one();
            parse_tlvs(&make_result_ok_tlv())
        }));

        send_ack(mock.as_ref(), 0x1020_3040, true).await.unwrap();

        // Verify indication loop asynchronously sends WMS_SEND_ACK when ack_indicator == 0x00
        let (tx, rx) = mpsc::channel(4);
        let loop_handle = tokio::spawn(run_wms_ind_loop(rx, Arc::clone(&mock) as Arc<dyn QmiClient>));
        let pdu = make_deliver_pdu_bytes("15550001111", "Ack test", None);
        let mut tr = vec![WMS_ACK_INDICATOR_SEND];
        tr.extend_from_slice(&0x1020_3040u32.to_le_bytes());
        tr.push(WMS_FORMAT_3GPP);
        tr.extend_from_slice(&(pdu.len() as u16).to_le_bytes());
        tr.extend_from_slice(&pdu);
        let mut w = TlvWriter::new();
        w.push_bytes(0x11, &tr).unwrap();
        tx.send(QmiIndication {
            service: SVC_WMS,
            tag: "WMS",
            client_port: 1,
            msg_id: WMS_EVENT_REPORT_IND,
            tlvs: parse_tlvs(&w.finish()).unwrap(),
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), acked.notified())
            .await
            .expect("transfer-route MT indication must trigger WMS_SEND_ACK");
        drop(tx);
        let _ = loop_handle.await;
    }
}
