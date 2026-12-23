//! Native `QMI_VOICE` (`0x09`) interactive USSD engine over `AF_QIPCRTR`.
//!
//! Supports originating USSD (`VOICE_ORIG_USSD = 0x003A`), interactive menu
//! replies (`VOICE_ANSWER_USSD = 0x003B`), cancellation (`VOICE_CANCEL_USSD = 0x003C`),
//! and unsolicited network responses (`VOICE_USSD_IND = 0x003E`) with a strict
//! 60-second active-session timeout guard.

use std::{
    collections::VecDeque,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, RwLock, mpsc};

use super::{
    QmiClient, QmiError, QmiIndication,
    codec::{TlvWriter, check_result_tlv, find_tlv, read_u8},
    qrtr::{QrtrServiceClient, shared_bus},
};
use crate::{auth::now_secs, http::HttpCtx};

pub const SVC_VOICE: u32 = 0x09;

pub const VOICE_ORIG_USSD: u16 = 0x003A;
pub const VOICE_ANSWER_USSD: u16 = 0x003B;
pub const VOICE_CANCEL_USSD: u16 = 0x003C;
pub const VOICE_USSD_RELEASE_IND: u16 = 0x003D;
pub const VOICE_USSD_IND: u16 = 0x003E;

pub const USSD_DCS_ASCII: u8 = 0x01;
pub const USSD_DCS_8BIT: u8 = 0x02;
pub const USSD_DCS_UCS2: u8 = 0x03;

/// Strict active interactive USSD session timeout (seconds).
pub const USSD_SESSION_TIMEOUT_SECS: u64 = 60;

const STILL_WAITING: &str = "The network has not answered the last code yet. Wait for it, or cancel it first";

const QMI_RPC_TIMEOUT: Duration = Duration::from_secs(12);
const IND_WAIT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_HISTORY_ENTRIES: usize = 24;
const MAX_ASCII_USSD_BYTES: usize = 182;
const MAX_UCS2_USSD_BYTES: usize = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UssdSessionState {
    #[default]
    Idle,
    /// Sent; the network has not answered yet.
    Waiting,
    /// The network shows a menu and waits for a choice.
    AwaitingReply,
    Completed,
    TimedOut,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UssdNotificationType {
    NoFurtherAction,
    FurtherActionRequired,
    TerminatedByNetwork,
    OtherClientResponded,
    OperationNotSupported,
    NetworkTimeout,
    Unknown(u8),
}

impl UssdNotificationType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::NoFurtherAction,
            2 => Self::FurtherActionRequired,
            3 => Self::TerminatedByNetwork,
            4 => Self::OtherClientResponded,
            5 => Self::OperationNotSupported,
            6 => Self::NetworkTimeout,
            other => Self::Unknown(other),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoFurtherAction => "no_further_action",
            Self::FurtherActionRequired => "further_action_required",
            Self::TerminatedByNetwork => "terminated_by_network",
            Self::OtherClientResponded => "other_client_responded",
            Self::OperationNotSupported => "operation_not_supported",
            Self::NetworkTimeout => "network_timeout",
            Self::Unknown(_) => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UssdIndication {
    pub notification_type: UssdNotificationType,
    pub dcs: Option<u8>,
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UssdHistoryEntry {
    pub direction: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification_type: Option<String>,
    pub timestamp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UssdStatusResponse {
    pub status: String,
    pub supported: bool,
    pub service_available: bool,
    pub state: UssdSessionState,
    pub awaiting_reply: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_response: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<u64>,
    pub updated_at: u64,
    pub history: Vec<UssdHistoryEntry>,
}

// ───────────────────────────── USSD Encoding & TLV Codecs ─────────────────────────────

pub fn validate_ussd_input(raw: &str) -> Result<String, String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("USSD input must not contain control characters".into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("USSD code or reply cannot be empty".into());
    }
    Ok(trimmed.to_string())
}

/// Encode a USSD string into `(dcs, raw_bytes)` for QMI_VOICE TLV `0x01` (`uss_info`).
/// Uses `USSD_DCS_ASCII` (`0x01`) for printable ASCII/GSM-7 strings, and
/// `USSD_DCS_UCS2` (`0x03`, UTF-16BE) when non-ASCII characters are present.
pub fn encode_ussd_payload(text: &str) -> Result<(u8, Vec<u8>), String> {
    let clean = validate_ussd_input(text)?;
    if clean.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        if clean.len() > MAX_ASCII_USSD_BYTES {
            return Err(format!(
                "USSD input exceeds maximum {MAX_ASCII_USSD_BYTES} ASCII characters"
            ));
        }
        return Ok((USSD_DCS_ASCII, clean.into_bytes()));
    }
    let bytes: Vec<u8> = clean
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect();
    if bytes.len() > MAX_UCS2_USSD_BYTES {
        return Err(format!(
            "USSD UCS-2 input exceeds maximum {} characters",
            MAX_UCS2_USSD_BYTES / 2
        ));
    }
    Ok((USSD_DCS_UCS2, bytes))
}

/// Decode `uss_data` bytes according to QMI_VOICE `uss_dcs` (`0x01`=ASCII/GSM-7,
/// `0x02`=8-bit UTF-8, `0x03`=UCS-2 UTF-16BE).
pub fn decode_ussd_payload(dcs: u8, bytes: &[u8]) -> String {
    match dcs {
        USSD_DCS_UCS2 => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
                .trim_end_matches('\0')
                .to_string()
        }
        USSD_DCS_ASCII | USSD_DCS_8BIT => String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string(),
        _ => String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string(),
    }
}

/// Encode TLV `0x01` (`uss_info`: `[dcs: u8, len: u8, data: [u8; len]]`) for
/// `VOICE_ORIG_USSD` (`0x003A`) and `VOICE_ANSWER_USSD` (`0x003B`).
pub fn encode_uss_info_tlvs(text: &str) -> Result<Vec<u8>, String> {
    let (dcs, bytes) = encode_ussd_payload(text)?;
    let len = u8::try_from(bytes.len()).map_err(|_| "USSD payload exceeds 255 bytes".to_string())?;
    let mut raw = Vec::with_capacity(2 + bytes.len());
    raw.push(dcs);
    raw.push(len);
    raw.extend_from_slice(&bytes);
    let mut w = TlvWriter::new();
    w.push_bytes(0x01, &raw).map_err(|e| e.to_string())?;
    Ok(w.finish())
}

fn parse_uss_data_tlv(raw: &[u8]) -> Option<(u8, String)> {
    if raw.len() < 2 {
        return None;
    }
    let dcs = raw[0];
    let len = (raw[1] as usize).min(raw.len() - 2);
    let text = decode_ussd_payload(dcs, &raw[2..2 + len]);
    Some((dcs, text))
}

/// Parse `VOICE_USSD_IND` (`0x003E`) TLVs:
/// * TLV `0x01`: `notification_type: u8` (`1..=6`)
/// * TLV `0x10`: `uss_data: [dcs: u8, len: u8, bytes]`
pub fn parse_ussd_ind(tlvs: &[(u8, Vec<u8>)]) -> Result<UssdIndication, QmiError> {
    let notif_raw = read_u8(tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("VOICE_USSD_IND missing TLV 0x01".into()))?;
    let notification_type = UssdNotificationType::from_u8(notif_raw);
    let (dcs, text) = match find_tlv(tlvs, 0x10).and_then(parse_uss_data_tlv) {
        Some((d, t)) => (Some(d), Some(t)),
        None => (None, None),
    };
    Ok(UssdIndication {
        notification_type,
        dcs,
        text,
    })
}

// ───────────────────────────── QMI RPCs ─────────────────────────────

/// Send `VOICE_ORIG_USSD` (`0x003A`). Returns optional synchronous `uss_data`
/// if the network replied directly in response TLV `0x12`.
pub async fn rpc_orig_ussd(client: &dyn QmiClient, code: &str) -> Result<Option<String>, String> {
    let payload = encode_uss_info_tlvs(code)?;
    let tlvs = client
        .rpc(VOICE_ORIG_USSD, payload, QMI_RPC_TIMEOUT)
        .await
        .map_err(|e| e.to_string())?;
    check_result_tlv(&tlvs).map_err(|e| e.to_string())?;
    Ok(find_tlv(&tlvs, 0x12)
        .and_then(parse_uss_data_tlv)
        .map(|(_, t)| t))
}

/// Send `VOICE_ANSWER_USSD` (`0x003B`) to reply to an active interactive USSD session.
pub async fn rpc_answer_ussd(client: &dyn QmiClient, reply: &str) -> Result<(), String> {
    let payload = encode_uss_info_tlvs(reply)?;
    let tlvs = client
        .rpc(VOICE_ANSWER_USSD, payload, QMI_RPC_TIMEOUT)
        .await
        .map_err(|e| e.to_string())?;
    check_result_tlv(&tlvs).map_err(|e| e.to_string())
}

/// Send `VOICE_CANCEL_USSD` (`0x003C`).
pub async fn rpc_cancel_ussd(client: &dyn QmiClient) -> Result<(), String> {
    let tlvs = client
        .rpc(VOICE_CANCEL_USSD, Vec::new(), Duration::from_secs(5))
        .await
        .map_err(|e| e.to_string())?;
    check_result_tlv(&tlvs).map_err(|e| e.to_string())
}

// ───────────────────────────── Session State Machine ─────────────────────────────

#[derive(Debug)]
struct UssdSession {
    state: UssdSessionState,
    last_response: Option<String>,
    notification_type: Option<String>,
    last_activity: Option<Instant>,
    updated_at: u64,
    history: VecDeque<UssdHistoryEntry>,
}

impl Default for UssdSession {
    fn default() -> Self {
        Self {
            state: UssdSessionState::Idle,
            last_response: None,
            notification_type: None,
            last_activity: None,
            updated_at: 0,
            history: VecDeque::new(),
        }
    }
}

impl UssdSession {
    fn push_history(&mut self, direction: &str, text: String, notification_type: Option<String>, ts: u64) {
        if self.history.len() >= MAX_HISTORY_ENTRIES {
            self.history.pop_front();
        }
        self.history.push_back(UssdHistoryEntry {
            direction: direction.into(),
            text,
            notification_type,
            timestamp: ts,
        });
    }

    fn is_open(&self) -> bool {
        matches!(self.state, UssdSessionState::Waiting | UssdSessionState::AwaitingReply)
    }

    /// Enforce strict 60-second active-session timeout guard.
    fn expire_if_stale(&mut self, now_mono: Instant, now_wall: u64) -> bool {
        if self.is_open()
            && let Some(last) = self.last_activity
            && now_mono.saturating_duration_since(last) >= Duration::from_secs(USSD_SESSION_TIMEOUT_SECS)
        {
            self.state = UssdSessionState::TimedOut;
            self.notification_type = Some("session_timeout".into());
            self.last_activity = None;
            self.updated_at = now_wall;
            self.push_history(
                "system",
                "USSD session timed out after 60s".into(),
                Some("session_timeout".into()),
                now_wall,
            );
            return true;
        }
        false
    }

    fn expires_in_secs(&self, now_mono: Instant) -> Option<u64> {
        if !self.is_open() {
            return None;
        }
        let elapsed = self
            .last_activity
            .map(|t| now_mono.saturating_duration_since(t).as_secs())
            .unwrap_or(USSD_SESSION_TIMEOUT_SECS);
        Some(USSD_SESSION_TIMEOUT_SECS.saturating_sub(elapsed))
    }

    fn record_outgoing(&mut self, code: &str, now_mono: Instant, now_wall: u64) {
        self.state = UssdSessionState::Waiting;
        self.last_activity = Some(now_mono);
        self.updated_at = now_wall;
        self.push_history("outbound", code.to_string(), None, now_wall);
    }

    fn apply_indication(&mut self, ind: UssdIndication, now_mono: Instant, now_wall: u64) {
        let notif_label = ind.notification_type.as_str().to_string();
        self.notification_type = Some(notif_label.clone());
        if let Some(ref txt) = ind.text {
            self.last_response = Some(txt.clone());
            self.push_history("inbound", txt.clone(), Some(notif_label), now_wall);
        }
        self.updated_at = now_wall;
        match ind.notification_type {
            UssdNotificationType::FurtherActionRequired => {
                self.state = UssdSessionState::AwaitingReply;
                self.last_activity = Some(now_mono);
            }
            UssdNotificationType::NetworkTimeout => {
                self.state = UssdSessionState::TimedOut;
                self.last_activity = None;
            }
            UssdNotificationType::NoFurtherAction
            | UssdNotificationType::TerminatedByNetwork
            | UssdNotificationType::OtherClientResponded
            | UssdNotificationType::OperationNotSupported
            | UssdNotificationType::Unknown(_) => {
                self.state = UssdSessionState::Completed;
                self.last_activity = None;
            }
        }
    }

    fn apply_release(&mut self, now_wall: u64) {
        if self.is_open() {
            self.state = UssdSessionState::Completed;
            self.last_activity = None;
            self.updated_at = now_wall;
        }
    }

    fn reset_cancelled_to_idle(&mut self, now_wall: u64) {
        self.state = UssdSessionState::Idle;
        self.last_activity = None;
        self.notification_type = Some("cancelled".into());
        self.updated_at = now_wall;
        self.push_history("system", "USSD session cancelled".into(), Some("cancelled".into()), now_wall);
    }

    fn snapshot_response(&mut self, service_available: bool, now_mono: Instant, now_wall: u64) -> UssdStatusResponse {
        self.expire_if_stale(now_mono, now_wall);
        let expires_in_secs = self.expires_in_secs(now_mono);
        UssdStatusResponse {
            status: "ok".into(),
            supported: true,
            service_available,
            state: self.state,
            awaiting_reply: self.state == UssdSessionState::AwaitingReply,
            last_response: self.last_response.clone(),
            notification_type: self.notification_type.clone(),
            expires_in_secs,
            updated_at: self.updated_at,
            history: self.history.iter().cloned().collect(),
        }
    }
}

// ───────────────────────────── Shared UssdHub ─────────────────────────────

struct ActiveVoiceClient {
    ssr_epoch: u64,
    client: Arc<QrtrServiceClient>,
    ind_task: tokio::task::JoinHandle<()>,
}

pub struct UssdHub {
    active: Mutex<Option<ActiveVoiceClient>>,
    session: RwLock<UssdSession>,
    ind_notify: Arc<Notify>,
}

static USSD_HUB: OnceLock<UssdHub> = OnceLock::new();

pub fn hub() -> &'static UssdHub {
    USSD_HUB.get_or_init(|| UssdHub {
        active: Mutex::new(None),
        session: RwLock::new(UssdSession::default()),
        ind_notify: Arc::new(Notify::new()),
    })
}

fn voice_service_available() -> bool {
    shared_bus()
        .ok()
        .is_some_and(|b| b.endpoint_for(SVC_VOICE).is_some())
}

impl UssdHub {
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

        let (ind_tx, ind_rx) = mpsc::channel(16);
        let client = bus
            .open_service(SVC_VOICE, "VOICE", ind_tx, Duration::from_secs(2))
            .await?;
        let ind_task = tokio::spawn(run_voice_ind_loop(ind_rx));
        let ret = Arc::clone(&client);
        *g = Some(ActiveVoiceClient {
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
    }
}

async fn run_voice_ind_loop(mut ind_rx: mpsc::Receiver<QmiIndication>) {
    let h = hub();
    while let Some(ind) = ind_rx.recv().await {
        let now_mono = Instant::now();
        let now_wall = now_secs();
        match ind.msg_id {
            VOICE_USSD_IND => {
                if let Ok(parsed) = parse_ussd_ind(&ind.tlvs) {
                    h.session
                        .write()
                        .await
                        .apply_indication(parsed, now_mono, now_wall);
                    h.ind_notify.notify_waiters();
                }
            }
            VOICE_USSD_RELEASE_IND => {
                h.session.write().await.apply_release(now_wall);
                h.ind_notify.notify_waiters();
            }
            _ => {}
        }
    }
}

// ───────────────────────────── CLI & HTTP API ─────────────────────────────

pub async fn ussd_status() -> UssdStatusResponse {
    let avail = voice_service_available();
    hub()
        .session
        .write()
        .await
        .snapshot_response(avail, Instant::now(), now_secs())
}

pub async fn ussd_send(code: &str) -> Result<UssdStatusResponse, String> {
    let clean = validate_ussd_input(code)?;
    let h = hub();
    let client = h.ensure_client().await.map_err(|e| e.to_string())?;

    let notified = h.ind_notify.notified();
    tokio::pin!(notified);

    {
        let mut s = h.session.write().await;
        s.expire_if_stale(Instant::now(), now_secs());
        if s.state == UssdSessionState::Waiting {
            return Err(STILL_WAITING.into());
        }
        s.record_outgoing(&clean, Instant::now(), now_secs());
    }

    let sync_reply = match rpc_orig_ussd(client.as_ref(), &clean).await {
        Ok(r) => r,
        Err(e) => {
            h.invalidate_client().await;
            let mut s = h.session.write().await;
            s.state = UssdSessionState::Idle;
            s.last_activity = None;
            return Err(e);
        }
    };

    if let Some(text) = sync_reply {
        h.session.write().await.apply_indication(
            UssdIndication {
                notification_type: UssdNotificationType::NoFurtherAction,
                dcs: Some(USSD_DCS_ASCII),
                text: Some(text),
            },
            Instant::now(),
            now_secs(),
        );
    } else {
        let _ = tokio::time::timeout(IND_WAIT_TIMEOUT, &mut notified).await;
    }

    Ok(ussd_status().await)
}

pub async fn ussd_reply(code: &str) -> Result<UssdStatusResponse, String> {
    let clean = validate_ussd_input(code)?;
    let h = hub();
    {
        let mut s = h.session.write().await;
        s.expire_if_stale(Instant::now(), now_secs());
        if s.state != UssdSessionState::AwaitingReply {
            return Err("No active interactive USSD session awaiting a reply".into());
        }
    }
    let client = h.ensure_client().await.map_err(|e| e.to_string())?;

    let notified = h.ind_notify.notified();
    tokio::pin!(notified);

    h.session
        .write()
        .await
        .record_outgoing(&clean, Instant::now(), now_secs());

    if let Err(e) = rpc_answer_ussd(client.as_ref(), &clean).await {
        h.invalidate_client().await;
        return Err(e);
    }

    let _ = tokio::time::timeout(IND_WAIT_TIMEOUT, &mut notified).await;
    Ok(ussd_status().await)
}

pub async fn ussd_cancel() -> Result<UssdStatusResponse, String> {
    let h = hub();
    if voice_service_available()
        && let Ok(client) = h.ensure_client().await
        && rpc_cancel_ussd(client.as_ref()).await.is_err()
    {
        h.invalidate_client().await;
    }
    h.session
        .write()
        .await
        .reset_cancelled_to_idle(now_secs());
    Ok(ussd_status().await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostUssdReq {
    #[serde(default)]
    pub action: Option<String>,
    pub code: String,
}

pub async fn get_ussd(State(_ctx): State<HttpCtx>) -> Response {
    Json(ussd_status().await).into_response()
}

pub async fn post_ussd(State(ctx): State<HttpCtx>, Json(req): Json<PostUssdReq>) -> Response {
    let action = req.action.as_deref().map(str::trim).unwrap_or("");
    let (effective_action, res) = match action {
        "send" => ("send", ussd_send(&req.code).await),
        "reply" => ("reply", ussd_reply(&req.code).await),
        "" => {
            let awaiting = {
                let mut s = hub().session.write().await;
                s.expire_if_stale(Instant::now(), now_secs());
                s.state == UssdSessionState::AwaitingReply
            };
            if awaiting {
                ("reply", ussd_reply(&req.code).await)
            } else {
                ("send", ussd_send(&req.code).await)
            }
        }
        other => (
            "invalid",
            Err(format!(
                "Unsupported USSD action {other:?}; expected \"send\" or \"reply\""
            )),
        ),
    };

    match res {
        Ok(resp) => {
            let code_len = req.code.trim().chars().count();
            ctx.app.audit.event(
                "cellular",
                "ussd.send",
                format!(
                    "USSD {effective_action} ({code_len} chars, state={:?})",
                    resp.state
                ),
            );
            Json(resp).into_response()
        }
        Err(e) => {
            let code = if e.contains("cannot be empty")
                || e.contains("control characters")
                || e.contains("exceeds maximum")
                || e.contains("Unsupported USSD action")
            {
                StatusCode::BAD_REQUEST
            } else if e.contains("No active interactive USSD session") || e == STILL_WAITING {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_GATEWAY
            };
            (code, Json(serde_json::json!({ "status": "error", "error": e }))).into_response()
        }
    }
}

pub async fn delete_ussd(State(ctx): State<HttpCtx>) -> Response {
    match ussd_cancel().await {
        Ok(resp) => {
            ctx.app.audit.event("cellular", "ussd.cancel", "USSD session cancelled");
            Json(resp).into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "status": "error", "error": e })),
        )
            .into_response(),
    }
}

pub fn routes() -> Router<HttpCtx> {
    Router::new().route(
        "/api/v1/cellular/ussd",
        get(get_ussd).post(post_ussd).delete(delete_ussd),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::{
        codec::{make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
    };

    #[test]
    fn encodes_and_decodes_ascii_and_ucs2_ussd_payloads() {
        let (dcs_a, bytes_a) = encode_ussd_payload("*#06#").unwrap();
        assert_eq!(dcs_a, USSD_DCS_ASCII);
        assert_eq!(bytes_a, b"*#06#");
        assert_eq!(decode_ussd_payload(dcs_a, &bytes_a), "*#06#");

        let (dcs_u, bytes_u) = encode_ussd_payload("Saldo: 10€").unwrap();
        assert_eq!(dcs_u, USSD_DCS_UCS2);
        assert_eq!(decode_ussd_payload(dcs_u, &bytes_u), "Saldo: 10€");

        // 8-bit UTF-8 decode
        assert_eq!(decode_ussd_payload(USSD_DCS_8BIT, b"Balance OK\0"), "Balance OK");

        // Reject empty and control characters
        assert!(encode_ussd_payload("   ").is_err());
        assert!(encode_ussd_payload("*123#\r\n").is_err());
    }

    #[test]
    fn parses_voice_ussd_ind_for_all_notification_types() {
        let build_ind = |notif: u8, dcs: u8, text_bytes: &[u8]| -> Vec<(u8, Vec<u8>)> {
            let mut w = TlvWriter::new();
            w.push_u8(0x01, notif);
            let mut data = vec![dcs, text_bytes.len() as u8];
            data.extend_from_slice(text_bytes);
            w.push_bytes(0x10, &data).unwrap();
            parse_tlvs(&w.finish()).unwrap()
        };

        let ind2 = parse_ussd_ind(&build_ind(2, USSD_DCS_ASCII, b"1. Balance\n2. Data")).unwrap();
        assert_eq!(ind2.notification_type, UssdNotificationType::FurtherActionRequired);
        assert_eq!(ind2.text.as_deref(), Some("1. Balance\n2. Data"));

        let ucs2_bytes: Vec<u8> = "Crédit: 5€".encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
        let ind1 = parse_ussd_ind(&build_ind(1, USSD_DCS_UCS2, &ucs2_bytes)).unwrap();
        assert_eq!(ind1.notification_type, UssdNotificationType::NoFurtherAction);
        assert_eq!(ind1.text.as_deref(), Some("Crédit: 5€"));

        assert_eq!(UssdNotificationType::from_u8(3), UssdNotificationType::TerminatedByNetwork);
        assert_eq!(UssdNotificationType::from_u8(4), UssdNotificationType::OtherClientResponded);
        assert_eq!(UssdNotificationType::from_u8(5), UssdNotificationType::OperationNotSupported);
        assert_eq!(UssdNotificationType::from_u8(6), UssdNotificationType::NetworkTimeout);
    }

    #[tokio::test]
    async fn mock_qmi_voice_orig_answer_cancel_roundtrip() {
        let mock = MockQmiClient::new(|msg_id, req_bytes| {
            let req = parse_tlvs(req_bytes)?;
            let mut w = TlvWriter::new();
            match msg_id {
                VOICE_ORIG_USSD => {
                    let info = find_tlv(&req, 0x01).unwrap();
                    assert_eq!(info[0], USSD_DCS_ASCII);
                    assert_eq!(&info[2..2 + info[1] as usize], b"*#100#");
                    let mut reply = vec![USSD_DCS_ASCII, 2];
                    reply.extend_from_slice(b"OK");
                    w.push_bytes(0x12, &reply)?;
                }
                VOICE_ANSWER_USSD => {
                    let info = find_tlv(&req, 0x01).unwrap();
                    assert_eq!(&info[2..2 + info[1] as usize], b"1");
                }
                VOICE_CANCEL_USSD => {
                    assert!(req.is_empty());
                }
                other => return Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let sync_txt = rpc_orig_ussd(&mock, "*#100#").await.unwrap();
        assert_eq!(sync_txt.as_deref(), Some("OK"));
        rpc_answer_ussd(&mock, "1").await.unwrap();
        rpc_cancel_ussd(&mock).await.unwrap();
        assert_eq!(mock.calls.lock().unwrap().len(), 3);
    }

    #[test]
    fn ussd_session_60s_timeout_guard_and_cancel_reset() {
        let t0 = Instant::now();
        let mut s = UssdSession::default();
        s.record_outgoing("*932#", t0, 1_750_000_000);
        // A slow network: the code is out, but there is no menu to reply to.
        assert!(!s.snapshot_response(true, t0 + Duration::from_secs(20), 1_750_000_000).awaiting_reply);
        assert_eq!(s.state, UssdSessionState::Waiting);
        assert_eq!(s.expires_in_secs(t0 + Duration::from_secs(20)), Some(40));
        s.apply_indication(
            UssdIndication {
                notification_type: UssdNotificationType::FurtherActionRequired,
                dcs: Some(USSD_DCS_ASCII),
                text: Some("1. Usage\n2. Plan".into()),
            },
            t0,
            1_750_000_001,
        );
        assert_eq!(s.state, UssdSessionState::AwaitingReply);

        // At t0 + 25s: still active, 35s remaining
        let resp_mid = s.snapshot_response(true, t0 + Duration::from_secs(25), 1_750_000_026);
        assert_eq!(resp_mid.state, UssdSessionState::AwaitingReply);
        assert!(resp_mid.awaiting_reply);
        assert_eq!(resp_mid.expires_in_secs, Some(35));

        // At t0 + 60s: strictly expired -> TimedOut
        let resp_exp = s.snapshot_response(true, t0 + Duration::from_secs(60), 1_750_000_061);
        assert_eq!(resp_exp.state, UssdSessionState::TimedOut);
        assert!(!resp_exp.awaiting_reply);
        assert_eq!(resp_exp.expires_in_secs, None);

        // Cancel resets cleanly to Idle
        s.reset_cancelled_to_idle(1_750_000_070);
        assert_eq!(s.state, UssdSessionState::Idle);
    }
}
