//! Native pure-Rust GSMA `SGP.22 v2.x` eSIM / eUICC Local Profile Assistant (`LPAd`)
//! over `AF_QIPCRTR` `QMI_UIM` + `tokio-rustls`/`hyper`.
//!
//! Submodules:
//! - [`apdu`]: ISO 7816-4 `STORE DATA` chaining and `GET RESPONSE` reassembly
//! - [`asn1`]: Minimal ASN.1 DER engine and `ES10a/b/c` codecs + BPP segmentation
//! - [`smdp`]: `ES9+` SM-DP+ HTTPS client, LPA parser, SSRF guard, and download pipeline

pub mod apdu;
pub mod asn1;
pub mod smdp;

use std::{
    fmt,
    sync::{Arc, OnceLock},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, OwnedMutexGuard, mpsc};

use crate::{
    http::HttpCtx,
    qmi::{QmiClient, QmiError, SVC_UIM, qrtr::shared_bus, uim},
};

use self::{
    apdu::{ApduError, Es10Session},
    asn1::{Asn1Error, EsimProfile},
    smdp::{DownloadOutcome, SmdpClient, SmdpError, parse_activation_code, validate_smdp_host},
};

static ESIM_OP_LOCK: OnceLock<Arc<Mutex<()>>> = OnceLock::new();

async fn esim_op_lock() -> OwnedMutexGuard<()> {
    Arc::clone(ESIM_OP_LOCK.get_or_init(|| Arc::new(Mutex::new(()))))
        .lock_owned()
        .await
}

fn default_true() -> bool {
    true
}

// ── Public Request / Response / Error Types ─────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimSlotQuery {
    pub slot: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimStatusResponse {
    pub status: &'static str,
    pub supported: bool,
    pub euicc_present: bool,
    pub slot: u8,
    pub eid: Option<String>,
    pub svn: Option<String>,
    pub reason: Option<String>,
    pub profiles: Vec<EsimProfile>,
    pub pending_notifications: usize,
}

impl EsimStatusResponse {
    fn absent(slot: u8, reason: impl Into<String>) -> Self {
        Self {
            status: "ok",
            supported: true,
            euicc_present: false,
            slot,
            eid: None,
            svn: None,
            reason: Some(reason.into()),
            profiles: Vec::new(),
            pending_notifications: 0,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimDownloadReq {
    pub activation_code: String,
    #[serde(default)]
    pub confirmation_code: Option<String>,
    #[serde(default)]
    pub slot: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimDownloadResponse {
    pub status: &'static str,
    pub slot: u8,
    pub transaction_id: String,
    pub smdp_address: String,
    pub iccid: Option<String>,
    pub profile_name: Option<String>,
    pub service_provider_name: Option<String>,
    pub isdp_aid: Option<String>,
    pub notifications_flushed: usize,
    pub notifications_pending: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimToggleReq {
    pub iccid: String,
    #[serde(default)]
    pub slot: Option<u8>,
    #[serde(default = "default_true")]
    pub refresh: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimNicknameReq {
    pub iccid: String,
    pub nickname: String,
    #[serde(default)]
    pub slot: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimActionResponse {
    pub status: &'static str,
    pub action: &'static str,
    pub slot: u8,
    pub iccid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh: Option<bool>,
    pub notifications_flushed: usize,
    pub notifications_pending: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EsimOpError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Unavailable(String),
    BadGateway(String),
}

impl fmt::Display for EsimOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::Unavailable(m)
            | Self::BadGateway(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for EsimOpError {}

impl EsimOpError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::BadGateway(_) => StatusCode::BAD_GATEWAY,
        }
    }

    fn into_response(self) -> Response {
        (
            self.status_code(),
            Json(serde_json::json!({
                "status": "error",
                "error": self.to_string(),
            })),
        )
            .into_response()
    }
}

// ── Validation & QMI Helpers ────────────────────────────────────────────────

fn validate_slot_opt(slot: Option<u8>) -> Result<Option<u8>, EsimOpError> {
    match slot {
        None => Ok(None),
        Some(1 | 2) => Ok(slot),
        Some(other) => Err(EsimOpError::BadRequest(format!(
            "invalid SIM slot {other} (expected 1 or 2)"
        ))),
    }
}

fn validate_iccid(raw: &str) -> Result<String, EsimOpError> {
    let s = raw.trim();
    if !(18..=20).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EsimOpError::BadRequest(
            "ICCID must be 18 to 20 ASCII digits".into(),
        ));
    }
    Ok(s.to_string())
}

async fn open_uim_client() -> Result<Arc<dyn QmiClient>, QmiError> {
    let bus = shared_bus()?;
    let (ind_tx, _ind_rx) = mpsc::channel(4);
    let client = bus
        .open_service(SVC_UIM, "ESIM_UIM", ind_tx, Duration::from_secs(3))
        .await?;
    Ok(client)
}

/// Resolve the target logical slot (`1` or `2`) and detect absent SIMs early
/// via `UIM_GET_SLOTS_STATUS` when available.
async fn resolve_target_slot(
    client: &dyn QmiClient,
    requested: Option<u8>,
) -> (u8, Option<String>) {
    let Ok(slots) = uim::get_slots_status(client).await else {
        return (requested.unwrap_or(1), None);
    };
    if slots.is_empty() {
        return (requested.unwrap_or(1), None);
    }

    if let Some(req_slot) = requested {
        let matched = slots
            .iter()
            .find(|s| s.logical_slot == Some(req_slot))
            .or_else(|| slots.iter().find(|s| s.physical_slot == req_slot));
        if let Some(st) = matched
            && st.card_state == "absent"
        {
            return (
                req_slot,
                Some(format!("No SIM or eUICC card present in slot {req_slot}")),
            );
        }
        return (req_slot, None);
    }

    // Auto-select: prefer active present eUICC slot, then any present eUICC, then active present slot.
    if let Some(s) = slots
        .iter()
        .find(|s| s.card_state == "present" && s.is_euicc && s.slot_state == "active")
    {
        return (s.logical_slot.unwrap_or(s.physical_slot), None);
    }
    if let Some(s) = slots.iter().find(|s| s.card_state == "present" && s.is_euicc) {
        return (s.logical_slot.unwrap_or(s.physical_slot), None);
    }
    if let Some(s) = slots
        .iter()
        .find(|s| s.card_state == "present" && s.slot_state == "active")
    {
        return (s.logical_slot.unwrap_or(s.physical_slot), None);
    }
    if let Some(s) = slots.iter().find(|s| s.card_state == "present") {
        return (s.logical_slot.unwrap_or(s.physical_slot), None);
    }

    (1, Some("No SIM or eUICC card present in any slot".into()))
}

fn describe_open_failure(slot: u8, err: &ApduError) -> String {
    match err {
        ApduError::StatusWord { sw1: 0x6A, sw2: 0x82 } => {
            format!("SIM in slot {slot} is not an eUICC (ISD-R AID not found, SW=6A82)")
        }
        ApduError::StatusWord { sw1: 0x6A, sw2: 0x81 }
        | ApduError::StatusWord { sw1: 0x68, sw2: 0x81 } => {
            format!("SIM in slot {slot} does not support eUICC logical channels ({err})")
        }
        ApduError::StatusWord { sw1, sw2 } => {
            format!("eUICC ISD-R select rejected on slot {slot} (SW={sw1:02X}{sw2:02X})")
        }
        ApduError::Qmi(QmiError::ServiceUnavailable(_)) | ApduError::Qmi(QmiError::Unsupported(_)) => {
            "QMI UIM service unavailable on this host".into()
        }
        ApduError::Qmi(QmiError::Protocol { code }) => match *code {
            0x0052 | 0x000E | 0x0026 => {
                format!("SIM in slot {slot} is not an eUICC (QMI UIM error {code:#06x})")
            }
            0x0025 | 0x0053 | 0x0054 => {
                format!("No ready SIM/eUICC in slot {slot} (QMI UIM error {code:#06x})")
            }
            _ => format!("Unable to open eUICC ISD-R channel on slot {slot} (QMI UIM {code:#06x})"),
        },
        other => format!("eUICC unavailable on slot {slot}: {other}"),
    }
}

fn map_asn1_err(err: Asn1Error) -> EsimOpError {
    match err {
        Asn1Error::InvalidValue(m) => EsimOpError::BadRequest(m),
        Asn1Error::EuiccError { op, code, detail } => {
            if detail.contains("NotFound") {
                EsimOpError::NotFound(format!("eUICC {op}: {detail} (code {code})"))
            } else if matches!(
                detail,
                "profileNotInDisabledState"
                    | "profileNotInEnabledState"
                    | "disallowedByPolicy"
                    | "wrongProfileReenabling"
                    | "catBusy"
                    | "iccidAlreadyExistsOnEuicc"
            ) {
                EsimOpError::Conflict(format!("eUICC {op}: {detail} (code {code})"))
            } else {
                EsimOpError::BadGateway(format!("eUICC {op}: {detail} (code {code})"))
            }
        }
        other => EsimOpError::BadGateway(other.to_string()),
    }
}

fn map_smdp_err(err: SmdpError) -> EsimOpError {
    match err {
        SmdpError::InvalidActivationCode(m)
        | SmdpError::InvalidHost(m)
        | SmdpError::SsrfBlocked(m)
        | SmdpError::InvalidConfirmationCode(m) => EsimOpError::BadRequest(m),
        SmdpError::ConfirmationCodeRequired => EsimOpError::BadRequest(err.to_string()),
        SmdpError::Asn1(e) => map_asn1_err(e),
        other => EsimOpError::BadGateway(other.to_string()),
    }
}

// ── Public Core Operations (Usable by HTTP Handlers, CLI & IPC) ─────────────

/// Query eUICC status, EID, SVN, installed profiles, and pending notification count.
/// Never fails on SIM-less hosts or standard non-eUICC USIMs: returns `euiccPresent: false`
/// with an explanatory `reason`.
pub async fn esim_status(slot: Option<u8>) -> Result<EsimStatusResponse, EsimOpError> {
    let slot = validate_slot_opt(slot)?;
    let op_guard = esim_op_lock().await;
    let client = match open_uim_client().await {
        Ok(c) => c,
        Err(e) => {
            return Ok(EsimStatusResponse::absent(
                slot.unwrap_or(1),
                format!("QMI UIM unavailable: {e}"),
            ));
        }
    };
    Ok(esim_status_inner(client, slot, Some(op_guard)).await)
}

#[allow(dead_code)]
pub async fn esim_status_with_client(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
) -> EsimStatusResponse {
    esim_status_inner(client, requested_slot, None).await
}

async fn esim_status_inner(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    op_guard: Option<OwnedMutexGuard<()>>,
) -> EsimStatusResponse {
    let (slot, absent_reason) = resolve_target_slot(client.as_ref(), requested_slot).await;
    if let Some(reason) = absent_reason {
        return EsimStatusResponse::absent(slot, reason);
    }

    let session = match Es10Session::open_with_guard(client, slot, op_guard).await {
        Ok(s) => s,
        Err(e) => return EsimStatusResponse::absent(slot, describe_open_failure(slot, &e)),
    };

    let eid = match session.transceive(&asn1::encode_get_euicc_data_req()).await {
        Ok(raw) => asn1::decode_get_euicc_data_resp(&raw).ok(),
        Err(e) => {
            let _ = session.close().await;
            return EsimStatusResponse::absent(
                slot,
                format!("eUICC GetEuiccData failed on slot {slot}: {e}"),
            );
        }
    };

    let svn = match session.transceive(&asn1::encode_get_euicc_info1_req()).await {
        Ok(raw) => asn1::decode_get_euicc_info1_resp(&raw).ok().and_then(|i| i.svn),
        Err(_) => None,
    };

    let profiles = match session.transceive(&asn1::encode_get_profiles_info_req()).await {
        Ok(raw) => asn1::decode_get_profiles_info_resp(&raw).unwrap_or_default(),
        Err(_) => Vec::new(),
    };

    let pending_notifications = match session
        .transceive(&asn1::encode_list_notification_req())
        .await
    {
        Ok(raw) => asn1::decode_list_notification_resp(&raw)
            .map(|v| v.len())
            .unwrap_or(0),
        Err(_) => 0,
    };

    let _ = session.close().await;

    EsimStatusResponse {
        status: "ok",
        supported: true,
        euicc_present: eid.is_some(),
        slot,
        eid,
        svn,
        reason: None,
        profiles,
        pending_notifications,
    }
}

/// Download and install an eSIM profile from an SM-DP+ activation code.
#[allow(dead_code)]
pub async fn esim_download(req: EsimDownloadReq) -> Result<EsimDownloadResponse, EsimOpError> {
    esim_download_with_imei(req, None).await
}

pub async fn esim_download_with_imei(
    req: EsimDownloadReq,
    imei: Option<&str>,
) -> Result<EsimDownloadResponse, EsimOpError> {
    let slot_opt = validate_slot_opt(req.slot)?;
    let code = parse_activation_code(&req.activation_code).map_err(map_smdp_err)?;
    validate_smdp_host(&code.smdp_address).map_err(map_smdp_err)?;
    if code.confirmation_code_required
        && req.confirmation_code.as_deref().is_none_or(|c| c.is_empty())
    {
        return Err(EsimOpError::BadRequest(
            "Confirmation code required by activation code".into(),
        ));
    }

    let op_guard = esim_op_lock().await;
    let client = open_uim_client()
        .await
        .map_err(|e| EsimOpError::Unavailable(format!("QMI UIM unavailable: {e}")))?;
    let smdp = SmdpClient::new();
    esim_download_inner(
        client,
        slot_opt,
        &code,
        req.confirmation_code.as_deref(),
        imei,
        &smdp,
        Some(op_guard),
    )
    .await
}

#[allow(dead_code)]
pub async fn esim_download_with_client(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    code: &smdp::ActivationCode,
    confirmation_code: Option<&str>,
    imei: Option<&str>,
    smdp_client: &SmdpClient,
) -> Result<EsimDownloadResponse, EsimOpError> {
    esim_download_inner(
        client,
        requested_slot,
        code,
        confirmation_code,
        imei,
        smdp_client,
        None,
    )
    .await
}

async fn esim_download_inner(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    code: &smdp::ActivationCode,
    confirmation_code: Option<&str>,
    imei: Option<&str>,
    smdp_client: &SmdpClient,
    op_guard: Option<OwnedMutexGuard<()>>,
) -> Result<EsimDownloadResponse, EsimOpError> {
    let (slot, absent_reason) = resolve_target_slot(client.as_ref(), requested_slot).await;
    if let Some(reason) = absent_reason {
        return Err(EsimOpError::Unavailable(reason));
    }
    let session = Es10Session::open_with_guard(client, slot, op_guard)
        .await
        .map_err(|e| EsimOpError::Unavailable(describe_open_failure(slot, &e)))?;

    let outcome_res = smdp::download_profile(&session, code, confirmation_code, imei, smdp_client).await;
    let _ = session.close().await;
    let outcome: DownloadOutcome = outcome_res.map_err(map_smdp_err)?;

    Ok(EsimDownloadResponse {
        status: "ok",
        slot,
        transaction_id: outcome.transaction_id,
        smdp_address: outcome.smdp_address,
        iccid: outcome.iccid,
        profile_name: outcome.profile_name,
        service_provider_name: outcome.service_provider_name,
        isdp_aid: outcome.isdp_aid,
        notifications_flushed: outcome.notifications_flushed,
        notifications_pending: outcome.notifications_pending,
    })
}

/// Enable an installed eSIM profile by ICCID (`ES10c.EnableProfile`, `BF31`).
pub async fn esim_enable(req: EsimToggleReq) -> Result<EsimActionResponse, EsimOpError> {
    let slot_opt = validate_slot_opt(req.slot)?;
    let iccid = validate_iccid(&req.iccid)?;
    let op_guard = esim_op_lock().await;
    let client = open_uim_client()
        .await
        .map_err(|e| EsimOpError::Unavailable(format!("QMI UIM unavailable: {e}")))?;
    esim_enable_inner(client, slot_opt, &iccid, req.refresh, true, Some(op_guard)).await
}

#[allow(dead_code)]
pub async fn esim_enable_with_client(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    iccid: &str,
    refresh: bool,
    flush_remote_notifications: bool,
) -> Result<EsimActionResponse, EsimOpError> {
    esim_enable_inner(
        client,
        requested_slot,
        iccid,
        refresh,
        flush_remote_notifications,
        None,
    )
    .await
}

async fn esim_enable_inner(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    iccid: &str,
    refresh: bool,
    flush_remote_notifications: bool,
    op_guard: Option<OwnedMutexGuard<()>>,
) -> Result<EsimActionResponse, EsimOpError> {
    let (slot, absent_reason) = resolve_target_slot(client.as_ref(), requested_slot).await;
    if let Some(reason) = absent_reason {
        return Err(EsimOpError::Unavailable(reason));
    }
    let cmd = asn1::encode_enable_profile_req(iccid, refresh).map_err(map_asn1_err)?;
    let session = Es10Session::open_with_guard(client, slot, op_guard)
        .await
        .map_err(|e| EsimOpError::Unavailable(describe_open_failure(slot, &e)))?;

    let resp = session
        .transceive(&cmd)
        .await
        .map_err(|e| EsimOpError::BadGateway(e.to_string()));
    let decoded = resp.and_then(|raw| asn1::decode_enable_profile_resp(&raw).map_err(map_asn1_err));
    let flush = if decoded.is_ok() && flush_remote_notifications {
        smdp::flush_notifications(&session, None).await.unwrap_or_default()
    } else {
        Default::default()
    };
    let _ = session.close().await;
    decoded?;

    Ok(EsimActionResponse {
        status: "ok",
        action: "enable",
        slot,
        iccid: iccid.to_string(),
        nickname: None,
        refresh: Some(refresh),
        notifications_flushed: flush.flushed,
        notifications_pending: flush.remaining,
    })
}

/// Disable an active eSIM profile by ICCID (`ES10c.DisableProfile`, `BF32`).
pub async fn esim_disable(req: EsimToggleReq) -> Result<EsimActionResponse, EsimOpError> {
    let slot_opt = validate_slot_opt(req.slot)?;
    let iccid = validate_iccid(&req.iccid)?;
    let op_guard = esim_op_lock().await;
    let client = open_uim_client()
        .await
        .map_err(|e| EsimOpError::Unavailable(format!("QMI UIM unavailable: {e}")))?;
    esim_disable_inner(client, slot_opt, &iccid, req.refresh, true, Some(op_guard)).await
}

#[allow(dead_code)]
pub async fn esim_disable_with_client(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    iccid: &str,
    refresh: bool,
    flush_remote_notifications: bool,
) -> Result<EsimActionResponse, EsimOpError> {
    esim_disable_inner(
        client,
        requested_slot,
        iccid,
        refresh,
        flush_remote_notifications,
        None,
    )
    .await
}

async fn esim_disable_inner(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    iccid: &str,
    refresh: bool,
    flush_remote_notifications: bool,
    op_guard: Option<OwnedMutexGuard<()>>,
) -> Result<EsimActionResponse, EsimOpError> {
    let (slot, absent_reason) = resolve_target_slot(client.as_ref(), requested_slot).await;
    if let Some(reason) = absent_reason {
        return Err(EsimOpError::Unavailable(reason));
    }
    let cmd = asn1::encode_disable_profile_req(iccid, refresh).map_err(map_asn1_err)?;
    let session = Es10Session::open_with_guard(client, slot, op_guard)
        .await
        .map_err(|e| EsimOpError::Unavailable(describe_open_failure(slot, &e)))?;

    let resp = session
        .transceive(&cmd)
        .await
        .map_err(|e| EsimOpError::BadGateway(e.to_string()));
    let decoded = resp.and_then(|raw| asn1::decode_disable_profile_resp(&raw).map_err(map_asn1_err));
    let flush = if decoded.is_ok() && flush_remote_notifications {
        smdp::flush_notifications(&session, None).await.unwrap_or_default()
    } else {
        Default::default()
    };
    let _ = session.close().await;
    decoded?;

    Ok(EsimActionResponse {
        status: "ok",
        action: "disable",
        slot,
        iccid: iccid.to_string(),
        nickname: None,
        refresh: Some(refresh),
        notifications_flushed: flush.flushed,
        notifications_pending: flush.remaining,
    })
}

/// Update a profile's human-readable nickname (`ES10c.SetNickname`, `BF29`).
pub async fn esim_set_nickname(req: EsimNicknameReq) -> Result<EsimActionResponse, EsimOpError> {
    let slot_opt = validate_slot_opt(req.slot)?;
    let iccid = validate_iccid(&req.iccid)?;
    if req.nickname.len() > 64 {
        return Err(EsimOpError::BadRequest(
            "nickname must be at most 64 UTF-8 bytes".into(),
        ));
    }
    let op_guard = esim_op_lock().await;
    let client = open_uim_client()
        .await
        .map_err(|e| EsimOpError::Unavailable(format!("QMI UIM unavailable: {e}")))?;
    esim_set_nickname_inner(client, slot_opt, &iccid, &req.nickname, Some(op_guard)).await
}

#[allow(dead_code)]
pub async fn esim_set_nickname_with_client(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    iccid: &str,
    nickname: &str,
) -> Result<EsimActionResponse, EsimOpError> {
    esim_set_nickname_inner(client, requested_slot, iccid, nickname, None).await
}

async fn esim_set_nickname_inner(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    iccid: &str,
    nickname: &str,
    op_guard: Option<OwnedMutexGuard<()>>,
) -> Result<EsimActionResponse, EsimOpError> {
    let (slot, absent_reason) = resolve_target_slot(client.as_ref(), requested_slot).await;
    if let Some(reason) = absent_reason {
        return Err(EsimOpError::Unavailable(reason));
    }
    let cmd = asn1::encode_set_nickname_req(iccid, nickname).map_err(map_asn1_err)?;
    let session = Es10Session::open_with_guard(client, slot, op_guard)
        .await
        .map_err(|e| EsimOpError::Unavailable(describe_open_failure(slot, &e)))?;

    let resp = session
        .transceive(&cmd)
        .await
        .map_err(|e| EsimOpError::BadGateway(e.to_string()));
    let decoded = resp.and_then(|raw| asn1::decode_set_nickname_resp(&raw).map_err(map_asn1_err));
    let _ = session.close().await;
    decoded?;

    Ok(EsimActionResponse {
        status: "ok",
        action: "nickname",
        slot,
        iccid: iccid.to_string(),
        nickname: Some(nickname.to_string()),
        refresh: None,
        notifications_flushed: 0,
        notifications_pending: 0,
    })
}

/// Delete a disabled eSIM profile by ICCID (`ES10c.DeleteProfile`, `BF33`).
pub async fn esim_delete(iccid: &str, slot: Option<u8>) -> Result<EsimActionResponse, EsimOpError> {
    let slot_opt = validate_slot_opt(slot)?;
    let iccid = validate_iccid(iccid)?;
    let op_guard = esim_op_lock().await;
    let client = open_uim_client()
        .await
        .map_err(|e| EsimOpError::Unavailable(format!("QMI UIM unavailable: {e}")))?;
    esim_delete_inner(client, slot_opt, &iccid, true, Some(op_guard)).await
}

#[allow(dead_code)]
pub async fn esim_delete_with_client(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    iccid: &str,
    flush_remote_notifications: bool,
) -> Result<EsimActionResponse, EsimOpError> {
    esim_delete_inner(
        client,
        requested_slot,
        iccid,
        flush_remote_notifications,
        None,
    )
    .await
}

async fn esim_delete_inner(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    iccid: &str,
    flush_remote_notifications: bool,
    op_guard: Option<OwnedMutexGuard<()>>,
) -> Result<EsimActionResponse, EsimOpError> {
    let (slot, absent_reason) = resolve_target_slot(client.as_ref(), requested_slot).await;
    if let Some(reason) = absent_reason {
        return Err(EsimOpError::Unavailable(reason));
    }
    let cmd = asn1::encode_delete_profile_req(iccid).map_err(map_asn1_err)?;
    let session = Es10Session::open_with_guard(client, slot, op_guard)
        .await
        .map_err(|e| EsimOpError::Unavailable(describe_open_failure(slot, &e)))?;

    let resp = session
        .transceive(&cmd)
        .await
        .map_err(|e| EsimOpError::BadGateway(e.to_string()));
    let decoded = resp.and_then(|raw| asn1::decode_delete_profile_resp(&raw).map_err(map_asn1_err));
    let flush = if decoded.is_ok() && flush_remote_notifications {
        smdp::flush_notifications(&session, None).await.unwrap_or_default()
    } else {
        Default::default()
    };
    let _ = session.close().await;
    decoded?;

    Ok(EsimActionResponse {
        status: "ok",
        action: "delete",
        slot,
        iccid: iccid.to_string(),
        nickname: None,
        refresh: None,
        notifications_flushed: flush.flushed,
        notifications_pending: flush.remaining,
    })
}

// ── Axum HTTP Routes & Handlers ─────────────────────────────────────────────

/// Protected eSIM / eUICC routes mounted under `/api/v1/cellular/esim`.
#[allow(dead_code)]
pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/cellular/esim", get(get_esim))
        .route("/api/v1/cellular/esim/download", post(post_esim_download))
        .route("/api/v1/cellular/esim/enable", post(post_esim_enable))
        .route("/api/v1/cellular/esim/disable", post(post_esim_disable))
        .route("/api/v1/cellular/esim/nickname", post(post_esim_nickname))
        .route("/api/v1/cellular/esim/profiles/{iccid}", delete(delete_esim_profile))
}

async fn get_esim(Query(q): Query<EsimSlotQuery>) -> Response {
    match esim_status(q.slot).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn post_esim_download(
    State(ctx): State<HttpCtx>,
    Json(body): Json<EsimDownloadReq>,
) -> Response {
    let imei = {
        let s = ctx.app.secrets.read().await.imei.clone();
        (!s.is_empty()).then_some(s)
    };
    match esim_download_with_imei(body, imei.as_deref()).await {
        Ok(res) => {
            ctx.app.push_daemon_log(format!(
                "esim: downloaded profile from {} on slot {} (iccid={})",
                res.smdp_address,
                res.slot,
                res.iccid.as_deref().unwrap_or("unknown")
            ));
            ctx.app.audit.event(
                "cellular",
                "esim_download",
                format!("downloaded eSIM profile from {} on slot {}", res.smdp_address, res.slot),
            );
            Json(res).into_response()
        }
        Err(e) => e.into_response(),
    }
}

async fn post_esim_enable(
    State(ctx): State<HttpCtx>,
    Json(body): Json<EsimToggleReq>,
) -> Response {
    match esim_enable(body).await {
        Ok(res) => {
            crate::handlers::post_sim_slot(&ctx.app).await;
            ctx.app.push_daemon_log(format!(
                "esim: enabled profile {} on slot {}",
                res.iccid, res.slot
            ));
            ctx.app.audit.event(
                "cellular",
                "esim_enable",
                format!("enabled eSIM profile {} on slot {}", res.iccid, res.slot),
            );
            Json(res).into_response()
        }
        Err(e) => e.into_response(),
    }
}

async fn post_esim_disable(
    State(ctx): State<HttpCtx>,
    Json(body): Json<EsimToggleReq>,
) -> Response {
    match esim_disable(body).await {
        Ok(res) => {
            crate::handlers::post_sim_slot(&ctx.app).await;
            ctx.app.push_daemon_log(format!(
                "esim: disabled profile {} on slot {}",
                res.iccid, res.slot
            ));
            ctx.app.audit.event(
                "cellular",
                "esim_disable",
                format!("disabled eSIM profile {} on slot {}", res.iccid, res.slot),
            );
            Json(res).into_response()
        }
        Err(e) => e.into_response(),
    }
}

async fn post_esim_nickname(
    State(ctx): State<HttpCtx>,
    Json(body): Json<EsimNicknameReq>,
) -> Response {
    match esim_set_nickname(body).await {
        Ok(res) => {
            ctx.app.audit.event(
                "cellular",
                "esim_nickname",
                format!("updated eSIM profile {} nickname on slot {}", res.iccid, res.slot),
            );
            Json(res).into_response()
        }
        Err(e) => e.into_response(),
    }
}

async fn delete_esim_profile(
    State(ctx): State<HttpCtx>,
    Path(iccid): Path<String>,
    Query(q): Query<EsimSlotQuery>,
) -> Response {
    match esim_delete(&iccid, q.slot).await {
        Ok(res) => {
            ctx.app.push_daemon_log(format!(
                "esim: deleted profile {} on slot {}",
                res.iccid, res.slot
            ));
            ctx.app.audit.event(
                "cellular",
                "esim_delete",
                format!("deleted eSIM profile {} on slot {}", res.iccid, res.slot),
            );
            Json(res).into_response()
        }
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::{
        codec::{TlvWriter, find_tlv, make_result_err_tlv, make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
        uim::{
            UIM_CLOSE_LOGICAL_CHANNEL, UIM_GET_SLOTS_STATUS, UIM_OPEN_LOGICAL_CHANNEL,
            UIM_SEND_APDU,
        },
    };

    fn wrap_apdu_ok(payload: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, QmiError> {
        let mut r = payload.to_vec();
        r.extend_from_slice(&[0x90, 0x00]);
        let mut w = TlvWriter::new();
        let mut buf = Vec::with_capacity(2 + r.len());
        buf.extend_from_slice(&(r.len() as u16).to_le_bytes());
        buf.extend_from_slice(&r);
        w.push_bytes(0x10, &buf)?;
        let mut out = parse_tlvs(&make_result_ok_tlv())?;
        out.extend(parse_tlvs(&w.finish())?);
        Ok(out)
    }

    #[tokio::test]
    async fn simless_slot_returns_euicc_present_false_cleanly() {
        let mock = Arc::new(MockQmiClient::new(|msg_id, _| match msg_id {
            UIM_GET_SLOTS_STATUS => {
                // 1 slot, card_state = 0 (absent)
                let mut w = TlvWriter::new();
                w.push_bytes(0x10, &[1, 0, 0, 0, 0])?;
                let mut out = parse_tlvs(&make_result_ok_tlv())?;
                out.extend(parse_tlvs(&w.finish())?);
                Ok(out)
            }
            other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
        }));

        let res = esim_status_with_client(mock, Some(1)).await;
        assert_eq!(res.status, "ok");
        assert!(res.supported);
        assert!(!res.euicc_present);
        assert_eq!(res.slot, 1);
        assert!(res.eid.is_none());
        assert!(res.svn.is_none());
        assert!(res.reason.as_deref().unwrap_or("").contains("No SIM"));
        assert!(res.profiles.is_empty());
        assert_eq!(res.pending_notifications, 0);
    }

    #[tokio::test]
    async fn non_euicc_usim_returns_euicc_present_false_with_reason() {
        let mock = Arc::new(MockQmiClient::new(|msg_id, _| match msg_id {
            UIM_GET_SLOTS_STATUS => {
                let mut w = TlvWriter::new();
                w.push_bytes(0x10, &[1, 1, 1, 1, 0])?;
                let mut out = parse_tlvs(&make_result_ok_tlv())?;
                out.extend(parse_tlvs(&w.finish())?);
                Ok(out)
            }
            UIM_OPEN_LOGICAL_CHANNEL => parse_tlvs(&make_result_err_tlv(0x0052)),
            other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
        }));

        let res = esim_status_with_client(mock, None).await;
        assert_eq!(res.status, "ok");
        assert!(!res.euicc_present);
        assert!(res.reason.as_deref().unwrap_or("").contains("not an eUICC"));
    }

    #[tokio::test]
    async fn euicc_status_and_local_profile_management() {
        let eid_bytes = [
            0x89, 0x04, 0x90, 0x32, 0x00, 0x10, 0x08, 0x88,
            0x26, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01,
        ];
        let iccid = "8901260012345678901";

        let mock = Arc::new(MockQmiClient::new(move |msg_id, req| match msg_id {
            UIM_GET_SLOTS_STATUS => {
                let mut w = TlvWriter::new();
                w.push_bytes(0x10, &[1, 1, 1, 1, 0])?;
                w.push_bytes(0x11, &[1, 2, 1, 1])?; // is_euicc = true
                let mut out = parse_tlvs(&make_result_ok_tlv())?;
                out.extend(parse_tlvs(&w.finish())?);
                Ok(out)
            }
            UIM_OPEN_LOGICAL_CHANNEL => {
                let mut w = TlvWriter::new();
                w.push_u8(0x10, 1);
                w.push_bytes(0x11, &[0x90, 0x00])?;
                let mut out = parse_tlvs(&make_result_ok_tlv())?;
                out.extend(parse_tlvs(&w.finish())?);
                Ok(out)
            }
            UIM_CLOSE_LOGICAL_CHANNEL => parse_tlvs(&make_result_ok_tlv()),
            UIM_SEND_APDU => {
                let parsed = parse_tlvs(req)?;
                let raw = find_tlv(&parsed, 0x02).unwrap();
                let len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
                let data = &raw[2 + 5..2 + len];
                if data.starts_with(&[0xBF, 0x3E]) {
                    wrap_apdu_ok(&asn1::encode_tlv(
                        asn1::TAG_GET_EUICC_DATA,
                        &asn1::encode_tlv(asn1::TAG_ICCID_OR_EID, &eid_bytes),
                    ))
                } else if data.starts_with(&[0xBF, 0x20]) {
                    wrap_apdu_ok(&asn1::encode_tlv(
                        asn1::TAG_GET_EUICC_INFO1,
                        &asn1::encode_tlv(0x82, &[2, 2, 0]),
                    ))
                } else if data.starts_with(&[0xBF, 0x2D]) {
                    let mut p = asn1::encode_tlv(
                        asn1::TAG_ICCID_OR_EID,
                        &asn1::encode_bcd_iccid(iccid).unwrap(),
                    );
                    p.extend_from_slice(&asn1::encode_tlv(asn1::TAG_ISDP_AID, &[0xA0, 0x01]));
                    p.extend_from_slice(&asn1::encode_uint(asn1::TAG_PROFILE_STATE, 1));
                    p.extend_from_slice(&asn1::encode_utf8(0x90, "Work 5G"));
                    p.extend_from_slice(&asn1::encode_utf8(0x91, "Carrier"));
                    p.extend_from_slice(&asn1::encode_uint(0x95, 2));
                    let resp = asn1::encode_tlv(
                        asn1::TAG_GET_PROFILES_INFO,
                        &asn1::encode_tlv(0xA0, &asn1::encode_tlv(asn1::TAG_PROFILE_INFO, &p)),
                    );
                    wrap_apdu_ok(&resp)
                } else if data.starts_with(&[0xBF, 0x28]) {
                    let mut m = asn1::encode_uint(0x80, 1);
                    m.extend_from_slice(&asn1::encode_utf8(0x0C, "smdp.example.com"));
                    let resp = asn1::encode_tlv(
                        asn1::TAG_LIST_NOTIFICATION,
                        &asn1::encode_tlv(0xA0, &asn1::encode_tlv(asn1::TAG_NOTIFICATION_METADATA, &m)),
                    );
                    wrap_apdu_ok(&resp)
                } else if data.starts_with(&[0xBF, 0x31]) {
                    wrap_apdu_ok(&asn1::encode_tlv(
                        asn1::TAG_ENABLE_PROFILE,
                        &asn1::encode_uint(0x80, 0),
                    ))
                } else if data.starts_with(&[0xBF, 0x32]) {
                    wrap_apdu_ok(&asn1::encode_tlv(
                        asn1::TAG_DISABLE_PROFILE,
                        &asn1::encode_uint(0x80, 0),
                    ))
                } else if data.starts_with(&[0xBF, 0x29]) {
                    wrap_apdu_ok(&asn1::encode_tlv(
                        asn1::TAG_SET_NICKNAME,
                        &asn1::encode_uint(0x80, 0),
                    ))
                } else if data.starts_with(&[0xBF, 0x33]) {
                    // Simulate profileNotInDisabledState (code 2) -> Conflict
                    wrap_apdu_ok(&asn1::encode_tlv(
                        asn1::TAG_DELETE_PROFILE,
                        &asn1::encode_uint(0x80, 2),
                    ))
                } else {
                    Err(QmiError::Malformed("unexpected ES10x command".into()))
                }
            }
            other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
        }));

        let status = esim_status_with_client(mock.clone(), None).await;
        assert!(status.euicc_present);
        assert_eq!(status.eid.as_deref(), Some("89049032001008882600012345678901"));
        assert_eq!(status.svn.as_deref(), Some("2.2.0"));
        assert_eq!(status.profiles.len(), 1);
        assert_eq!(status.profiles[0].iccid, iccid);
        assert_eq!(status.profiles[0].profile_state, "enabled");
        assert_eq!(status.pending_notifications, 1);

        let en = esim_enable_with_client(mock.clone(), Some(1), iccid, true, false)
            .await
            .unwrap();
        assert_eq!(en.action, "enable");
        assert_eq!(en.refresh, Some(true));

        let dis = esim_disable_with_client(mock.clone(), Some(1), iccid, true, false)
            .await
            .unwrap();
        assert_eq!(dis.action, "disable");

        let nick = esim_set_nickname_with_client(mock.clone(), Some(1), iccid, "Backup")
            .await
            .unwrap();
        assert_eq!(nick.nickname.as_deref(), Some("Backup"));

        let del_err = esim_delete_with_client(mock.clone(), Some(1), iccid, false)
            .await
            .unwrap_err();
        assert!(matches!(del_err, EsimOpError::Conflict(_)));
    }

    #[tokio::test]
    async fn validation_rejects_bad_slot_iccid_nickname_and_ssrf() {
        assert!(matches!(
            esim_status(Some(3)).await,
            Err(EsimOpError::BadRequest(_))
        ));
        assert!(matches!(
            esim_enable(EsimToggleReq {
                iccid: "not-digits".into(),
                slot: Some(1),
                refresh: true,
            })
            .await,
            Err(EsimOpError::BadRequest(_))
        ));
        assert!(matches!(
            esim_set_nickname(EsimNicknameReq {
                iccid: "8901260012345678901".into(),
                nickname: "x".repeat(65),
                slot: Some(1),
            })
            .await,
            Err(EsimOpError::BadRequest(_))
        ));
        assert!(matches!(
            esim_download(EsimDownloadReq {
                activation_code: "LPA:1$127.0.0.1$MATCH".into(),
                confirmation_code: None,
                slot: Some(1),
            })
            .await,
            Err(EsimOpError::BadRequest(_))
        ));
        assert!(matches!(
            esim_download(EsimDownloadReq {
                activation_code: "LPA:1$smdp.example.com$MATCH$$1".into(),
                confirmation_code: None,
                slot: Some(1),
            })
            .await,
            Err(EsimOpError::BadRequest(_))
        ));
    }
}
