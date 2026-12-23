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
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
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
    /// Why there is nothing to manage, or what could not be read.
    pub reason: Option<String>,
    pub profiles: Vec<EsimProfile>,
    /// `None` when the card did not tell.
    pub pending_notifications: Option<usize>,
    /// What each card slot holds.
    pub slots: Vec<EsimSlot>,
}

/// One physical card slot, as the modem reports it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimSlot {
    pub slot: u8,
    /// `present`, `absent` or `unknown`.
    pub card: &'static str,
    /// The modem uses this slot now. Only the card in it can be managed.
    pub active: bool,
    pub euicc: bool,
}

impl EsimStatusResponse {
    fn absent(slot: u8, reason: impl Into<String>, slots: Vec<EsimSlot>) -> Self {
        Self {
            status: "ok",
            supported: true,
            euicc_present: false,
            slot,
            eid: None,
            svn: None,
            reason: Some(reason.into()),
            profiles: Vec::new(),
            pending_notifications: None,
            slots,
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
    pub notifications_pending: Option<usize>,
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
    /// `None`: not known, or sent later because the link restarts with the new profile.
    pub notifications_pending: Option<usize>,
}

/// Answer of `POST /api/v1/cellular/esim/notifications`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EsimNotificationsResponse {
    pub status: &'static str,
    pub slot: u8,
    pub flushed: usize,
    pub pending: usize,
    pub errors: Vec<String>,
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

async fn uim_client() -> Result<Arc<dyn QmiClient>, EsimOpError> {
    open_uim_client()
        .await
        .map_err(|e| EsimOpError::Unavailable(format!("QMI UIM unavailable: {e}")))
}

/// The card to talk to: the slot people see, and the number the modem reaches it by. The two
/// differ: a modem with one SIM in use has logical slot 1 only, whichever slot that SIM is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Target {
    slot: u8,
    logical: u8,
}

/// No card to manage: the slot asked about, and why.
#[derive(Debug, PartialEq, Eq)]
struct NoCard {
    slot: u8,
    reason: String,
}

impl From<NoCard> for EsimOpError {
    fn from(n: NoCard) -> Self {
        Self::Unavailable(n.reason)
    }
}

fn pick_target(slots: &[uim::PhysicalSlotStatus], requested: Option<u8>) -> Result<Target, NoCard> {
    if slots.is_empty() {
        // The modem does not report its slots: take the caller's word.
        let slot = requested.unwrap_or(1);
        return Ok(Target { slot, logical: slot });
    }
    let active = |s: &&uim::PhysicalSlotStatus| s.slot_state == "active";
    let slot = match requested {
        Some(n) => match slots.iter().find(|s| s.physical_slot == n) {
            Some(s) => s,
            None => return Err(NoCard { slot: n, reason: format!("This modem has no SIM slot {n}") }),
        },
        // The card in use if it is an eSIM card, else an eSIM card that is not in use (the
        // answer then says so), else the card in use.
        None => match slots
            .iter()
            .filter(active)
            .find(|s| s.is_euicc)
            .or_else(|| slots.iter().find(|s| s.is_euicc))
            .or_else(|| slots.iter().find(active))
            .or_else(|| slots.first())
        {
            Some(s) => s,
            None => return Err(NoCard { slot: 1, reason: "No SIM or eSIM card in any slot".into() }),
        },
    };
    let n = slot.physical_slot;
    let reason = match (slot.slot_state, slot.card_state, slot.is_euicc) {
        ("active", "absent", _) => format!("No SIM or eSIM card in slot {n}"),
        ("active", ..) => {
            return Ok(Target { slot: n, logical: slot.logical_slot.unwrap_or(1) });
        }
        (_, _, true) => format!("The eSIM card in slot {n} is not in use. Switch to slot {n} to manage it"),
        (_, "absent", _) => format!("Slot {n} looks empty. If a card is in it, switch to slot {n} first"),
        _ => format!("Slot {n} is not in use. Switch to slot {n} to manage the card in it"),
    };
    Err(NoCard { slot: n, reason })
}

async fn resolve_target_slot(
    client: &dyn QmiClient,
    requested: Option<u8>,
) -> (Result<Target, NoCard>, Vec<EsimSlot>) {
    let slots = uim::get_slots_status(client).await.unwrap_or_default();
    let seen = slots
        .iter()
        .map(|s| EsimSlot {
            slot: s.physical_slot,
            card: s.card_state,
            active: s.slot_state == "active",
            euicc: s.is_euicc,
        })
        .collect();
    (pick_target(&slots, requested), seen)
}

/// Find the card and open its eSIM manager.
async fn open_card(
    client: Arc<dyn QmiClient>,
    requested: Option<u8>,
    op_guard: Option<OwnedMutexGuard<()>>,
) -> Result<(Es10Session, u8), EsimOpError> {
    let target = resolve_target_slot(client.as_ref(), requested).await.0?;
    let session = Es10Session::open_with_guard(client, target.logical, op_guard)
        .await
        .map_err(|e| EsimOpError::Unavailable(describe_open_failure(target.slot, &e)))?;
    Ok((session, target.slot))
}

fn not_an_esim(slot: u8) -> String {
    format!("The card in slot {slot} is an ordinary SIM, not an eSIM card")
}

fn describe_open_failure(slot: u8, err: &ApduError) -> String {
    match err {
        ApduError::StatusWord { sw1: 0x6A, sw2: 0x82 } => {
            not_an_esim(slot)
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
            // 0x50 (file not found) is the answer of an ordinary SIM.
            0x0050 | 0x0052 | 0x000E | 0x0026 => not_an_esim(slot),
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
                Vec::new(),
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
    let (target, slots) = resolve_target_slot(client.as_ref(), requested_slot).await;
    let Target { slot, logical } = match target {
        Ok(t) => t,
        Err(NoCard { slot, reason }) => return EsimStatusResponse::absent(slot, reason, slots),
    };

    let session = match Es10Session::open_with_guard(client, logical, op_guard).await {
        Ok(s) => s,
        Err(e) => return EsimStatusResponse::absent(slot, describe_open_failure(slot, &e), slots),
    };

    let eid = match session.transceive(&asn1::encode_get_euicc_data_req()).await {
        Ok(raw) => asn1::decode_get_euicc_data_resp(&raw).ok(),
        Err(e) => {
            let _ = session.close().await;
            return EsimStatusResponse::absent(
                slot,
                format!("The eSIM card in slot {slot} did not give its ID: {e}"),
                slots,
            );
        }
    };

    let svn = match session.transceive(&asn1::encode_get_euicc_info1_req()).await {
        Ok(raw) => asn1::decode_get_euicc_info1_resp(&raw).ok().and_then(|i| i.svn),
        Err(_) => None,
    };

    let (profiles, reason) = match read_profiles(&session).await {
        Ok(p) => (p, None),
        Err(e) => (Vec::new(), Some(format!("The list of profiles could not be read: {e}"))),
    };
    let pending_notifications = match session
        .transceive(&asn1::encode_list_notification_req())
        .await
    {
        Ok(raw) => asn1::decode_list_notification_resp(&raw).map(|v| v.len()).ok(),
        Err(_) => None,
    };

    let _ = session.close().await;

    EsimStatusResponse {
        status: "ok",
        supported: true,
        euicc_present: eid.is_some(),
        slot,
        eid,
        svn,
        reason,
        profiles,
        pending_notifications,
        slots,
    }
}

async fn read_profiles(session: &Es10Session) -> Result<Vec<EsimProfile>, String> {
    let raw = session
        .transceive(&asn1::encode_get_profiles_info_req())
        .await
        .map_err(|e| e.to_string())?;
    asn1::decode_get_profiles_info_resp(&raw).map_err(|e| e.to_string())
}

/// Tell the carriers what changed on the card, as the eSIM rules ask. `None`: unknown how many
/// are left, because the card did not list them.
async fn send_notices(session: &Es10Session) -> (usize, Option<usize>) {
    match smdp::flush_notifications(session, None).await {
        Ok(r) => (r.flushed, Some(r.remaining)),
        Err(_) => (0, None),
    }
}

/// Send the waiting notices now (`POST /api/v1/cellular/esim/notifications`).
pub async fn esim_send_notifications(slot: Option<u8>) -> Result<EsimNotificationsResponse, EsimOpError> {
    let slot = validate_slot_opt(slot)?;
    let op_guard = esim_op_lock().await;
    let client = uim_client().await?;
    let (session, slot) = open_card(client, slot, Some(op_guard)).await?;
    let res = smdp::flush_notifications(&session, None).await;
    let _ = session.close().await;
    let r = res.map_err(map_smdp_err)?;
    Ok(EsimNotificationsResponse {
        status: "ok",
        slot,
        flushed: r.flushed,
        pending: r.remaining,
        errors: r.errors,
    })
}

/// Waits before each try to send the notices after a profile switch: the link restarts first.
const NOTICE_RETRY_SECS: [u64; 5] = [30, 60, 180, 600, 1800];
static NOTICE_RUN: AtomicU64 = AtomicU64::new(0);

/// After a profile was switched on or off: read the SIM's identity again, and send the
/// carrier notices once the link is back. A later switch takes over from an earlier one.
pub async fn after_profile_switch(app: &crate::state::AppState, slot: u8) {
    crate::handlers::post_sim_slot(app).await;
    let run = NOTICE_RUN.fetch_add(1, Ordering::AcqRel) + 1;
    let app = app.clone();
    tokio::spawn(async move {
        let mut last = String::new();
        for wait in NOTICE_RETRY_SECS {
            tokio::time::sleep(Duration::from_secs(wait)).await;
            if NOTICE_RUN.load(Ordering::Acquire) != run {
                return;
            }
            match esim_send_notifications(Some(slot)).await {
                Ok(r) if r.pending == 0 => {
                    if r.flushed > 0 {
                        app.push_daemon_log(format!("esim: {} carrier notice(s) sent", r.flushed));
                    }
                    return;
                }
                Ok(r) => last = r.errors.join("; "),
                Err(e) => last = e.to_string(),
            }
        }
        app.push_daemon_log(format!("esim: carrier notices still waiting, send them from the eSIM page: {last}"));
    });
}

/// Download and install an eSIM profile from an SM-DP+ activation code.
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
    let client = uim_client().await?;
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
    let (session, slot) = open_card(client, requested_slot, op_guard).await?;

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
/// Call [`after_profile_switch`] when it worked.
pub async fn esim_enable(req: EsimToggleReq) -> Result<EsimActionResponse, EsimOpError> {
    esim_toggle(req, true).await
}

/// Disable an active eSIM profile by ICCID (`ES10c.DisableProfile`, `BF32`).
/// Call [`after_profile_switch`] when it worked.
pub async fn esim_disable(req: EsimToggleReq) -> Result<EsimActionResponse, EsimOpError> {
    esim_toggle(req, false).await
}

async fn esim_toggle(req: EsimToggleReq, on: bool) -> Result<EsimActionResponse, EsimOpError> {
    let slot_opt = validate_slot_opt(req.slot)?;
    let iccid = validate_iccid(&req.iccid)?;
    let op_guard = esim_op_lock().await;
    let client = uim_client().await?;
    esim_toggle_inner(client, slot_opt, &iccid, req.refresh, on, op_guard).await
}

async fn esim_toggle_inner(
    client: Arc<dyn QmiClient>,
    requested_slot: Option<u8>,
    iccid: &str,
    refresh: bool,
    on: bool,
    op_guard: OwnedMutexGuard<()>,
) -> Result<EsimActionResponse, EsimOpError> {
    let cmd = if on {
        asn1::encode_enable_profile_req(iccid, refresh)
    } else {
        asn1::encode_disable_profile_req(iccid, refresh)
    }
    .map_err(map_asn1_err)?;
    let (session, slot) = open_card(Arc::clone(&client), requested_slot, None).await?;
    let resp = session.transceive(&cmd).await;
    let _ = session.close().await;
    match resp {
        Ok(raw) => if on {
            asn1::decode_enable_profile_resp(&raw)
        } else {
            asn1::decode_disable_profile_resp(&raw)
        }
        .map_err(map_asn1_err)?,
        // The modem restarts the card for the switch and may drop the answer with it.
        Err(e) if !switched(&client, slot, iccid, on).await => {
            return Err(EsimOpError::BadGateway(e.to_string()));
        }
        Err(_) => {}
    }
    drop(op_guard);

    Ok(EsimActionResponse {
        status: "ok",
        action: if on { "enable" } else { "disable" },
        slot,
        iccid: iccid.to_string(),
        nickname: None,
        refresh: Some(refresh),
        notifications_flushed: 0,
        notifications_pending: None,
    })
}

/// Did the profile end up on (or off) although the answer to the switch was lost?
async fn switched(client: &Arc<dyn QmiClient>, slot: u8, iccid: &str, on: bool) -> bool {
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(4)).await;
        let Ok((session, _)) = open_card(Arc::clone(client), Some(slot), None).await else { continue };
        let profiles = read_profiles(&session).await;
        let _ = session.close().await;
        if let Ok(p) = profiles {
            return p.iter().any(|p| p.iccid == iccid && (p.profile_state == "enabled") == on);
        }
    }
    false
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
    let client = uim_client().await?;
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
    let cmd = asn1::encode_set_nickname_req(iccid, nickname).map_err(map_asn1_err)?;
    let (session, slot) = open_card(client, requested_slot, op_guard).await?;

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
        notifications_pending: None,
    })
}

/// Delete a disabled eSIM profile by ICCID (`ES10c.DeleteProfile`, `BF33`).
pub async fn esim_delete(iccid: &str, slot: Option<u8>) -> Result<EsimActionResponse, EsimOpError> {
    let slot_opt = validate_slot_opt(slot)?;
    let iccid = validate_iccid(iccid)?;
    let op_guard = esim_op_lock().await;
    let client = uim_client().await?;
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
    let cmd = asn1::encode_delete_profile_req(iccid).map_err(map_asn1_err)?;
    let (session, slot) = open_card(client, requested_slot, op_guard).await?;

    let resp = session
        .transceive(&cmd)
        .await
        .map_err(|e| EsimOpError::BadGateway(e.to_string()));
    let decoded = resp.and_then(|raw| asn1::decode_delete_profile_resp(&raw).map_err(map_asn1_err));
    let (flushed, pending) = if decoded.is_ok() && flush_remote_notifications {
        send_notices(&session).await
    } else {
        (0, None)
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
        notifications_flushed: flushed,
        notifications_pending: pending,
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
        .route("/api/v1/cellular/esim/notifications", post(post_esim_notifications))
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
            after_profile_switch(&ctx.app, res.slot).await;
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
            after_profile_switch(&ctx.app, res.slot).await;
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

async fn post_esim_notifications(State(ctx): State<HttpCtx>, Query(q): Query<EsimSlotQuery>) -> Response {
    match esim_send_notifications(q.slot).await {
        Ok(res) => {
            ctx.app.audit.event(
                "cellular",
                "esim_notifications",
                format!("sent {} carrier notice(s) from slot {}, {} left", res.flushed, res.slot, res.pending),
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

    /// `(card_state, slot_state, is_euicc)` per slot, as the modem sends them.
    fn slots_reply(slots: &[(u8, u8, bool)]) -> Result<Vec<(u8, Vec<u8>)>, QmiError> {
        let mut status = vec![slots.len() as u8];
        let mut info = status.clone();
        for (card, state, euicc) in slots {
            status.extend_from_slice(&[*card, 0, 0, 0, *state, 0, 0, 0, 1, 0]);
            info.extend_from_slice(&[2, 0, 0, 0, 0, 0, u8::from(*euicc)]);
        }
        let mut w = TlvWriter::new();
        w.push_bytes(0x10, &status)?;
        w.push_bytes(0x11, &info)?;
        let mut out = parse_tlvs(&make_result_ok_tlv())?;
        out.extend(parse_tlvs(&w.finish())?);
        Ok(out)
    }

    #[test]
    fn the_right_card_is_picked() {
        let slots = |list: &[(u8, u8, bool)]| {
            uim::parse_slots_status_tlvs(&slots_reply(list).unwrap()).unwrap()
        };
        let slot2 = Target { slot: 2, logical: 1 };
        // One ordinary SIM in slot 1: it is the card to ask, the empty slot 2 is not.
        let one_sim = slots(&[(2, 1, false), (1, 0, false)]);
        assert_eq!(pick_target(&one_sim, None), Ok(Target { slot: 1, logical: 1 }));
        assert!(pick_target(&one_sim, Some(2)).unwrap_err().reason.contains("looks empty"));
        assert!(pick_target(&one_sim, Some(3)).unwrap_err().reason.contains("no SIM slot 3"));
        // An eSIM card in slot 2, before and after switching to it.
        let waiting = slots(&[(2, 1, false), (2, 0, true)]);
        for ask in [None, Some(2)] {
            let no = pick_target(&waiting, ask).unwrap_err();
            assert_eq!(no.slot, 2);
            assert!(no.reason.contains("Switch to slot 2"), "{}", no.reason);
        }
        let in_use = slots(&[(2, 0, false), (2, 1, true)]);
        assert_eq!(pick_target(&in_use, None), Ok(slot2));
        assert_eq!(pick_target(&in_use, Some(2)), Ok(slot2));
        // A modem that does not report slots is asked as told.
        assert_eq!(pick_target(&[], Some(2)), Ok(Target { slot: 2, logical: 2 }));
    }

    /// The card says `91 XX` when it wants the modem to refresh after a switch; and when the
    /// answer is lost in that restart, the profile's state decides.
    #[tokio::test(start_paused = true)]
    async fn a_switch_that_restarts_the_card_counts_as_done() {
        let iccid = "8901260012345678901";
        for lost in [false, true] {
            for now_on in [true, false] {
                let mock = Arc::new(MockQmiClient::new(move |msg_id, req| match msg_id {
                    UIM_GET_SLOTS_STATUS => slots_reply(&[(2, 1, true)]),
                    UIM_OPEN_LOGICAL_CHANNEL => {
                        let mut w = TlvWriter::new();
                        w.push_u8(0x10, 1);
                        let mut out = parse_tlvs(&make_result_ok_tlv())?;
                        out.extend(parse_tlvs(&w.finish())?);
                        Ok(out)
                    }
                    UIM_CLOSE_LOGICAL_CHANNEL => parse_tlvs(&make_result_ok_tlv()),
                    UIM_SEND_APDU => {
                        let parsed = parse_tlvs(req)?;
                        let data = &find_tlv(&parsed, 0x02).unwrap()[2 + 5..];
                        if data.starts_with(&[0xBF, 0x31]) {
                            if lost {
                                return Err(QmiError::Timeout);
                            }
                            let mut r = asn1::encode_tlv(asn1::TAG_ENABLE_PROFILE, &asn1::encode_uint(0x80, 0));
                            r.extend_from_slice(&[0x91, 0x0B]);
                            let mut buf = (r.len() as u16).to_le_bytes().to_vec();
                            buf.extend_from_slice(&r);
                            let mut w = TlvWriter::new();
                            w.push_bytes(0x10, &buf)?;
                            let mut out = parse_tlvs(&make_result_ok_tlv())?;
                            out.extend(parse_tlvs(&w.finish())?);
                            return Ok(out);
                        }
                        let mut p = asn1::encode_tlv(asn1::TAG_ICCID_OR_EID, &asn1::encode_bcd_iccid(iccid).unwrap());
                        p.extend_from_slice(&asn1::encode_uint(asn1::TAG_PROFILE_STATE, u64::from(now_on)));
                        wrap_apdu_ok(&asn1::encode_tlv(
                            asn1::TAG_GET_PROFILES_INFO,
                            &asn1::encode_tlv(0xA0, &asn1::encode_tlv(asn1::TAG_PROFILE_INFO, &p)),
                        ))
                    }
                    other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
                }));
                let guard = Arc::new(Mutex::new(())).lock_owned().await;
                let res = esim_toggle_inner(mock, None, iccid, true, true, guard).await;
                assert_eq!(res.is_ok(), !lost || now_on, "lost={lost} now_on={now_on}");
            }
        }
    }

    #[tokio::test]
    async fn simless_slot_returns_euicc_present_false_cleanly() {
        let mock = Arc::new(MockQmiClient::new(|msg_id, _| match msg_id {
            UIM_GET_SLOTS_STATUS => {
                slots_reply(&[(1, 1, false)])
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
        assert_eq!(res.pending_notifications, None);
    }

    #[tokio::test]
    async fn non_euicc_usim_returns_euicc_present_false_with_reason() {
        let mock = Arc::new(MockQmiClient::new(|msg_id, _| match msg_id {
            UIM_GET_SLOTS_STATUS => {
                slots_reply(&[(2, 1, false), (1, 0, false)])
            }
            // What both gateways answer for an ordinary SIM.
            UIM_OPEN_LOGICAL_CHANNEL => parse_tlvs(&make_result_err_tlv(0x0050)),
            other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
        }));

        let res = esim_status_with_client(mock, None).await;
        assert_eq!(res.status, "ok");
        assert!(!res.euicc_present);
        assert_eq!(res.slot, 1);
        assert!(res.reason.as_deref().unwrap_or("").contains("ordinary SIM"));
        assert_eq!(res.slots.len(), 2);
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
                // An ordinary SIM in slot 1, and the eSIM card in use in slot 2.
                slots_reply(&[(2, 0, false), (2, 1, true)])
            }
            UIM_OPEN_LOGICAL_CHANNEL => {
                // The card in use is always logical slot 1 on this modem.
                assert_eq!(find_tlv(&parse_tlvs(req)?, 0x01), Some(&[1u8][..]));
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
        assert_eq!(status.pending_notifications, Some(1));
        assert_eq!(status.slot, 2);
        assert!(status.slots[1].euicc && status.slots[1].active && !status.slots[0].active);

        let en = esim_toggle_inner(mock.clone(), Some(2), iccid, true, true, esim_op_lock().await)
            .await
            .unwrap();
        assert_eq!((en.action, en.slot), ("enable", 2));
        assert_eq!(en.refresh, Some(true));

        let dis = esim_toggle_inner(mock.clone(), Some(2), iccid, true, false, esim_op_lock().await)
            .await
            .unwrap();
        assert_eq!(dis.action, "disable");

        let nick = esim_set_nickname_with_client(mock.clone(), Some(2), iccid, "Backup")
            .await
            .unwrap();
        assert_eq!(nick.nickname.as_deref(), Some("Backup"));

        // The ordinary SIM waiting in slot 1 is never touched by mistake.
        let other = esim_set_nickname_with_client(mock.clone(), Some(1), iccid, "Backup").await.unwrap_err();
        assert!(matches!(&other, EsimOpError::Unavailable(m) if m.contains("not in use")), "{other}");

        let del_err = esim_delete_with_client(mock.clone(), Some(2), iccid, false)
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
            esim_download_with_imei(EsimDownloadReq {
                activation_code: "LPA:1$127.0.0.1$MATCH".into(),
                confirmation_code: None,
                slot: Some(1),
            }, None)
            .await,
            Err(EsimOpError::BadRequest(_))
        ));
        assert!(matches!(
            esim_download_with_imei(EsimDownloadReq {
                activation_code: "LPA:1$smdp.example.com$MATCH$$1".into(),
                confirmation_code: None,
                slot: Some(1),
            }, None)
            .await,
            Err(EsimOpError::BadRequest(_))
        ));
    }
}
