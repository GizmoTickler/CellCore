//! Optional RFC 6238 TOTP step-up MFA for high-impact CellCore operations.
//!
//! Pure-Rust HMAC-SHA1 (default) and HMAC-SHA256 via `ring::hmac`, RFC 4648
//! Base32 encoding/decoding, ±1 30-second step tolerance with strict replay
//! rejection (`last_used_step`), and 8 single-use SHA-256-hashed recovery codes
//! persisted `0600` in `/etc/cellcore/totp.json`.

use std::{
    collections::HashMap,
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    auth::{constant_time_eq, now_secs},
    http::{HttpCtx, extract_session_token},
    state::{atomic_write, load_json_or_default},
};

pub const TOTP_STATE_PATH: &str = "/etc/cellcore/totp.json";
pub const TOTP_HEADER: &str = "x-cellcore-totp";
pub const TOTP_PERIOD_SECS: u64 = 30;
pub const TOTP_DIGITS: u32 = 6;
pub const STEP_UP_TTL_SECS: u64 = 600; // 10 minutes
pub const RECOVERY_CODE_COUNT: usize = 8;
const MAX_ELEVATED_SESSIONS: usize = 64;

/// Routes that require TOTP step-up verification when TOTP is armed.
const STEP_UP_POST_PATHS: &[&str] = &[
    "/api/v1/modem/imei",
    "/api/v1/modem/at",
    "/api/v1/system/firmware-ab/flash",
    "/api/v1/system/firmware-ab/switch",
    "/api/v1/system/factory-reset",
];

static TOTP_FILE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static ELEVATED_SESSIONS: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();

fn file_lock() -> &'static Mutex<()> {
    TOTP_FILE_LOCK.get_or_init(|| Mutex::new(()))
}

fn elevated_map() -> &'static Mutex<HashMap<String, Instant>> {
    ELEVATED_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TotpAlgorithm {
    #[default]
    #[serde(rename = "SHA1", alias = "sha1", alias = "HMAC-SHA1")]
    Sha1,
    #[serde(rename = "SHA256", alias = "sha256", alias = "HMAC-SHA256")]
    Sha256,
}

impl TotpAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TotpConfig {
    pub enabled: bool,
    pub pending: bool,
    pub secret_b32: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u32,
    pub period_secs: u64,
    pub last_used_step: Option<u64>,
    pub recovery_code_hashes: Vec<String>,
    pub enrolled_at: Option<u64>,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pending: false,
            secret_b32: String::new(),
            algorithm: TotpAlgorithm::Sha1,
            digits: TOTP_DIGITS,
            period_secs: TOTP_PERIOD_SECS,
            last_used_step: None,
            recovery_code_hashes: Vec::new(),
            enrolled_at: None,
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 4648 Base32 & RFC 6238 TOTP primitives
// ---------------------------------------------------------------------------

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encode raw bytes as unpadded uppercase RFC 4648 Base32.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decode RFC 4648 Base32 (case-insensitive, ignoring whitespace, `-`, and `=` padding).
pub fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for ch in input.bytes() {
        if ch.is_ascii_whitespace() || ch == b'-' || ch == b'=' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => ch.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return Err("invalid Base32 character".into()),
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err("empty Base32 secret".into());
    }
    Ok(out)
}

/// Compute an RFC 4226 / RFC 6238 HOTP/TOTP code for a given time-step counter.
pub fn totp_code_for_step(secret: &[u8], step: u64, digits: u32, alg: TotpAlgorithm) -> u32 {
    let key = match alg {
        TotpAlgorithm::Sha1 => hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret),
        TotpAlgorithm::Sha256 => hmac::Key::new(hmac::HMAC_SHA256, secret),
    };
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let bytes = tag.as_ref();
    let offset = (bytes[bytes.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(bytes[offset]) & 0x7f) << 24)
        | (u32::from(bytes[offset + 1]) << 16)
        | (u32::from(bytes[offset + 2]) << 8)
        | u32::from(bytes[offset + 3]);
    let modulo = 10u32.pow(digits.clamp(6, 9));
    binary % modulo
}

/// Compute an RFC 6238 TOTP code at `unix_secs` with `step_secs` (normally 30s).
#[cfg_attr(not(test), allow(dead_code))]
pub fn totp_code_at(secret: &[u8], unix_secs: u64, step_secs: u64, digits: u32, alg: TotpAlgorithm) -> u32 {
    let period = step_secs.max(1);
    totp_code_for_step(secret, unix_secs / period, digits, alg)
}

pub fn format_totp(code: u32, digits: u32) -> String {
    let width = digits.clamp(6, 9) as usize;
    format!("{code:0width$}")
}

fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn hash_recovery_code(code: &str) -> String {
    let norm = normalize_recovery_code(code);
    hex::encode(Sha256::digest(norm.as_bytes()))
}

fn generate_recovery_codes() -> Result<(Vec<String>, Vec<String>), String> {
    let mut plain = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let mut raw = [0u8; 4];
        getrandom::getrandom(&mut raw).map_err(|e| format!("getrandom failed: {e}"))?;
        let hex_upper = hex::encode_upper(raw);
        let formatted = format!("{}-{}", &hex_upper[..4], &hex_upper[4..]);
        hashes.push(hash_recovery_code(&formatted));
        plain.push(formatted);
    }
    Ok((plain, hashes))
}

fn load_totp_config() -> TotpConfig {
    load_json_or_default(TOTP_STATE_PATH)
}

fn save_totp_config(cfg: &TotpConfig) -> Result<(), String> {
    let raw = serde_json::to_vec_pretty(cfg).map_err(|e| format!("serialize totp config: {e}"))?;
    atomic_write(Path::new(TOTP_STATE_PATH), &raw, 0o600)
}

/// Outcome of verifying a presented TOTP or recovery code against a [`TotpConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMatch {
    /// Matched a TOTP code at this exact 30s time step.
    TotpStep(u64),
    /// Matched and consumed a single-use recovery code.
    RecoveryCode,
}

/// Verify `code` against `cfg` at `unix_secs` with ±1 step window, enforcing the
/// replay-step guard (`last_used_step`) and single-use recovery code consumption.
pub fn verify_code_against_config(
    cfg: &mut TotpConfig,
    code: &str,
    unix_secs: u64,
    allow_recovery: bool,
) -> Result<VerifyMatch, &'static str> {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return Err("Empty TOTP code");
    }

    let digits = cfg.digits.clamp(6, 8);
    let numeric_only: String = trimmed.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if numeric_only.len() == digits as usize && numeric_only.bytes().all(|b| b.is_ascii_digit()) {
        let secret = base32_decode(&cfg.secret_b32).map_err(|_| "Stored TOTP secret is invalid")?;
        let period = cfg.period_secs.max(1);
        let cur_step = unix_secs / period;
        let candidates = [cur_step.saturating_sub(1), cur_step, cur_step.saturating_add(1)];
        for step in candidates {
            let expected = format_totp(totp_code_for_step(&secret, step, digits, cfg.algorithm), digits);
            if constant_time_eq(&numeric_only, &expected) {
                if cfg.last_used_step.is_some_and(|prev| step <= prev) {
                    return Err("TOTP code already used (replay rejected)");
                }
                cfg.last_used_step = Some(step);
                return Ok(VerifyMatch::TotpStep(step));
            }
        }
        return Err("Invalid TOTP code");
    }

    if allow_recovery {
        let presented_hash = hash_recovery_code(trimmed);
        if let Some(pos) = cfg
            .recovery_code_hashes
            .iter()
            .position(|stored| constant_time_eq(stored, &presented_hash))
        {
            cfg.recovery_code_hashes.remove(pos);
            return Ok(VerifyMatch::RecoveryCode);
        }
    }

    Err("Invalid TOTP or recovery code")
}

// ---------------------------------------------------------------------------
// Per-session 10-minute step-up elevation cache & middleware integration
// ---------------------------------------------------------------------------

pub fn stamp_session_elevated(session_token: &str) {
    let now = Instant::now();
    let ttl = Duration::from_secs(STEP_UP_TTL_SECS);
    let mut map = elevated_map().lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, stamped| now.saturating_duration_since(*stamped) < ttl);
    if !map.contains_key(session_token)
        && map.len() >= MAX_ELEVATED_SESSIONS
        && let Some(oldest) = map.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
    map.insert(session_token.to_string(), now);
}

pub fn is_session_elevated(session_token: &str) -> bool {
    let now = Instant::now();
    let ttl = Duration::from_secs(STEP_UP_TTL_SECS);
    let mut map = elevated_map().lock().unwrap_or_else(|e| e.into_inner());
    match map.get(session_token).copied() {
        Some(stamped) if now.saturating_duration_since(stamped) < ttl => true,
        Some(_) => {
            map.remove(session_token);
            false
        }
        None => false,
    }
}

pub fn clear_all_elevated() {
    elevated_map().lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// True when TOTP step-up MFA is armed on this device.
#[allow(dead_code)]
pub fn is_totp_armed() -> bool {
    let cfg = load_totp_config();
    cfg.enabled && !cfg.secret_b32.is_empty()
}

/// True when `(method, path)` is a high-impact route protected by TOTP step-up
/// whenever TOTP is armed.
pub fn is_step_up_required_path(method: &Method, path: &str, _body_hint: Option<&str>) -> bool {
    *method == Method::POST && STEP_UP_POST_PATHS.contains(&path)
}

/// Verify that the caller satisfies TOTP step-up requirements:
/// - Always `Ok(())` when TOTP is not armed.
/// - `Ok(())` when `session_token` holds a fresh 10-minute elevated stamp.
/// - `Ok(())` when `X-CellCore-Totp` carries a valid, non-replayed TOTP code
///   or single-use recovery code (also stamping `session_token` as elevated).
/// - Otherwise `Err(())`.
pub fn verify_step_up(headers: &HeaderMap, session_token: Option<&str>) -> Result<(), ()> {
    let _g = file_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = load_totp_config();
    if !cfg.enabled || cfg.secret_b32.is_empty() {
        return Ok(());
    }
    if session_token.is_some_and(is_session_elevated) {
        return Ok(());
    }
    let Some(presented) = headers
        .get(TOTP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(());
    };
    verify_code_against_config(&mut cfg, presented, now_secs(), true).map_err(|_| ())?;
    if save_totp_config(&cfg).is_err() {
        return Err(());
    }
    if let Some(tok) = session_token {
        stamp_session_elevated(tok);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Axum HTTP handlers (`/api/v1/auth/totp/*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TotpSetupReq {
    pub algorithm: Option<TotpAlgorithm>,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpVerifyReq {
    pub code: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TotpDisableReq {
    pub code: Option<String>,
}

fn json_error(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "status": "error", "error": msg }))).into_response()
}

fn url_encode_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `GET /api/v1/auth/totp/status`
pub async fn get_totp_status(State(_ctx): State<HttpCtx>, headers: HeaderMap) -> Response {
    let cfg = load_totp_config();
    let step_up_active = extract_session_token(&headers).is_some_and(|t| is_session_elevated(&t));
    Json(serde_json::json!({
        "status": "ok",
        "enabled": cfg.enabled,
        "pending": cfg.pending,
        "algorithm": cfg.algorithm.as_str(),
        "digits": cfg.digits,
        "periodSecs": cfg.period_secs,
        "recoveryCodesRemaining": cfg.recovery_code_hashes.len(),
        "enrolledAt": cfg.enrolled_at,
        "stepUpActive": step_up_active,
        "stepUpTtlSecs": STEP_UP_TTL_SECS,
    }))
    .into_response()
}

/// `POST /api/v1/auth/totp/setup`
pub async fn post_totp_setup(
    State(ctx): State<HttpCtx>,
    body: Option<Json<TotpSetupReq>>,
) -> Response {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let alg = req.algorithm.unwrap_or(TotpAlgorithm::Sha1);
    let issuer = req
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or("CellCore");
    let account = req
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or("root");

    let mut secret_bytes = [0u8; 20];
    if let Err(e) = getrandom::getrandom(&mut secret_bytes) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("RNG error: {e}"));
    }
    let secret_b32 = base32_encode(&secret_bytes);
    let (plain_codes, hashed_codes) = match generate_recovery_codes() {
        Ok(pair) => pair,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };

    let write_res = {
        let _g = file_lock().lock().unwrap_or_else(|e| e.into_inner());
        let existing = load_totp_config();
        if existing.enabled {
            return json_error(
                StatusCode::CONFLICT,
                "TOTP is already enabled; disable it before enrolling a new secret",
            );
        }
        let cfg = TotpConfig {
            enabled: false,
            pending: true,
            secret_b32: secret_b32.clone(),
            algorithm: alg,
            digits: TOTP_DIGITS,
            period_secs: TOTP_PERIOD_SECS,
            last_used_step: None,
            recovery_code_hashes: hashed_codes,
            enrolled_at: None,
        };
        save_totp_config(&cfg)
    };
    if let Err(e) = write_res {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }

    let label = format!("{}:{}", url_encode_label(issuer), url_encode_label(account));
    let otpauth_uri = format!(
        "otpauth://totp/{label}?secret={secret_b32}&issuer={}&algorithm={}&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}",
        url_encode_label(issuer),
        alg.as_str(),
    );
    ctx.app.push_daemon_log("TOTP step-up setup initiated (pending verification)");
    Json(serde_json::json!({
        "status": "ok",
        "secret": secret_b32,
        "otpauthUri": otpauth_uri,
        "algorithm": alg.as_str(),
        "digits": TOTP_DIGITS,
        "periodSecs": TOTP_PERIOD_SECS,
        "recoveryCodes": plain_codes,
    }))
    .into_response()
}

/// `POST /api/v1/auth/totp/verify`
pub async fn post_totp_verify(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    Json(req): Json<TotpVerifyReq>,
) -> Response {
    let session_tok = extract_session_token(&headers);
    let outcome = {
        let _g = file_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = load_totp_config();
        if cfg.secret_b32.is_empty() || (!cfg.enabled && !cfg.pending) {
            return json_error(StatusCode::BAD_REQUEST, "TOTP is not configured");
        }
        let was_pending = cfg.pending && !cfg.enabled;
        let matched = match verify_code_against_config(&mut cfg, &req.code, now_secs(), !was_pending) {
            Ok(m) => m,
            Err(why) => return json_error(StatusCode::FORBIDDEN, why),
        };
        if was_pending {
            cfg.enabled = true;
            cfg.pending = false;
            cfg.enrolled_at = Some(now_secs());
        }
        if let Err(e) = save_totp_config(&cfg) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        (matched, was_pending, cfg.recovery_code_hashes.len())
    };

    if let Some(tok) = session_tok.as_deref() {
        stamp_session_elevated(tok);
    }
    let (matched, newly_armed, remaining) = outcome;
    if newly_armed {
        ctx.app.push_daemon_log("TOTP step-up MFA armed and verified");
    }
    Json(serde_json::json!({
        "status": "ok",
        "enabled": true,
        "stepUpActive": session_tok.is_some(),
        "usedRecoveryCode": matched == VerifyMatch::RecoveryCode,
        "recoveryCodesRemaining": remaining,
    }))
    .into_response()
}

/// `POST /api/v1/auth/totp/disable`
pub async fn post_totp_disable(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    Json(req): Json<TotpDisableReq>,
) -> Response {
    let header_code = headers
        .get(TOTP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let code = req
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(header_code);

    {
        let _g = file_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = load_totp_config();
        if cfg.enabled {
            let Some(presented) = code.as_deref() else {
                return json_error(StatusCode::FORBIDDEN, "totp_required");
            };
            if let Err(why) = verify_code_against_config(&mut cfg, presented, now_secs(), true) {
                return json_error(StatusCode::FORBIDDEN, why);
            }
        }
        let reset = TotpConfig::default();
        if let Err(e) = save_totp_config(&reset) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
    }

    clear_all_elevated();
    ctx.app.push_daemon_log("TOTP step-up MFA disabled");
    Json(serde_json::json!({
        "status": "ok",
        "enabled": false,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn rfc6238_appendix_b_sha1_and_sha256_vectors() {
        // RFC 6238 Appendix B: 8-digit TOTP with X=30, T0=0
        let sha1_secret = b"12345678901234567890";
        let sha1_cases = [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (ts, want) in sha1_cases {
            let got = format_totp(totp_code_at(sha1_secret, ts, 30, 8, TotpAlgorithm::Sha1), 8);
            assert_eq!(got, want, "SHA1 ts={ts}");
        }

        let sha256_secret = b"12345678901234567890123456789012";
        let sha256_cases = [
            (59u64, "46119246"),
            (1_111_111_109, "68084774"),
            (1_111_111_111, "67062674"),
            (1_234_567_890, "91819424"),
            (2_000_000_000, "90698825"),
            (20_000_000_000, "77737706"),
        ];
        for (ts, want) in sha256_cases {
            let got = format_totp(totp_code_at(sha256_secret, ts, 30, 8, TotpAlgorithm::Sha256), 8);
            assert_eq!(got, want, "SHA256 ts={ts}");
        }
    }

    #[test]
    fn base32_round_trips_and_rejects_invalid_chars() {
        let secret = b"12345678901234567890";
        let enc = base32_encode(secret);
        assert_eq!(enc, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&enc).unwrap(), secret);
        assert_eq!(base32_decode("gezd-gnbv gy3t qojq gezd gnbv gy3t qojq===").unwrap(), secret);
        assert!(base32_decode("INVALID!1089").is_err());
        assert!(base32_decode("").is_err());
    }

    #[test]
    fn step_window_replay_guard_and_single_use_recovery_codes() {
        let secret = b"12345678901234567890";
        let (plain_codes, hashed_codes) = generate_recovery_codes().unwrap();
        assert_eq!(plain_codes.len(), RECOVERY_CODE_COUNT);
        assert_eq!(hashed_codes.len(), RECOVERY_CODE_COUNT);

        let mut cfg = TotpConfig {
            enabled: true,
            pending: false,
            secret_b32: base32_encode(secret),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period_secs: 30,
            last_used_step: None,
            recovery_code_hashes: hashed_codes,
            enrolled_at: Some(1_700_000_000),
        };

        let now = 1_750_000_000u64;
        let cur_step = now / 30;
        let prev_code = format_totp(totp_code_for_step(secret, cur_step - 1, 6, TotpAlgorithm::Sha1), 6);
        let cur_code = format_totp(totp_code_for_step(secret, cur_step, 6, TotpAlgorithm::Sha1), 6);
        let next_code = format_totp(totp_code_for_step(secret, cur_step + 1, 6, TotpAlgorithm::Sha1), 6);
        let too_old = format_totp(totp_code_for_step(secret, cur_step - 2, 6, TotpAlgorithm::Sha1), 6);

        // -2 step outside ±1 window is rejected
        assert!(verify_code_against_config(&mut cfg, &too_old, now, true).is_err());
        // -1 step succeeds and sets last_used_step
        assert_eq!(
            verify_code_against_config(&mut cfg, &prev_code, now, true),
            Ok(VerifyMatch::TotpStep(cur_step - 1))
        );
        // Replaying -1 step is rejected
        assert!(verify_code_against_config(&mut cfg, &prev_code, now, true).is_err());
        // Current step succeeds
        assert_eq!(
            verify_code_against_config(&mut cfg, &cur_code, now, true),
            Ok(VerifyMatch::TotpStep(cur_step))
        );
        // +1 step succeeds
        assert_eq!(
            verify_code_against_config(&mut cfg, &next_code, now, true),
            Ok(VerifyMatch::TotpStep(cur_step + 1))
        );
        // Earlier step after +1 is rejected as replay
        assert!(verify_code_against_config(&mut cfg, &cur_code, now, true).is_err());

        // Single-use recovery code works once (case/dash insensitive) and is then burned
        let rc_lower = plain_codes[0].to_lowercase().replace('-', "");
        assert_eq!(
            verify_code_against_config(&mut cfg, &rc_lower, now, true),
            Ok(VerifyMatch::RecoveryCode)
        );
        assert_eq!(cfg.recovery_code_hashes.len(), RECOVERY_CODE_COUNT - 1);
        assert!(verify_code_against_config(&mut cfg, &plain_codes[0], now, true).is_err());
    }

    #[test]
    fn step_up_enforcement_paths_and_header_or_session_stamp() {
        assert!(is_step_up_required_path(&Method::POST, "/api/v1/modem/imei", None));
        assert!(is_step_up_required_path(&Method::POST, "/api/v1/modem/at", None));
        assert!(is_step_up_required_path(&Method::POST, "/api/v1/system/firmware-ab/flash", None));
        assert!(is_step_up_required_path(&Method::POST, "/api/v1/system/firmware-ab/switch", None));
        assert!(is_step_up_required_path(&Method::POST, "/api/v1/system/factory-reset", None));
        assert!(!is_step_up_required_path(&Method::GET, "/api/v1/modem/imei", None));
        assert!(!is_step_up_required_path(&Method::POST, "/api/v1/cellular/bands", None));

        let sbx = crate::paths::TestSandbox::new("totp-step-up");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            clear_all_elevated();
            // When TOTP is NOT armed, step-up always passes.
            assert!(verify_step_up(&HeaderMap::new(), Some("sess-1")).is_ok());

            // Arm TOTP on disk (0600).
            let secret = b"12345678901234567890";
            let cfg = TotpConfig {
                enabled: true,
                pending: false,
                secret_b32: base32_encode(secret),
                algorithm: TotpAlgorithm::Sha1,
                digits: 6,
                period_secs: 30,
                last_used_step: None,
                recovery_code_hashes: Vec::new(),
                enrolled_at: Some(now_secs()),
            };
            save_totp_config(&cfg).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(sbx.root.join("etc/cellcore/totp.json"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }

            // Without header or elevated stamp, step-up fails.
            assert!(verify_step_up(&HeaderMap::new(), Some("sess-1")).is_err());

            // With valid X-CellCore-Totp header, step-up passes and stamps the session.
            let code = format_totp(totp_code_at(secret, now_secs(), 30, 6, TotpAlgorithm::Sha1), 6);
            let mut hdrs = HeaderMap::new();
            hdrs.insert(TOTP_HEADER, HeaderValue::from_str(&code).unwrap());
            assert!(verify_step_up(&hdrs, Some("sess-1")).is_ok());

            // Subsequent request on the same session succeeds without the header (10-min window).
            assert!(verify_step_up(&HeaderMap::new(), Some("sess-1")).is_ok());
            // Different session without header still fails.
            assert!(verify_step_up(&HeaderMap::new(), Some("sess-2")).is_err());
            // Replaying the same TOTP code on another session is rejected.
            assert!(verify_step_up(&hdrs, Some("sess-2")).is_err());

            clear_all_elevated();
        });
    }
}
