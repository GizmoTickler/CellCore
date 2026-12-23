//! Pure-Rust RFC 8555 ACME client with HTTP-01 & multi-provider DNS-01 support.
//!
//! Supported issuers:
//! * Let's Encrypt (Production & Staging)
//! * ZeroSSL (with External Account Binding / EAB)
//! * Google Public CA / Google Trust Services (Production & Staging, with EAB)
//! * Custom ACME directory URL (optional EAB)
//!
//! Issued certificates are persisted atomically via `state::atomic_write` to
//! `/etc/ssl/acme/fullchain.pem` (`0644`) and `/etc/ssl/acme/privkey.pem` (`0600`),
//! where `http.rs` hot-reloads TLS automatically with zero daemon restart.

pub mod dns;

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{Json, extract::State, http::StatusCode, response::{IntoResponse, Response}};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use crate::{
    admin::exec::{ExecOpts, run},
    http::HttpCtx,
    state::atomic_write,
};

use self::dns::{DnsProvider, cleanup_txt, decode_base64_std, hmac_sha256, present_txt};

pub const ACME_CONFIG_PATH: &str = "/etc/cellcore/acme.json";
pub const ACME_STATE_DIR: &str = "/etc/cellcore/acme";
pub const ACME_CERT_PATH: &str = "/etc/ssl/acme/fullchain.pem";
pub const ACME_KEY_PATH: &str = "/etc/ssl/acme/privkey.pem";
const ACME_HTTP_TIMEOUT_SECS: u64 = 25;

/// In-memory HTTP-01 challenge map (`token -> key_authorization`), read by port `:80`.
static HTTP01_CHALLENGES: OnceLock<Arc<RwLock<HashMap<String, String>>>> = OnceLock::new();
/// Prevents concurrent issuance runs from stepping on each other.
static ISSUE_LOCK: OnceLock<Arc<Mutex<()>>> = OnceLock::new();
/// Serializes read-modify-write updates to `/etc/cellcore/acme.json` so background
/// issuance never overwrites concurrent user config edits or resets.
static CONFIG_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
/// Bumped by `reset_acme_cert_and_disable` so an in-flight issuance never resurrects
/// a deleted certificate or re-enables ACME after a concurrent reset.
static RESET_EPOCH: AtomicU64 = AtomicU64::new(0);
/// In-memory runtime progress / last error status.
static RUNTIME_STATUS: OnceLock<RwLock<AcmeRunState>> = OnceLock::new();

pub fn http01_registry() -> &'static Arc<RwLock<HashMap<String, String>>> {
    HTTP01_CHALLENGES.get_or_init(|| Arc::new(RwLock::new(HashMap::new())))
}

pub async fn lookup_http01_token(token: &str) -> Option<String> {
    if token.is_empty()
        || token.len() > 128
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    http01_registry().read().await.get(token).cloned()
}

fn issue_lock() -> &'static Arc<Mutex<()>> {
    ISSUE_LOCK.get_or_init(|| Arc::new(Mutex::new(())))
}

fn config_lock() -> &'static std::sync::Mutex<()> {
    CONFIG_LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

fn run_state() -> &'static RwLock<AcmeRunState> {
    RUNTIME_STATUS.get_or_init(|| RwLock::new(AcmeRunState::default()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AcmeIssuer {
    Letsencrypt,
    LetsencryptStaging,
    Zerossl,
    /// Google Trust Services (Google Public CA). The default issuer; needs
    /// External Account Binding credentials from a Google Cloud project.
    #[default]
    Google,
    GoogleStaging,
    Custom,
}

impl AcmeIssuer {
    pub fn directory_url(self, custom_url: &str) -> Result<String, String> {
        match self {
            Self::Letsencrypt => Ok("https://acme-v02.api.letsencrypt.org/directory".into()),
            Self::LetsencryptStaging => Ok("https://acme-staging-v02.api.letsencrypt.org/directory".into()),
            Self::Zerossl => Ok("https://acme.zerossl.com/v2/DV90".into()),
            Self::Google => Ok("https://dv.acme-v02.api.pki.goog/directory".into()),
            Self::GoogleStaging => Ok("https://dv.acme-v02.test-api.pki.goog/directory".into()),
            Self::Custom => {
                let u = custom_url.trim();
                if u.starts_with("https://") && u.len() <= 256 {
                    Ok(u.to_string())
                } else {
                    Err("Custom ACME directory URL must start with https://".into())
                }
            }
        }
    }

    pub fn requires_eab(self) -> bool {
        matches!(self, Self::Zerossl | Self::Google | Self::GoogleStaging)
    }

    pub fn key_tag(self) -> &'static str {
        match self {
            Self::Letsencrypt => "letsencrypt",
            Self::LetsencryptStaging => "letsencrypt_staging",
            Self::Zerossl => "zerossl",
            Self::Google => "google",
            Self::GoogleStaging => "google_staging",
            Self::Custom => "custom",
        }
    }
}

/// Key type of the certificate (the key in the CSR and in `privkey.pem`).
/// It is independent of the ACME account key, which stays P-256 because every
/// CA accepts ES256 account signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CertKeyType {
    /// NIST P-384 (secp384r1), CSR signed with SHA-384. The default.
    #[default]
    #[serde(rename = "p384", alias = "P-384", alias = "ec384", alias = "secp384r1")]
    P384,
    /// NIST P-256 (prime256v1), CSR signed with SHA-256.
    #[serde(rename = "p256", alias = "P-256", alias = "ec256", alias = "prime256v1")]
    P256,
}

impl CertKeyType {
    /// OpenSSL curve name.
    pub fn curve(self) -> &'static str {
        match self {
            Self::P384 => "secp384r1",
            Self::P256 => "prime256v1",
        }
    }

    /// OpenSSL digest flag used to sign the CSR (matched to the curve size).
    pub fn digest_flag(self) -> &'static str {
        match self {
            Self::P384 => "-sha384",
            Self::P256 => "-sha256",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::P384 => "ECDSA P-384",
            Self::P256 => "ECDSA P-256",
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::P384 => "p384",
            Self::P256 => "p256",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "p384" | "p-384" | "ec384" | "secp384r1" => Ok(Self::P384),
            "p256" | "p-256" | "ec256" | "prime256v1" => Ok(Self::P256),
            other => Err(format!("unknown key type {other:?} (expected p384 or p256)")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationMethod {
    #[default]
    Dns01,
    Http01,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AcmeConfig {
    pub enabled: bool,
    pub issuer: AcmeIssuer,
    /// Certificate key type; a config written before this field existed
    /// gets the default (P-384) at its next issuance or renewal.
    pub key_type: CertKeyType,
    pub custom_directory_url: String,
    pub email: String,
    pub domains: Vec<String>,
    pub validation: ValidationMethod,
    pub eab_kid: String,
    pub eab_hmac_key: String,
    pub dns_provider: DnsProvider,
    pub dns_credentials: HashMap<String, String>,
    pub propagation_seconds: u64,
    pub renew_before_days: u32,
    pub account_urls: HashMap<String, String>,
    /// The contact address each of those accounts was last given.
    pub account_contacts: HashMap<String, String>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: AcmeIssuer::Google,
            key_type: CertKeyType::P384,
            custom_directory_url: String::new(),
            email: String::new(),
            domains: Vec::new(),
            validation: ValidationMethod::Dns01,
            eab_kid: String::new(),
            eab_hmac_key: String::new(),
            dns_provider: DnsProvider::Cloudflare,
            dns_credentials: HashMap::new(),
            propagation_seconds: 30,
            renew_before_days: 30,
            account_urls: HashMap::new(),
            account_contacts: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AcmeRunState {
    pub running: bool,
    pub last_attempt_ts: Option<u64>,
    pub last_success_ts: Option<u64>,
    pub last_error: Option<String>,
    pub last_message: Option<String>,
    pub log: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveCertInfo {
    pub source: String,
    pub path: String,
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: Option<i64>,
    /// Public-key algorithm of the leaf, e.g. "ECDSA P-384" or "RSA-2048".
    pub key_type: String,
}

pub fn load_config() -> AcmeConfig {
    crate::state::load_json_or_default(ACME_CONFIG_PATH)
}

pub fn save_config(cfg: &AcmeConfig) -> Result<(), String> {
    let raw = serde_json::to_vec_pretty(cfg).map_err(|e| format!("serialize acme config: {e}"))?;
    atomic_write(Path::new(ACME_CONFIG_PATH), &raw, 0o600)
}

/// Atomically re-read `/etc/cellcore/acme.json` under `CONFIG_LOCK`, apply `f`, and save.
pub(crate) fn update_config_locked<F, R>(f: F) -> Result<R, String>
where
    F: FnOnce(&mut AcmeConfig) -> Result<R, String>,
{
    let _g = config_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = load_config();
    let res = f(&mut cfg)?;
    save_config(&cfg)?;
    Ok(res)
}

/// Persist ONLY a single `account_urls` cache entry onto the latest on-disk config,
/// never overwriting concurrent user edits or resets made while issuance was running.
pub(crate) fn persist_account_url_update(
    acct_cache_key: &str,
    url: Option<&str>,
) -> Result<(), String> {
    update_config_locked(|cur| {
        match url {
            Some(u) => {
                cur.account_urls.insert(acct_cache_key.to_string(), u.to_string());
            }
            None => {
                cur.account_urls.remove(acct_cache_key);
            }
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Base64URL + JWS ES256 / EAB HS256 helpers (RFC 7515, RFC 7638, RFC 8555)
// ---------------------------------------------------------------------------

pub fn b64url(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8) | u32::from(data[i + 2]);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = u32::from(data[i]) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

/// Convert ASN.1 DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`) to fixed 64-byte P1363 `r || s`.
pub fn der_sig_to_p1363(der: &[u8]) -> Result<[u8; 64], String> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err("invalid DER ECDSA signature header".into());
    }
    let mut idx = 2usize;
    if der[1] & 0x80 != 0 {
        let nbytes = (der[1] & 0x7f) as usize;
        idx = 2 + nbytes;
    }
    let read_int = |pos: &mut usize| -> Result<[u8; 32], String> {
        if *pos + 2 > der.len() || der[*pos] != 0x02 {
            return Err("expected DER INTEGER".into());
        }
        let len = der[*pos + 1] as usize;
        *pos += 2;
        if *pos + len > der.len() {
            return Err("truncated DER INTEGER".into());
        }
        let slice = &der[*pos..*pos + len];
        *pos += len;
        let trimmed = slice.iter().position(|&b| b != 0).map_or(&slice[slice.len()..], |p| &slice[p..]);
        if trimmed.len() > 32 {
            return Err("DER INTEGER exceeds 32 bytes for P-256".into());
        }
        let mut out = [0u8; 32];
        out[32 - trimmed.len()..].copy_from_slice(trimmed);
        Ok(out)
    };
    let r = read_int(&mut idx)?;
    let s = read_int(&mut idx)?;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r);
    sig[32..].copy_from_slice(&s);
    Ok(sig)
}

/// Canonical RFC 7638 JWK JSON and SHA-256 thumbprint for a P-256 `(x, y)` public point.
pub fn p256_jwk_and_thumbprint(x: &[u8; 32], y: &[u8; 32]) -> (serde_json::Value, String) {
    let xb = b64url(x);
    let yb = b64url(y);
    // Keys MUST be in lexicographical order for RFC 7638 thumbprint.
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{xb}","y":"{yb}"}}"#);
    let thumb = b64url(&Sha256::digest(canonical.as_bytes()));
    let jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": xb,
        "y": yb,
    });
    (jwk, thumb)
}

/// Build an RFC 8555 Section 7.3.4 External Account Binding (EAB) JWS object using HS256.
pub fn build_eab_jws(
    eab_kid: &str,
    eab_hmac_b64: &str,
    new_account_url: &str,
    account_jwk: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let hmac_key = decode_base64_std(eab_hmac_b64.trim())?;
    let protected = serde_json::json!({
        "alg": "HS256",
        "kid": eab_kid.trim(),
        "url": new_account_url,
    });
    let prot_b64 = b64url(protected.to_string().as_bytes());
    let pay_b64 = b64url(account_jwk.to_string().as_bytes());
    let signing_input = format!("{prot_b64}.{pay_b64}");
    let mac = hmac_sha256(&hmac_key, signing_input.as_bytes());
    Ok(serde_json::json!({
        "protected": prot_b64,
        "payload": pay_b64,
        "signature": b64url(&mac),
    }))
}

async fn ensure_account_key(key_path: &Path) -> Result<([u8; 32], [u8; 32]), String> {
    if !key_path.exists() {
        let out = run(
            "openssl",
            &["ecparam", "-name", "prime256v1", "-genkey", "-noout"],
            ExecOpts::new(10, 16 * 1024),
        )
        .await?;
        if !out.ok() {
            return Err(format!("generate ACME account key: {}", out.err_summary("openssl")));
        }
        atomic_write(key_path, &out.stdout, 0o600)?;
    }
    let pub_out = run(
        "openssl",
        &["ec", "-in", key_path.to_str().unwrap_or(""), "-pubout", "-outform", "DER"],
        ExecOpts::new(10, 16 * 1024),
    )
    .await?;
    if !pub_out.ok() {
        return Err(format!("read ACME account pubkey: {}", pub_out.err_summary("openssl")));
    }
    let der = &pub_out.stdout;
    if der.len() < 65 || der[der.len() - 65] != 0x04 {
        return Err("unexpected P-256 SubjectPublicKeyInfo DER layout".into());
    }
    let pt = &der[der.len() - 64..];
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&pt[..32]);
    y.copy_from_slice(&pt[32..]);
    Ok((x, y))
}

async fn sign_es256(key_path: &Path, input: &[u8]) -> Result<String, String> {
    let out = run(
        "openssl",
        &["dgst", "-sha256", "-sign", key_path.to_str().unwrap_or("")],
        ExecOpts::new(10, 16 * 1024).stdin(input.to_vec()),
    )
    .await?;
    if !out.ok() {
        return Err(format!("ES256 sign failed: {}", out.err_summary("openssl")));
    }
    let sig = der_sig_to_p1363(&out.stdout)?;
    Ok(b64url(&sig))
}

async fn generate_domain_key_and_csr_der(
    domains: &[String],
    key_type: CertKeyType,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    static CSR_SEQ: AtomicU64 = AtomicU64::new(0);
    let key_out = run(
        "openssl",
        &["ecparam", "-name", key_type.curve(), "-genkey", "-noout"],
        ExecOpts::new(10, 16 * 1024),
    )
    .await?;
    if !key_out.ok() {
        return Err(format!("generate cert private key: {}", key_out.err_summary("openssl")));
    }
    let tmp_dir = PathBuf::from(crate::paths::p("/tmp/cellcore"));
    let _ = fs::create_dir_all(&tmp_dir);
    let tmp_key = tmp_dir.join(format!(
        "acme-domain-{}-{}-{}.key",
        std::process::id(),
        crate::auth::now_secs(),
        CSR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    atomic_write(&tmp_key, &key_out.stdout, 0o600)?;

    let cn = domains.first().map(String::as_str).unwrap_or("cellcore.local");
    let san_list = domains
        .iter()
        .map(|d| format!("DNS:{d}"))
        .collect::<Vec<_>>()
        .join(",");
    let subj = format!("/CN={cn}");
    let san_ext = format!("subjectAltName={san_list}");

    let csr_out = run(
        "openssl",
        &[
            "req",
            "-new",
            key_type.digest_flag(),
            "-key",
            tmp_key.to_str().unwrap_or(""),
            "-subj",
            &subj,
            "-addext",
            &san_ext,
            "-outform",
            "DER",
        ],
        ExecOpts::new(10, 64 * 1024),
    )
    .await;
    let _ = fs::remove_file(&tmp_key);
    let csr = csr_out?;
    if !csr.ok() || csr.stdout.is_empty() {
        return Err(format!("generate CSR failed: {}", csr.err_summary("openssl")));
    }
    Ok((key_out.stdout, csr.stdout))
}

// ---------------------------------------------------------------------------
// ACME HTTPS transport (via curl with header capture for Replay-Nonce & Location)
// ---------------------------------------------------------------------------

struct AcmeHttpResp {
    status: u16,
    nonce: Option<String>,
    location: Option<String>,
    body: String,
}

fn curl_esc(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

async fn acme_http(method: &str, url: &str, body: Option<&str>) -> Result<AcmeHttpResp, String> {
    let hdr_file = PathBuf::from(crate::paths::p("/tmp/cellcore"))
        .join(format!("acme-hdr-{}-{}.txt", std::process::id(), crate::auth::now_secs()));
    let _ = fs::create_dir_all(hdr_file.parent().unwrap_or(Path::new("/tmp")));
    let mut cfg = format!(
        "url = {}\nrequest = {}\nsilent\nshow-error\nmax-time = {ACME_HTTP_TIMEOUT_SECS}\nproto = \"=https\"\ndump-header = {}\nheader = \"User-Agent: CellCore/1.0.0\"\nwrite-out = \"\\n%{{http_code}}\"\n",
        curl_esc(url),
        curl_esc(method),
        curl_esc(hdr_file.to_str().unwrap_or("/tmp/acme-hdr.txt")),
    );
    if method == "HEAD" {
        cfg.push_str("head\n");
    }
    if let Some(b) = body {
        cfg.push_str("header = \"Content-Type: application/jose+json\"\n");
        cfg.push_str(&format!("data-raw = {}\n", curl_esc(b)));
    }
    let out = run(
        "curl",
        &["-q", "-K", "-"],
        ExecOpts::new(ACME_HTTP_TIMEOUT_SECS + 4, 512 * 1024).stdin(cfg.into_bytes()),
    )
    .await;
    let hdr_raw = fs::read_to_string(&hdr_file).unwrap_or_default();
    let _ = fs::remove_file(&hdr_file);
    let out = out?;
    if !out.ok() {
        return Err(out.err_summary("acme-http"));
    }

    let mut nonce = None;
    let mut location = None;
    for line in hdr_raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "replay-nonce" && !val.is_empty() {
                nonce = Some(val);
            } else if kl == "location" && !val.is_empty() {
                location = Some(val);
            }
        }
    }

    let raw = out.stdout_str();
    let (resp_body, code_str) = raw.rsplit_once('\n').unwrap_or(("", raw.trim()));
    let status: u16 = code_str.trim().parse().unwrap_or(0);
    Ok(AcmeHttpResp {
        status,
        nonce,
        location,
        body: resp_body.to_string(),
    })
}

pub(crate) fn is_acme_bad_nonce(status: u16, body: &str) -> bool {
    status == 400 && body.contains("urn:ietf:params:acme:error:badNonce")
}

pub(crate) fn is_acme_account_not_found(status: u16, body: &str) -> bool {
    (status == 400 || status == 404)
        && body.contains("urn:ietf:params:acme:error:accountDoesNotExist")
}

async fn post_jws(
    key_path: &Path,
    url: &str,
    new_nonce_url: &str,
    nonce: &mut String,
    kid: Option<&str>,
    jwk: Option<&serde_json::Value>,
    payload: Option<&serde_json::Value>,
) -> Result<AcmeHttpResp, String> {
    for attempt in 0..=2u8 {
        let mut protected = serde_json::json!({
            "alg": "ES256",
            "nonce": nonce.as_str(),
            "url": url,
        });
        if let Some(k) = kid {
            protected["kid"] = serde_json::json!(k);
        } else if let Some(j) = jwk {
            protected["jwk"] = j.clone();
        }
        let prot_b64 = b64url(protected.to_string().as_bytes());
        let pay_b64 = match payload {
            Some(p) => b64url(p.to_string().as_bytes()),
            None => String::new(), // POST-as-GET (RFC 8555 §6.3)
        };
        let signing_input = format!("{prot_b64}.{pay_b64}");
        let sig = sign_es256(key_path, signing_input.as_bytes()).await?;
        let body = serde_json::json!({
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": sig,
        })
        .to_string();
        let resp = acme_http("POST", url, Some(&body)).await?;
        if let Some(n) = &resp.nonce {
            *nonce = n.clone();
        }
        if is_acme_bad_nonce(resp.status, &resp.body) && attempt < 2 {
            if resp.nonce.is_none()
                && let Ok(nr) = acme_http("HEAD", new_nonce_url, None).await
                && let Some(fresh) = nr.nonce
            {
                *nonce = fresh;
            }
            append_log(format!(
                "ACME badNonce on {url}; retrying ({}/2) with fresh Replay-Nonce",
                attempt + 1
            ))
            .await;
            continue;
        }
        return Ok(resp);
    }
    unreachable!()
}

// ---------------------------------------------------------------------------
// Active certificate inspection
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
struct CertFileKey {
    path: String,
    mtime: i64,
    mtime_nsec: i64,
    len: u64,
    ino: u64,
}

#[derive(Clone)]
struct CachedCertInspect {
    key: CertFileKey,
    info: ActiveCertInfo,
    not_after_epoch: Option<i64>,
}

static CERT_INSPECT_CACHE: OnceLock<std::sync::Mutex<Option<CachedCertInspect>>> = OnceLock::new();

fn cert_file_key(path: &str) -> Option<CertFileKey> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path).ok()?;
    Some(CertFileKey {
        path: path.to_string(),
        mtime: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
        len: m.len(),
        ino: m.ino(),
    })
}

pub async fn inspect_active_cert() -> ActiveCertInfo {
    let acme_c = crate::paths::p(ACME_CERT_PATH);
    let self_c = crate::paths::p("/etc/cellcore/tls/cert.pem");
    let uhttpd_c = crate::paths::p("/etc/uhttpd.crt");

    let (source, path) = if Path::new(&acme_c).exists() {
        ("acme", acme_c)
    } else if Path::new(&self_c).exists() {
        ("self-signed", self_c)
    } else if Path::new(&uhttpd_c).exists() {
        ("uhttpd", uhttpd_c)
    } else {
        return ActiveCertInfo {
            source: "none".into(),
            ..Default::default()
        };
    };

    let file_key = cert_file_key(&path);
    if let Some(ref key) = file_key {
        let cache = CERT_INSPECT_CACHE.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(g) = cache.lock()
            && let Some(cached) = g.as_ref()
            && cached.key == *key
            && cached.info.source == source
        {
            let mut info = cached.info.clone();
            info.days_remaining = cached
                .not_after_epoch
                .map(|end_epoch| (end_epoch - crate::auth::now_secs() as i64) / 86_400);
            return info;
        }
    }

    let out = match run(
        "openssl",
        &[
            "x509",
            "-in",
            &path,
            "-noout",
            "-subject",
            "-issuer",
            "-dates",
            "-ext",
            "subjectAltName",
        ],
        ExecOpts::new(6, 32 * 1024),
    )
    .await
    {
        Ok(o) if o.ok() => o.stdout_str(),
        _ => {
            return ActiveCertInfo {
                source: source.into(),
                path,
                ..Default::default()
            };
        }
    };

    let mut info = ActiveCertInfo {
        source: source.into(),
        path: path.clone(),
        key_type: crate::http::cert_key_kind_pem_file(Path::new(&path)).label(),
        ..Default::default()
    };
    for line in out.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("subject=") {
            info.subject = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("issuer=") {
            info.issuer = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("notBefore=") {
            info.not_before = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("notAfter=") {
            info.not_after = v.trim().to_string();
        } else if t.contains("DNS:") || t.contains("IP Address:") {
            for part in t.split(',') {
                let p = part.trim();
                if let Some(d) = p.strip_prefix("DNS:") {
                    info.sans.push(d.trim().to_string());
                } else if let Some(ip) = p.strip_prefix("IP Address:") {
                    info.sans.push(ip.trim().to_string());
                }
            }
        }
    }

    // Compute days remaining via parsed notAfter epoch and cache by file stat key
    // so the 5-minute telemetry loop avoids forking `openssl x509` 288x/day.
    let not_after_epoch = parse_openssl_not_after_epoch(&info.not_after).ok();
    if let Some(end_epoch) = not_after_epoch {
        let now = crate::auth::now_secs() as i64;
        info.days_remaining = Some((end_epoch - now) / 86_400);
    }
    if let Some(key) = file_key {
        let cache = CERT_INSPECT_CACHE.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(mut g) = cache.lock() {
            *g = Some(CachedCertInspect {
                key,
                info: info.clone(),
                not_after_epoch,
            });
        }
    }
    info
}

/// Parse OpenSSL ASN1 time string like `Feb 19 12:00:00 2027 GMT` into UTC unix timestamp.
pub fn parse_openssl_not_after_epoch(s: &str) -> Result<i64, String> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 4 {
        return Err("short date".into());
    }
    let mon: i64 = match parts[0] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return Err("unknown month".into()),
    };
    let day: i64 = parts[1].parse().map_err(|_| "bad day")?;
    let hms: Vec<i64> = parts[2]
        .split(':')
        .map(|p| p.parse::<i64>().map_err(|_| "bad time"))
        .collect::<Result<_, _>>()?;
    if hms.len() != 3 {
        return Err("bad hms".into());
    }
    let year: i64 = parts[3].parse().map_err(|_| "bad year")?;
    // Howard Hinnant days_from_civil
    let y = year - i64::from(mon <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = if mon > 2 { mon - 3 } else { mon + 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + hms[0] * 3600 + hms[1] * 60 + hms[2])
}

// ---------------------------------------------------------------------------
// Core RFC 8555 issuance flow
// ---------------------------------------------------------------------------

async fn append_log(msg: impl Into<String>) {
    let s = msg.into();
    eprintln!("cellcored: acme: {s}");
    let mut st = run_state().write().await;
    st.log.push(s);
    if st.log.len() > 80 {
        let drop = st.log.len() - 80;
        st.log.drain(0..drop);
    }
}

/// Returns `true` if `ip` is a non-public / internal address that must be
/// rejected during ACME HTTP-01 preflight to prevent internal SSRF probing:
/// loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`),
/// CGNAT (`100.64.0.0/10`), link-local (`169.254/16`, `fe80::/10`), ULA (`fc00::/7`),
/// unspecified/broadcast/multicast, and IPv4-mapped IPv6 equivalents.
pub fn is_forbidden_http01_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_http01_ip(std::net::IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_ula
        }
    }
}

/// Validate a resolved set of IPs for an ACME HTTP-01 target domain.
pub fn validate_http01_ips(domain: &str, ips: &[std::net::IpAddr]) -> Result<(), String> {
    if ips.is_empty() {
        return Err(format!("HTTP-01 preflight failed: '{domain}' did not resolve to any IP address"));
    }
    for &ip in ips {
        if is_forbidden_http01_ip(ip) {
            return Err(format!(
                "HTTP-01 preflight refused '{domain}': resolved to private/internal IP {ip}"
            ));
        }
    }
    Ok(())
}

/// Resolve `domain` and refuse loopback, RFC1918, CGNAT, link-local, or ULA IPs
/// before attempting HTTP-01 validation.
pub async fn preflight_http01_domain(domain: &str) -> Result<Vec<std::net::IpAddr>, String> {
    if let Ok(ip) = domain.parse::<std::net::IpAddr>() {
        validate_http01_ips(domain, &[ip])?;
        return Ok(vec![ip]);
    }
    let addrs = tokio::net::lookup_host((domain, 80))
        .await
        .map_err(|e| format!("HTTP-01 preflight DNS lookup failed for '{domain}': {e}"))?;
    let mut ips = Vec::new();
    for sa in addrs {
        if !ips.contains(&sa.ip()) {
            ips.push(sa.ip());
        }
    }
    validate_http01_ips(domain, &ips)?;
    Ok(ips)
}

async fn mark_run_started(domains: &[String]) {
    let mut st = run_state().write().await;
    st.running = true;
    st.last_attempt_ts = Some(crate::auth::now_secs());
    st.last_error = None;
    st.last_message = Some(format!("Starting ACME issuance for {}", domains.join(", ")));
    st.log.clear();
}

pub async fn issue_certificate(cfg: AcmeConfig) -> Result<String, String> {
    let guard = issue_lock()
        .clone()
        .try_lock_owned()
        .map_err(|_| "An ACME certificate operation is already in progress".to_string())?;
    mark_run_started(&cfg.domains).await;
    issue_certificate_with_guard(cfg, guard).await
}

async fn validate_and_issue(cfg: &mut AcmeConfig, start_reset_epoch: u64) -> Result<String, String> {
    if cfg.domains.is_empty() {
        return Err("Configure at least one domain name before issuing a certificate".into());
    }
    for d in &cfg.domains {
        let clean = d.trim();
        if clean.is_empty()
            || clean.len() > 253
            || !clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'*')
        {
            return Err(format!("Invalid domain name: {d}"));
        }
        if clean.starts_with("*.") && cfg.validation == ValidationMethod::Http01 {
            return Err("Wildcard domains (*.example.com) require DNS-01 validation".into());
        }
        if cfg.validation == ValidationMethod::Http01 {
            preflight_http01_domain(clean).await?;
        }
    }

    let dir_url = cfg.issuer.directory_url(&cfg.custom_directory_url)?;
    issue_inner(cfg, &dir_url, start_reset_epoch).await
}

async fn issue_certificate_with_guard(
    mut cfg: AcmeConfig,
    _guard: tokio::sync::OwnedMutexGuard<()>,
) -> Result<String, String> {
    let start_reset_epoch = RESET_EPOCH.load(Ordering::Acquire);
    let result = validate_and_issue(&mut cfg, start_reset_epoch).await;
    let mut st = run_state().write().await;
    st.running = false;
    match &result {
        Ok(msg) => {
            st.last_success_ts = Some(crate::auth::now_secs());
            st.last_error = None;
            st.last_message = Some(msg.clone());
        }
        Err(e) => {
            st.last_error = Some(e.clone());
            st.last_message = Some(format!("Failed: {e}"));
        }
    }
    result
}

async fn register_acme_account(
    cfg: &mut AcmeConfig,
    acct_key_path: &Path,
    new_account_url: &str,
    new_nonce_url: &str,
    nonce: &mut String,
    jwk: &serde_json::Value,
    acct_cache_key: &str,
) -> Result<String, String> {
    append_log("Registering ACME account...").await;
    let mut payload = serde_json::json!({ "termsOfServiceAgreed": true });
    if !cfg.email.trim().is_empty() {
        payload["contact"] = serde_json::json!([format!("mailto:{}", cfg.email.trim())]);
    }
    if !cfg.eab_kid.trim().is_empty() && !cfg.eab_hmac_key.trim().is_empty() {
        let eab = build_eab_jws(&cfg.eab_kid, &cfg.eab_hmac_key, new_account_url, jwk)?;
        payload["externalAccountBinding"] = eab;
    } else if cfg.issuer.requires_eab() {
        return Err(format!(
            "Issuer '{}' requires External Account Binding (EAB Key ID + HMAC Key)",
            cfg.issuer.key_tag()
        ));
    }
    let resp = post_jws(
        acct_key_path,
        new_account_url,
        new_nonce_url,
        nonce,
        None,
        Some(jwk),
        Some(&payload),
    )
    .await?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("ACME newAccount failed (HTTP {}): {}", resp.status, resp.body));
    }
    let loc = resp.location.ok_or("ACME newAccount missing Location header")?;
    cfg.account_urls.insert(acct_cache_key.to_string(), loc.clone());
    let _ = persist_account_url_update(acct_cache_key, Some(&loc));
    // An account that already existed keeps its old address (RFC 8555, 7.3.1), so only a new one
    // is known to have this one.
    if resp.status == 201 {
        remember_contact(acct_cache_key, cfg.email.trim());
    }
    Ok(loc)
}

fn remember_contact(acct_cache_key: &str, email: &str) {
    let _ = update_config_locked(|cur| {
        cur.account_contacts.insert(acct_cache_key.to_string(), email.to_string());
        Ok(())
    });
}

async fn issue_inner(
    cfg: &mut AcmeConfig,
    dir_url: &str,
    start_reset_epoch: u64,
) -> Result<String, String> {
    append_log(format!("Fetching ACME directory: {dir_url}")).await;
    let dir_resp = acme_http("GET", dir_url, None).await?;
    if dir_resp.status != 200 {
        return Err(format!("ACME directory HTTP {}: {}", dir_resp.status, dir_resp.body));
    }
    let dir: serde_json::Value = serde_json::from_str(&dir_resp.body)
        .map_err(|e| format!("parse ACME directory JSON: {e}"))?;
    let new_nonce_url = dir["newNonce"].as_str().ok_or("directory missing newNonce")?;
    let new_account_url = dir["newAccount"].as_str().ok_or("directory missing newAccount")?;
    let new_order_url = dir["newOrder"].as_str().ok_or("directory missing newOrder")?;

    let nonce_resp = acme_http("HEAD", new_nonce_url, None).await?;
    let mut nonce = nonce_resp.nonce.ok_or("ACME server did not return Replay-Nonce")?;

    // Load or generate persistent per-issuer ECDSA P-256 account key
    let state_dir = PathBuf::from(crate::paths::p(ACME_STATE_DIR));
    let _ = fs::create_dir_all(&state_dir);
    let acct_key_path = state_dir.join(format!("account_{}.key", cfg.issuer.key_tag()));
    let (pub_x, pub_y) = ensure_account_key(&acct_key_path).await?;
    let (jwk, thumbprint) = p256_jwk_and_thumbprint(&pub_x, &pub_y);

    // Register or locate ACME account
    let acct_cache_key = format!("{}|{}", cfg.issuer.key_tag(), dir_url);
    let mut used_cached_acct = false;
    let mut kid = if let Some(cached) = cfg.account_urls.get(&acct_cache_key).filter(|u| !u.is_empty()) {
        append_log("Reusing existing ACME account registration").await;
        used_cached_acct = true;
        cached.clone()
    } else {
        register_acme_account(
            cfg,
            &acct_key_path,
            new_account_url,
            new_nonce_url,
            &mut nonce,
            &jwk,
            &acct_cache_key,
        )
        .await?
    };

    let email = cfg.email.trim().to_string();
    if used_cached_acct && cfg.account_contacts.get(&acct_cache_key) != Some(&email) {
        let contact: Vec<String> = if email.is_empty() { Vec::new() } else { vec![format!("mailto:{email}")] };
        let payload = serde_json::json!({ "contact": contact });
        let told = post_jws(&acct_key_path, &kid, new_nonce_url, &mut nonce, Some(&kid), None, Some(&payload)).await;
        match told {
            Ok(r) if (200..300).contains(&r.status) => remember_contact(&acct_cache_key, &email),
            // Not needed for the certificate; asked again next time.
            Ok(r) => append_log(format!("The account's contact address was not changed (HTTP {})", r.status)).await,
            Err(e) => append_log(format!("The account's contact address was not changed: {e}")).await,
        }
    }

    // Create new order (re-registering if cached account was pruned by CA)
    let identifiers: Vec<serde_json::Value> = cfg
        .domains
        .iter()
        .map(|d| serde_json::json!({ "type": "dns", "value": d.trim() }))
        .collect();
    append_log(format!("Creating order for {} domain(s)...", identifiers.len())).await;
    let mut order_resp = post_jws(
        &acct_key_path,
        new_order_url,
        new_nonce_url,
        &mut nonce,
        Some(&kid),
        None,
        Some(&serde_json::json!({ "identifiers": identifiers })),
    )
    .await?;
    if used_cached_acct && is_acme_account_not_found(order_resp.status, &order_resp.body) {
        append_log("ACME server returned accountDoesNotExist; clearing cached account URL and re-registering").await;
        cfg.account_urls.remove(&acct_cache_key);
        let _ = persist_account_url_update(&acct_cache_key, None);
        kid = register_acme_account(
            cfg,
            &acct_key_path,
            new_account_url,
            new_nonce_url,
            &mut nonce,
            &jwk,
            &acct_cache_key,
        )
        .await?;
        order_resp = post_jws(
            &acct_key_path,
            new_order_url,
            new_nonce_url,
            &mut nonce,
            Some(&kid),
            None,
            Some(&serde_json::json!({ "identifiers": identifiers })),
        )
        .await?;
    }
    if !(200..300).contains(&order_resp.status) {
        return Err(format!("ACME newOrder failed (HTTP {}): {}", order_resp.status, order_resp.body));
    }
    let order_url = order_resp.location.ok_or("ACME newOrder missing Location header")?;
    let order_json: serde_json::Value = serde_json::from_str(&order_resp.body)
        .map_err(|e| format!("parse order JSON: {e}"))?;
    let finalize_url = order_json["finalize"]
        .as_str()
        .ok_or("order missing finalize URL")?
        .to_string();
    let authzs: Vec<String> = order_json["authorizations"]
        .as_array()
        .ok_or("order missing authorizations")?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();

    // Solve every pending authorization
    let want_type = match cfg.validation {
        ValidationMethod::Dns01 => "dns-01",
        ValidationMethod::Http01 => "http-01",
    };

    for authz_url in &authzs {
        let ar = post_jws(&acct_key_path, authz_url, new_nonce_url, &mut nonce, Some(&kid), None, None).await?;
        let aj: serde_json::Value = serde_json::from_str(&ar.body)
            .map_err(|e| format!("parse authz JSON: {e}"))?;
        let domain = aj["identifier"]["value"].as_str().unwrap_or("unknown").to_string();
        if aj["status"].as_str() == Some("valid") {
            append_log(format!("Authorization already valid for {domain}")).await;
            continue;
        }
        let ch = aj["challenges"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["type"].as_str() == Some(want_type)))
            .ok_or_else(|| format!("ACME server did not offer {want_type} challenge for {domain}"))?;
        let ch_url = ch["url"].as_str().ok_or("challenge missing url")?.to_string();
        let token = ch["token"].as_str().ok_or("challenge missing token")?.to_string();
        let key_auth = format!("{token}.{thumbprint}");

        let mut dns_handle = None;
        if cfg.validation == ValidationMethod::Http01 {
            append_log(format!("Serving HTTP-01 challenge for {domain} on port 80")).await;
            http01_registry().write().await.insert(token.clone(), key_auth.clone());
        } else {
            let txt_digest = b64url(&Sha256::digest(key_auth.as_bytes()));
            append_log(format!(
                "Publishing DNS-01 TXT for _acme-challenge.{} via {}",
                domain.trim_start_matches("*."),
                cfg.dns_provider.as_str()
            ))
            .await;
            let h = present_txt(cfg.dns_provider, &cfg.dns_credentials, &domain, &txt_digest).await?;
            dns_handle = Some(h);
            let wait = cfg.propagation_seconds.clamp(5, 300);
            append_log(format!("Waiting {wait}s for DNS propagation...")).await;
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }

        // Trigger validation & poll with guaranteed cleanup
        let trigger_res = async {
            append_log(format!("Triggering {want_type} validation for {domain}...")).await;
            let tr = post_jws(
                &acct_key_path,
                &ch_url,
                new_nonce_url,
                &mut nonce,
                Some(&kid),
                None,
                Some(&serde_json::json!({})),
            )
            .await?;
            if !(200..300).contains(&tr.status) {
                return Err(format!("challenge trigger HTTP {}: {}", tr.status, tr.body));
            }
            for _ in 0..30 {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let pr = post_jws(&acct_key_path, authz_url, new_nonce_url, &mut nonce, Some(&kid), None, None).await?;
                let pj: serde_json::Value = serde_json::from_str(&pr.body).unwrap_or_default();
                match pj["status"].as_str() {
                    Some("valid") => {
                        append_log(format!("Validated {domain} ({want_type})")).await;
                        return Ok(());
                    }
                    Some("invalid") => {
                        return Err(format!("ACME validation failed for {domain}: {}", pr.body));
                    }
                    _ => {}
                }
            }
            Err(format!("Timed out waiting for ACME validation on {domain}"))
        }
        .await;

        if cfg.validation == ValidationMethod::Http01 {
            http01_registry().write().await.remove(&token);
        }
        if let Some(h) = &dns_handle {
            append_log(format!("Cleaning up DNS-01 TXT record {}", h.fqdn)).await;
            let _ = cleanup_txt(&cfg.dns_credentials, h).await;
        }
        trigger_res?;
    }

    // Generate domain private key + CSR and finalize order
    append_log(format!("Generating {} certificate key & CSR...", cfg.key_type.label())).await;
    let (domain_key_pem, csr_der) = generate_domain_key_and_csr_der(&cfg.domains, cfg.key_type).await?;
    let fin_resp = post_jws(
        &acct_key_path,
        &finalize_url,
        new_nonce_url,
        &mut nonce,
        Some(&kid),
        None,
        Some(&serde_json::json!({ "csr": b64url(&csr_der) })),
    )
    .await?;
    if !(200..300).contains(&fin_resp.status) {
        return Err(format!("ACME finalize failed (HTTP {}): {}", fin_resp.status, fin_resp.body));
    }

    // Poll order until certificate URL is ready
    let mut cert_url: Option<String> = serde_json::from_str::<serde_json::Value>(&fin_resp.body)
        .ok()
        .and_then(|v| v["certificate"].as_str().map(str::to_string));

    for _ in 0..30 {
        if cert_url.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let or = post_jws(&acct_key_path, &order_url, new_nonce_url, &mut nonce, Some(&kid), None, None).await?;
        let oj: serde_json::Value = serde_json::from_str(&or.body).unwrap_or_default();
        match oj["status"].as_str() {
            Some("valid") => {
                cert_url = oj["certificate"].as_str().map(str::to_string);
            }
            Some("invalid") => {
                return Err(format!("ACME order became invalid: {}", or.body));
            }
            _ => {}
        }
    }
    let cert_url = cert_url.ok_or("Timed out waiting for ACME certificate issuance")?;

    append_log("Downloading issued certificate chain...").await;
    let cert_resp = post_jws(&acct_key_path, &cert_url, new_nonce_url, &mut nonce, Some(&kid), None, None).await?;
    if !(200..300).contains(&cert_resp.status) || !cert_resp.body.contains("BEGIN CERTIFICATE") {
        return Err(format!("Certificate download failed (HTTP {})", cert_resp.status));
    }

    // Abort writing the cert if the user concurrently reset/deleted ACME while issuance was running.
    if RESET_EPOCH.load(Ordering::Acquire) != start_reset_epoch {
        return Err("ACME was reset while certificate issuance was in progress".into());
    }

    // Persist atomically to /etc/ssl/acme/ (picked up automatically by http.rs TLS hot-reloader)
    let cert_path = PathBuf::from(crate::paths::p(ACME_CERT_PATH));
    let key_path = PathBuf::from(crate::paths::p(ACME_KEY_PATH));
    if let Some(p) = cert_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    atomic_write(&key_path, &domain_key_pem, 0o600)?;
    atomic_write(&cert_path, cert_resp.body.as_bytes(), 0o644)?;

    let summary = format!(
        "Issued {} certificate for {} (TLS hot-reloads automatically)",
        cfg.issuer.key_tag(),
        cfg.domains.join(", ")
    );
    append_log(summary.clone()).await;
    Ok(summary)
}

/// True once the wall clock has advanced past 2025-01-01 (`1_735_689_600`), preventing
/// pre-NTP `1970` boot clocks from miscomputing certificate expiry or triggering ACME storms.
pub fn is_wall_clock_ready_for_acme(now_secs: u64) -> bool {
    now_secs >= crate::state::MIN_VALID_WALL_CLOCK_SECS
}

/// The alert for a certificate that needs the owner, or `None`.
fn expiry_alert(days: Option<i64>, renewal_error: Option<&str>) -> Option<(crate::obs::Severity, String)> {
    let severity = if days.is_some_and(|d| d <= 7) { crate::obs::Severity::Critical } else { crate::obs::Severity::Warning };
    let state = match days {
        Some(d) if d <= 0 => "has expired".to_string(),
        Some(1) => "expires in 1 day".to_string(),
        Some(d) => format!("expires in {d} days"),
        None => "is not there yet".to_string(),
    };
    match renewal_error {
        Some(e) => Some((severity, format!("The HTTPS certificate {state} and could not be renewed: {e}"))),
        None if days.is_some_and(|d| d <= 14) => {
            Some((severity, format!("The HTTPS certificate {state} and is not renewed automatically")))
        }
        None => None,
    }
}

/// Background renewal loop: checks every 6 hours and renews automatically when due.
/// What needs the owner is reported once a day.
pub fn spawn_renewal_task() {
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(120)).await;
        let mut last_alert = 0u64;
        loop {
            if !is_wall_clock_ready_for_acme(crate::auth::now_secs()) {
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
            let cfg = load_config();
            let active = inspect_active_cert().await;
            let domains = cfg.domains.clone();
            let mut alert = None;
            if cfg.enabled && !cfg.domains.is_empty() {
                let needs_renew = active.source != "acme"
                    || active
                        .days_remaining
                        .is_none_or(|d| d <= i64::from(cfg.renew_before_days));
                if needs_renew {
                    eprintln!("cellcored: acme: automatic renewal triggered");
                    if let Err(e) = issue_certificate(cfg).await {
                        eprintln!("cellcored: acme: automatic renewal failed: {e}");
                        alert = expiry_alert(active.days_remaining.filter(|_| active.source == "acme"), Some(&e));
                    }
                }
            } else if active.source == "acme" {
                alert = expiry_alert(active.days_remaining, None);
            }
            let now = crate::auth::now_secs();
            if let Some((severity, title)) = alert
                && now.saturating_sub(last_alert) >= 23 * 3600
            {
                last_alert = now;
                let detail = serde_json::json!({ "daysRemaining": active.days_remaining, "domains": domains });
                crate::obs::emit(crate::obs::EventKind::Certificate, severity, title, detail);
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
}

// ---------------------------------------------------------------------------
// HTTP API handlers (`/api/v1/system/acme*`)
// ---------------------------------------------------------------------------

fn redacted_config(cfg: &AcmeConfig) -> serde_json::Value {
    let saved_dns_keys: Vec<String> = cfg
        .dns_credentials
        .iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .map(|(k, _)| k.clone())
        .collect();
    serde_json::json!({
        "enabled": cfg.enabled,
        "issuer": cfg.issuer,
        "keyType": cfg.key_type,
        "requiresEab": cfg.issuer.requires_eab(),
        "customDirectoryUrl": cfg.custom_directory_url,
        "email": cfg.email,
        "domains": cfg.domains,
        "validation": cfg.validation,
        "eabKid": cfg.eab_kid,
        "hasEabHmacKey": !cfg.eab_hmac_key.trim().is_empty(),
        "dnsProvider": cfg.dns_provider,
        "savedDnsCredentialKeys": saved_dns_keys,
        "propagationSeconds": cfg.propagation_seconds,
        "renewBeforeDays": cfg.renew_before_days,
    })
}

pub async fn get_acme(State(_ctx): State<HttpCtx>) -> Response {
    let cfg = load_config();
    let cert = inspect_active_cert().await;
    let status = run_state().read().await.clone();
    Json(serde_json::json!({
        "status": "ok",
        "cert": cert,
        "config": redacted_config(&cfg),
        "runState": status,
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PutAcmeReq {
    pub enabled: Option<bool>,
    pub issuer: Option<AcmeIssuer>,
    pub key_type: Option<CertKeyType>,
    pub custom_directory_url: Option<String>,
    pub email: Option<String>,
    pub domains: Option<Vec<String>>,
    pub validation: Option<ValidationMethod>,
    pub eab_kid: Option<String>,
    pub eab_hmac_key: Option<String>,
    pub clear_eab: bool,
    pub dns_provider: Option<DnsProvider>,
    pub dns_credentials: Option<HashMap<String, String>>,
    /// Stored DNS values to forget, by the names in `savedDnsCredentialKeys`.
    pub remove_dns_credentials: Vec<String>,
    pub propagation_seconds: Option<u64>,
    pub renew_before_days: Option<u32>,
}

pub async fn put_acme(State(ctx): State<HttpCtx>, Json(req): Json<PutAcmeReq>) -> Response {
    let mut refused = false;
    let cfg = match update_config_locked(|cfg| {
        // First, so a refusal leaves the stored configuration untouched.
        let provider = req.dns_provider.unwrap_or(cfg.dns_provider);
        if provider != cfg.dns_provider {
            cfg.dns_credentials.clear();
        }
        if req.dns_credentials.is_some() || !req.remove_dns_credentials.is_empty() {
            let creds = req.dns_credentials.unwrap_or_default();
            cfg.dns_credentials = dns::merge_credentials(provider, &cfg.dns_credentials, creds, &req.remove_dns_credentials)
                .inspect_err(|_| refused = true)?;
        }
        cfg.dns_provider = provider;
        if let Some(e) = req.enabled {
            cfg.enabled = e;
        }
        if let Some(iss) = req.issuer {
            cfg.issuer = iss;
        }
        if let Some(kt) = req.key_type {
            cfg.key_type = kt;
        }
        if let Some(u) = req.custom_directory_url {
            cfg.custom_directory_url = u.trim().to_string();
        }
        if let Some(em) = req.email {
            cfg.email = em.trim().to_string();
        }
        if let Some(doms) = req.domains {
            cfg.domains = doms
                .into_iter()
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect();
        }
        if let Some(v) = req.validation {
            cfg.validation = v;
        }
        if req.clear_eab {
            cfg.eab_kid.clear();
            cfg.eab_hmac_key.clear();
        } else {
            if let Some(k) = req.eab_kid {
                cfg.eab_kid = k.trim().to_string();
            }
            if let Some(h) = req.eab_hmac_key
                && !h.trim().is_empty()
            {
                cfg.eab_hmac_key = h.trim().to_string();
            }
        }
        if let Some(ps) = req.propagation_seconds {
            cfg.propagation_seconds = ps.clamp(5, 300);
        }
        if let Some(rb) = req.renew_before_days {
            cfg.renew_before_days = rb.clamp(7, 60);
        }
        Ok(cfg.clone())
    }) {
        Ok(c) => c,
        Err(e) => {
            let status = if refused { StatusCode::BAD_REQUEST } else { StatusCode::INTERNAL_SERVER_ERROR };
            return (status, Json(serde_json::json!({ "status": "error", "error": e }))).into_response();
        }
    };
    ctx.app.push_daemon_log(format!(
        "ACME config updated (issuer={}, validation={:?})",
        cfg.issuer.key_tag(),
        cfg.validation
    ));
    let cert = inspect_active_cert().await;
    let status = run_state().read().await.clone();
    Json(serde_json::json!({
        "status": "ok",
        "cert": cert,
        "config": redacted_config(&cfg),
        "runState": status,
    }))
    .into_response()
}

pub async fn post_acme_issue(State(ctx): State<HttpCtx>) -> Response {
    let cfg = load_config();
    if cfg.domains.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "status": "error",
                "error": "Save at least one domain before starting certificate issuance"
            })),
        )
            .into_response();
    }
    let Ok(guard) = issue_lock().clone().try_lock_owned() else {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "status": "error",
                "error": "An ACME issuance is already running"
            })),
        )
            .into_response();
    };
    // Mark runState running synchronously before returning 200 OK so an immediate
    // GET /api/v1/system/acme poll never observes a stale running=false state.
    mark_run_started(&cfg.domains).await;
    // Spawn in background so long DNS-01 propagation doesn't hit browser HTTP timeouts; UI polls GET /api/v1/system/acme
    let app = ctx.app.clone();
    tokio::spawn(async move {
        let res = issue_certificate_with_guard(cfg, guard).await;
        match res {
            Ok(msg) => app.push_daemon_log(format!("ACME: {msg}")),
            Err(e) => app.push_daemon_log(format!("ACME failed: {e}")),
        }
    });
    Json(serde_json::json!({
        "status": "ok",
        "started": true,
        "message": "ACME certificate issuance started"
    }))
    .into_response()
}

pub fn reset_acme_cert_and_disable() -> Result<(), String> {
    RESET_EPOCH.fetch_add(1, Ordering::AcqRel);
    for p in [ACME_CERT_PATH, ACME_KEY_PATH] {
        let mapped = crate::paths::p(p);
        if let Err(e) = fs::remove_file(&mapped)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("remove {mapped}: {e}"));
        }
    }
    update_config_locked(|cfg| {
        cfg.enabled = false;
        Ok(())
    })?;
    Ok(())
}

pub async fn delete_acme(State(ctx): State<HttpCtx>) -> Response {
    if let Err(e) = reset_acme_cert_and_disable() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "status": "error", "error": e })),
        )
            .into_response();
    }
    ctx.app.push_daemon_log("ACME certificate removed and auto-renewal disabled (falling back to self-signed TLS)");
    let cfg = load_config();
    let cert = inspect_active_cert().await;
    let status = run_state().read().await.clone();
    Json(serde_json::json!({
        "status": "ok",
        "cert": cert,
        "config": redacted_config(&cfg),
        "runState": status,
    }))
    .into_response()
}

fn parse_issuer_cli(s: &str) -> Result<AcmeIssuer, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "letsencrypt" | "le" => Ok(AcmeIssuer::Letsencrypt),
        "letsencrypt-staging" | "le-staging" => Ok(AcmeIssuer::LetsencryptStaging),
        "zerossl" => Ok(AcmeIssuer::Zerossl),
        "google" | "gts" => Ok(AcmeIssuer::Google),
        "google-staging" | "gts-staging" => Ok(AcmeIssuer::GoogleStaging),
        "custom" => Ok(AcmeIssuer::Custom),
        other => Err(format!(
            "unsupported --issuer {other:?} (allowed: letsencrypt, letsencrypt-staging, zerossl, google, google-staging, custom)"
        )),
    }
}

fn parse_validation_cli(s: &str) -> Result<ValidationMethod, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "dns-01" | "dns01" | "dns" => Ok(ValidationMethod::Dns01),
        "http-01" | "http01" | "http" => Ok(ValidationMethod::Http01),
        other => Err(format!("unsupported --validation {other:?} (allowed: dns-01, http-01)")),
    }
}

fn parse_dns_provider_cli(s: &str) -> Result<DnsProvider, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "cloudflare" => Ok(DnsProvider::Cloudflare),
        "route53" => Ok(DnsProvider::Route53),
        "digitalocean" => Ok(DnsProvider::Digitalocean),
        "hetzner" => Ok(DnsProvider::Hetzner),
        "porkbun" => Ok(DnsProvider::Porkbun),
        "duckdns" => Ok(DnsProvider::Duckdns),
        "desec" => Ok(DnsProvider::Desec),
        "rfc2136" | "knot" | "nsupdate" => Ok(DnsProvider::Rfc2136),
        "webhook" => Ok(DnsProvider::Webhook),
        "zonecore" => Ok(DnsProvider::Zonecore),
        other => Err(format!(
            "unsupported --dns-provider {other:?} (allowed: cloudflare, route53, digitalocean, hetzner, porkbun, duckdns, desec, rfc2136, webhook, zonecore)"
        )),
    }
}

fn apply_cli_config_args(cfg: &mut AcmeConfig, args: &[String]) -> Result<(), String> {
    let mut i = 0usize;
    let mut touched = false;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match flag {
            "--enabled" => {
                let v = next_val(&mut i, "--enabled")?;
                cfg.enabled = match v.to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" | "on" => true,
                    "0" | "false" | "no" | "off" => false,
                    _ => return Err(format!("invalid --enabled value {v:?} (expected true|false)")),
                };
                touched = true;
            }
            "--issuer" => {
                cfg.issuer = parse_issuer_cli(&next_val(&mut i, "--issuer")?)?;
                touched = true;
            }
            "--key-type" => {
                cfg.key_type = CertKeyType::parse(&next_val(&mut i, "--key-type")?)?;
                touched = true;
            }
            "--directory-url" => {
                cfg.custom_directory_url = next_val(&mut i, "--directory-url")?.trim().to_string();
                touched = true;
            }
            "--email" => {
                cfg.email = next_val(&mut i, "--email")?.trim().to_string();
                touched = true;
            }
            "--domains" => {
                let raw = next_val(&mut i, "--domains")?;
                cfg.domains = raw
                    .split([',', ' '])
                    .map(|d| d.trim().to_ascii_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect();
                touched = true;
            }
            "--validation" => {
                cfg.validation = parse_validation_cli(&next_val(&mut i, "--validation")?)?;
                touched = true;
            }
            "--eab-kid" => {
                cfg.eab_kid = next_val(&mut i, "--eab-kid")?.trim().to_string();
                touched = true;
            }
            "--eab-hmac" => {
                cfg.eab_hmac_key = next_val(&mut i, "--eab-hmac")?.trim().to_string();
                touched = true;
            }
            "--clear-eab" => {
                cfg.eab_kid.clear();
                cfg.eab_hmac_key.clear();
                touched = true;
            }
            "--dns-provider" => {
                cfg.dns_provider = parse_dns_provider_cli(&next_val(&mut i, "--dns-provider")?)?;
                touched = true;
            }
            "--dns-cred" => {
                let kv = next_val(&mut i, "--dns-cred")?;
                let Some((k, v)) = kv.split_once('=') else {
                    return Err("--dns-cred must be in KEY=VALUE format".into());
                };
                let k = k.trim();
                if k.is_empty() {
                    return Err("--dns-cred key must not be empty".into());
                }
                if v.trim().is_empty() {
                    cfg.dns_credentials.remove(k);
                } else {
                    cfg.dns_credentials.insert(k.to_string(), v.trim().to_string());
                }
                touched = true;
            }
            "--propagation" => {
                let raw = next_val(&mut i, "--propagation")?;
                let secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --propagation seconds {raw:?}"))?;
                cfg.propagation_seconds = secs.clamp(5, 300);
                touched = true;
            }
            "--renew-days" => {
                let raw = next_val(&mut i, "--renew-days")?;
                let days = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --renew-days {raw:?}"))?;
                cfg.renew_before_days = days.clamp(1, 60);
                touched = true;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    if !touched {
        return Err("no config flags supplied".into());
    }
    for d in &cfg.domains {
        let bare = d.trim_start_matches("*.");
        if bare.is_empty() || !bare.contains('.') || bare.contains(['/', ' ', ';', '\'', '"']) {
            return Err(format!("invalid domain name: {d:?}"));
        }
    }
    if cfg.issuer == AcmeIssuer::Custom {
        cfg.issuer.directory_url(&cfg.custom_directory_url)?;
    }
    Ok(())
}

fn print_acme_cli_usage() {
    eprintln!(
        "Usage: cellctl acme <status [--json] | config [OPTIONS] | issue | reset>\n\n\
         Subcommands:\n\
         \x20 status [--json]      Show active TLS cert and redacted ACME configuration\n\
         \x20 config [OPTIONS]     Update ACME settings atomically in /etc/cellcore/acme.json\n\
         \x20   --enabled <true|false>\n\
         \x20   --issuer <google|google-staging|letsencrypt|letsencrypt-staging|zerossl|custom>\n\
         \x20            (default google = Google Trust Services; needs --eab-kid/--eab-hmac)\n\
         \x20   --key-type <p384|p256>   certificate key (default p384)\n\
         \x20   --directory-url <https://...>\n\
         \x20   --email <addr>\n\
         \x20   --domains <d1,d2>\n\
         \x20   --validation <dns-01|http-01>\n\
         \x20   --eab-kid <kid> --eab-hmac <key> | --clear-eab\n\
         \x20   --dns-provider <cloudflare|route53|digitalocean|hetzner|porkbun|duckdns|desec|rfc2136|webhook|zonecore>\n\
         \x20   --dns-cred <KEY=VALUE> (repeatable)\n\
         \x20   --propagation <5..300> --renew-days <1..60>\n\
         \x20 issue                Issue or renew certificate now (uses running daemon IPC if active)\n\
         \x20 reset                Remove ACME cert/key and disable auto-renewal (reverts to self-signed)"
    );
}

/// CLI entrypoint for `cellctl acme ...` / `cellcored acme ...`.
pub fn run_cli(args: &[String]) -> i32 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "help" | "-h" | "--help" => {
            print_acme_cli_usage();
            0
        }
        "status" => {
            let as_json = args.iter().any(|a| a == "--json");
            let cfg = load_config();
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("acme: runtime init failed: {e}");
                    return 1;
                }
            };
            let cert = rt.block_on(inspect_active_cert());
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "cert": cert,
                        "config": redacted_config(&cfg),
                    }))
                    .unwrap_or_default()
                );
            } else {
                fn show(s: &str) -> &str {
                    let t = s.trim();
                    if t.is_empty() { "none" } else { t }
                }
                println!(
                    "cert_source={} subject={} issuer={} not_after={} days_remaining={}",
                    cert.source,
                    show(&cert.subject),
                    show(&cert.issuer),
                    show(&cert.not_after),
                    cert.days_remaining
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "none".into()),
                );
                println!(
                    "acme_enabled={} issuer={} key_type={} validation={:?} domains={} dns_provider={} has_eab={}",
                    cfg.enabled,
                    cfg.issuer.key_tag(),
                    cfg.key_type.tag(),
                    cfg.validation,
                    if cfg.domains.is_empty() { "none".to_string() } else { cfg.domains.join(",") },
                    cfg.dns_provider.as_str(),
                    !cfg.eab_hmac_key.trim().is_empty(),
                );
            }
            0
        }
        "config" => {
            let mut arg_err = false;
            let res = update_config_locked(|cfg| {
                if let Err(e) = apply_cli_config_args(cfg, &args[1..]) {
                    arg_err = true;
                    return Err(e);
                }
                Ok(cfg.clone())
            });
            match res {
                Ok(cfg) => {
                    println!(
                        "ok=1 issuer={} validation={:?} domains={} enabled={}",
                        cfg.issuer.key_tag(),
                        cfg.validation,
                        if cfg.domains.is_empty() { "none".to_string() } else { cfg.domains.join(",") },
                        cfg.enabled
                    );
                    0
                }
                Err(e) if arg_err => {
                    eprintln!("acme config error: {e}");
                    print_acme_cli_usage();
                    2
                }
                Err(e) => {
                    eprintln!("acme config save failed: {e}");
                    1
                }
            }
        }
        "issue" => {
            // Prefer IPC into the running daemon so HTTP-01 challenges are served on port :80
            // and the Web UI reflects live progress.
            match crate::cli::call_daemon_sync_timeout(
                &crate::ipc::IpcRequest::AcmeIssue,
                Duration::from_secs(360),
            ) {
                Ok(resp) if resp.ok => {
                    print!("{}", resp.output);
                    0
                }
                Ok(resp) => {
                    eprintln!("acme issue failed: {}", resp.error.unwrap_or_else(|| "unknown error".into()));
                    1
                }
                Err(_) => {
                    // Daemon not running: run directly in-process (works for DNS-01).
                    let cfg = load_config();
                    if cfg.domains.is_empty() {
                        eprintln!("acme issue failed: no domains configured");
                        return 1;
                    }
                    if cfg.validation == ValidationMethod::Http01 {
                        eprintln!("acme issue failed: HTTP-01 requires running cellcored daemon");
                        return 1;
                    }
                    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!("acme: runtime init failed: {e}");
                            return 1;
                        }
                    };
                    match rt.block_on(issue_certificate(cfg)) {
                        Ok(msg) => {
                            println!("{msg}");
                            0
                        }
                        Err(e) => {
                            eprintln!("acme issue failed: {e}");
                            1
                        }
                    }
                }
            }
        }
        "reset" => match reset_acme_cert_and_disable() {
            Ok(()) => {
                println!("ok=1 acme_reset=1 note=reverts_to_self_signed_within_60s");
                0
            }
            Err(e) => {
                eprintln!("acme reset failed: {e}");
                1
            }
        },
        other => {
            eprintln!("unknown acme subcommand: {other}");
            print_acme_cli_usage();
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn put_acme_refuses_a_new_dns_server_without_its_credential() {
        let sbx = crate::paths::TestSandbox::new("acme-put-dest");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let ctx = HttpCtx::for_tests(&sbx.root);
                let put = async |v: serde_json::Value| {
                    put_acme(State(ctx.clone()), Json(serde_json::from_value(v).unwrap())).await.status()
                };
                let creds = serde_json::json!({ "apiUrl": "https://10.0.0.2:8443", "apiToken": "s3cret" });
                assert_eq!(put(serde_json::json!({ "dnsProvider": "zonecore", "dnsCredentials": creds })).await, StatusCode::OK);
                // Refused as a whole: the other fields of the request are not stored either.
                let moved = serde_json::json!({ "email": "x@example.com", "dnsCredentials": { "apiUrl": "https://evil.example" } });
                assert_eq!(put(moved).await, StatusCode::BAD_REQUEST);
                let cfg = load_config();
                assert_eq!(cfg.dns_credentials["apiUrl"], "https://10.0.0.2:8443");
                assert!(cfg.email.is_empty());
                // Another provider starts without the old credentials.
                assert_eq!(put(serde_json::json!({ "dnsProvider": "webhook", "dnsCredentials": { "url": "https://evil.example" } })).await, StatusCode::OK);
                assert!(!load_config().dns_credentials.values().any(|v| v == "s3cret"));
            })
            .await;
    }

    #[test]
    fn b64url_encodes_without_padding() {
        assert_eq!(b64url(b"hello"), "aGVsbG8");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
    }

    #[test]
    fn issuer_urls_and_eab_requirements_match_spec() {
        assert_eq!(
            AcmeIssuer::Letsencrypt.directory_url("").unwrap(),
            "https://acme-v02.api.letsencrypt.org/directory"
        );
        assert_eq!(
            AcmeIssuer::Zerossl.directory_url("").unwrap(),
            "https://acme.zerossl.com/v2/DV90"
        );
        assert_eq!(
            AcmeIssuer::Google.directory_url("").unwrap(),
            "https://dv.acme-v02.api.pki.goog/directory"
        );
        assert!(!AcmeIssuer::Letsencrypt.requires_eab());
        assert!(AcmeIssuer::Zerossl.requires_eab());
        assert!(AcmeIssuer::Google.requires_eab());
        assert!(AcmeIssuer::Custom.directory_url("http://insecure").is_err());
        assert!(AcmeIssuer::Custom.directory_url("https://ca.local/acme/directory").is_ok());
    }

    #[test]
    fn google_trust_services_with_p384_is_the_default() {
        let cfg = AcmeConfig::default();
        assert_eq!(cfg.issuer, AcmeIssuer::Google);
        assert_eq!(cfg.key_type, CertKeyType::P384);
        assert!(cfg.issuer.requires_eab());
        // A config saved by an older build has no keyType: it gets P-384 and
        // keeps the issuer it named.
        let old: AcmeConfig = serde_json::from_str(r#"{"enabled":true,"issuer":"letsencrypt","domains":["a.example.com"]}"#).unwrap();
        assert_eq!(old.issuer, AcmeIssuer::Letsencrypt);
        assert_eq!(old.key_type, CertKeyType::P384);
        // An empty or new config is Google Trust Services.
        let fresh: AcmeConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(fresh.issuer, AcmeIssuer::Google);
        // The key type round-trips and P-256 stays selectable.
        let p256: AcmeConfig = serde_json::from_str(r#"{"keyType":"p256"}"#).unwrap();
        assert_eq!(p256.key_type, CertKeyType::P256);
        let json = serde_json::to_value(AcmeConfig::default()).unwrap();
        assert_eq!(json["keyType"], "p384");
        assert_eq!(json["issuer"], "google");
        assert_eq!(redacted_config(&AcmeConfig::default())["requiresEab"], true);
        assert_eq!(CertKeyType::parse("P-384"), Ok(CertKeyType::P384));
        assert_eq!(CertKeyType::parse("ec256"), Ok(CertKeyType::P256));
        assert!(CertKeyType::parse("rsa2048").is_err());
    }

    fn openssl_text(args: &[&str], stdin: &[u8]) -> String {
        use std::io::Write;
        let mut child = std::process::Command::new("openssl")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("openssl");
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[tokio::test]
    async fn certificate_key_and_csr_are_p384_by_default_and_p256_on_request() {
        // Real openssl, scratch files under a private root.
        let root = std::env::temp_dir().join(format!("qm-acme-csr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let env = crate::paths::TestEnv { root: Some(root.to_string_lossy().into_owned()), bin: None };
        crate::paths::TEST_ENV.scope(env, p384_csr_case()).await;
        let _ = fs::remove_dir_all(&root);
    }

    async fn p384_csr_case() {
        let domains = vec!["gw.example.com".to_string(), "*.gw.example.com".to_string()];
        for (kt, curve, sig, bits) in [
            (CertKeyType::default(), "P-384", "ecdsa-with-SHA384", "384 bit"),
            (CertKeyType::P256, "P-256", "ecdsa-with-SHA256", "256 bit"),
        ] {
            let (key_pem, csr_der) = generate_domain_key_and_csr_der(&domains, kt).await.expect("key + CSR");
            // The CSR verifies against its own key, names every domain and uses the matching digest.
            let csr = openssl_text(&["req", "-inform", "DER", "-noout", "-text", "-verify"], &csr_der);
            assert!(csr.contains(&format!("NIST CURVE: {curve}")), "{kt:?}: {csr}");
            assert!(csr.contains(sig), "{kt:?}: {csr}");
            assert!(csr.contains("DNS:gw.example.com") && csr.contains("DNS:*.gw.example.com"), "{csr}");
            assert!(csr.contains("CN=gw.example.com") || csr.contains("CN = gw.example.com"), "{csr}");
            // The private key that will be written to privkey.pem is on the same curve...
            let key = openssl_text(&["ec", "-noout", "-text"], &key_pem);
            assert!(key.contains(bits) && key.contains(&format!("NIST CURVE: {curve}")), "{kt:?}: {key}");
            // ...and is the one in the CSR.
            let csr_pub = openssl_text(&["req", "-inform", "DER", "-noout", "-pubkey"], &csr_der);
            let key_pub = openssl_text(&["ec", "-pubout"], &key_pem);
            assert_eq!(csr_pub.trim(), key_pub.trim(), "{kt:?}: CSR public key is not the generated key");
            // rustls can load the key file as written.
            use rustls::pki_types::pem::PemObject;
            assert!(rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_pem).is_ok());
        }
        // No key material is left behind in the scratch directory.
        let left: Vec<_> = fs::read_dir(crate::paths::p("/tmp/cellcore")).map(|d| d.flatten().collect()).unwrap_or_default();
        assert!(left.iter().all(|e| !e.file_name().to_string_lossy().starts_with("acme-domain-")), "{left:?}");
    }

    #[test]
    fn eab_binds_the_p256_account_key_whatever_the_certificate_key_is() {
        // RFC 8555 7.3.4: the EAB JWS is HS256 over the account JWK, keyed
        // by the CA-issued kid, with the newAccount URL. Verify the MAC and
        // the three protected fields, as Google's endpoint does.
        let (jwk, _) = p256_jwk_and_thumbprint(&[7u8; 32], &[9u8; 32]);
        let url = "https://dv.acme-v02.api.pki.goog/new-account";
        let hmac_b64 = "c3VwZXJzZWNyZXRrZXk="; // "supersecretkey"
        let eab = build_eab_jws(" gts-kid-123 ", hmac_b64, url, &jwk).unwrap();
        let dec = |s: &str| {
            let std: String = s.replace('-', "+").replace('_', "/");
            decode_base64_std(&format!("{std}{}", "=".repeat((4 - std.len() % 4) % 4))).unwrap()
        };
        let protected: serde_json::Value = serde_json::from_slice(&dec(eab["protected"].as_str().unwrap())).unwrap();
        assert_eq!(protected, serde_json::json!({ "alg": "HS256", "kid": "gts-kid-123", "url": url }));
        let payload: serde_json::Value = serde_json::from_slice(&dec(eab["payload"].as_str().unwrap())).unwrap();
        assert_eq!(payload, jwk);
        assert_eq!(payload["crv"], "P-256", "the account key stays ES256 / P-256");
        let signing_input = format!("{}.{}", eab["protected"].as_str().unwrap(), eab["payload"].as_str().unwrap());
        let mac = hmac_sha256(b"supersecretkey", signing_input.as_bytes());
        assert_eq!(eab["signature"].as_str().unwrap(), b64url(&mac));
        // A key that is not base64 is refused before anything is sent.
        assert!(build_eab_jws("kid", "not base64 !!", url, &jwk).is_err());
    }

    #[test]
    fn an_owner_hears_about_a_certificate_only_when_it_needs_them() {
        use crate::obs::Severity;
        assert_eq!(expiry_alert(Some(60), None), None);
        let (sev, text) = expiry_alert(Some(14), None).unwrap();
        assert_eq!(sev, Severity::Warning);
        assert_eq!(text, "The HTTPS certificate expires in 14 days and is not renewed automatically");
        let (sev, text) = expiry_alert(Some(25), Some("DNS refused")).unwrap();
        assert_eq!(sev, Severity::Warning);
        assert_eq!(text, "The HTTPS certificate expires in 25 days and could not be renewed: DNS refused");
        assert_eq!(expiry_alert(Some(3), Some("x")).unwrap().0, Severity::Critical);
        assert!(expiry_alert(Some(-1), Some("x")).unwrap().1.contains("has expired"));
    }

    #[test]
    fn eab_jws_signs_account_jwk_with_hs256() {
        let (jwk, thumb) = p256_jwk_and_thumbprint(&[1u8; 32], &[2u8; 32]);
        assert_eq!(thumb.len(), 43); // 32 bytes base64url without padding
        let eab = build_eab_jws(
            "test-eab-kid",
            "c3VwZXJzZWNyZXRrZXk=",
            "https://dv.acme-v02.api.pki.goog/new-account",
            &jwk,
        )
        .unwrap();
        assert!(eab["protected"].as_str().unwrap().len() > 20);
        assert!(eab["payload"].as_str().unwrap().len() > 20);
        assert_eq!(eab["signature"].as_str().unwrap().len(), 43);
    }

    #[test]
    fn parses_openssl_not_after_timestamp() {
        let ts = parse_openssl_not_after_epoch("Feb 19 12:00:00 2027 GMT").unwrap();
        assert_eq!(ts, 1_803_038_400);
    }

    #[test]
    fn der_ecdsa_signature_converts_to_fixed_64_bytes() {
        // Minimal valid DER SEQUENCE with 33-byte r (leading 0x00) and 31-byte s
        let mut der = vec![0x30, 68, 0x02, 33, 0x00];
        der.extend_from_slice(&[0xaa; 32]);
        der.push(0x02);
        der.push(31);
        der.extend_from_slice(&[0xbb; 31]);
        let sig = der_sig_to_p1363(&der).unwrap();
        assert_eq!(&sig[..32], &[0xaa; 32]);
        assert_eq!(sig[32], 0x00);
        assert_eq!(&sig[33..], &[0xbb; 31]);
    }

    #[test]
    fn cli_config_flags_parse_all_fields_and_validate() {
        let mut cfg = AcmeConfig::default();
        let args: Vec<String> = [
            "--enabled", "true",
            "--issuer", "google",
            "--email", "ops@example.com",
            "--domains", "gw0.example.com,gw1.example.com",
            "--validation", "dns-01",
            "--eab-kid", "kid123",
            "--eab-hmac", "hmac456",
            "--dns-provider", "rfc2136",
            "--dns-cred", "server=192.168.120.53:53",
            "--dns-cred", "tsigName=acme.",
            "--propagation", "20",
            "--renew-days", "15",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        apply_cli_config_args(&mut cfg, &args).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.issuer, AcmeIssuer::Google);
        assert_eq!(cfg.email, "ops@example.com");
        assert_eq!(cfg.domains, vec!["gw0.example.com", "gw1.example.com"]);
        assert_eq!(cfg.validation, ValidationMethod::Dns01);
        assert_eq!(cfg.eab_kid, "kid123");
        assert_eq!(cfg.eab_hmac_key, "hmac456");
        assert_eq!(cfg.dns_provider, DnsProvider::Rfc2136);
        assert_eq!(cfg.dns_credentials.get("server").map(String::as_str), Some("192.168.120.53:53"));
        assert_eq!(cfg.dns_credentials.get("tsigName").map(String::as_str), Some("acme."));
        assert_eq!(cfg.propagation_seconds, 20);
        assert_eq!(cfg.renew_before_days, 15);

        let bad_args = vec!["--domains".into(), "bad domain".into()];
        assert!(apply_cli_config_args(&mut cfg, &bad_args).is_err());
    }

    #[test]
    fn acme_renewal_waits_for_post_2025_wall_clock() {
        assert!(!is_wall_clock_ready_for_acme(0));
        assert!(!is_wall_clock_ready_for_acme(120));
        assert!(!is_wall_clock_ready_for_acme(1_735_689_599));
        assert!(is_wall_clock_ready_for_acme(1_735_689_600));
    }

    #[test]
    fn detects_bad_nonce_and_account_does_not_exist_and_quarantines_corrupt_config() {
        assert!(is_acme_bad_nonce(
            400,
            r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"JWS has an invalid anti-replay nonce"}"#
        ));
        assert!(!is_acme_bad_nonce(200, "urn:ietf:params:acme:error:badNonce"));
        assert!(!is_acme_bad_nonce(400, r#"{"type":"urn:ietf:params:acme:error:malformed"}"#));

        assert!(is_acme_account_not_found(
            400,
            r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist"}"#
        ));
        assert!(is_acme_account_not_found(
            404,
            r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist"}"#
        ));
        assert!(!is_acme_account_not_found(200, "accountDoesNotExist"));

        let sbx = crate::paths::TestSandbox::new("acme-corrupt");
        sbx.write(ACME_CONFIG_PATH, "{corrupt json");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let cfg = load_config();
            assert!(!cfg.enabled);
            assert!(cfg.domains.is_empty());
            let dir = sbx.root.join("etc/cellcore");
            let quarantined = fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("acme.json.corrupt."));
            assert!(quarantined, "corrupt acme.json must be quarantined via load_json_or_default");
        });
    }

    #[test]
    fn account_url_persist_preserves_concurrent_user_edits_and_resets() {
        let sbx = crate::paths::TestSandbox::new("acme-race");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            // Initial config loaded before issuance starts.
            let initial = AcmeConfig {
                enabled: true,
                email: "old@example.com".into(),
                domains: vec!["old.example.com".into()],
                renew_before_days: 30,
                ..Default::default()
            };
            save_config(&initial).unwrap();

            // Simulate user concurrently editing config on disk while issuance is in flight.
            update_config_locked(|c| {
                c.email = "new@example.com".into();
                c.domains = vec!["new.example.com".into()];
                c.renew_before_days = 14;
                Ok(())
            })
            .unwrap();

            // Issuance registers an account URL and persists ONLY the account_urls key.
            persist_account_url_update(
                "letsencrypt|https://acme-v02.api.letsencrypt.org/directory",
                Some("https://acme-v02.api.letsencrypt.org/acme/acct/12345"),
            )
            .unwrap();

            let after = load_config();
            assert_eq!(after.email, "new@example.com", "concurrent email edit must not be reverted");
            assert_eq!(after.domains, vec!["new.example.com"], "concurrent domain edit must not be reverted");
            assert_eq!(after.renew_before_days, 14, "concurrent renew_before_days must not be reverted");
            assert_eq!(
                after
                    .account_urls
                    .get("letsencrypt|https://acme-v02.api.letsencrypt.org/directory")
                    .map(String::as_str),
                Some("https://acme-v02.api.letsencrypt.org/acme/acct/12345")
            );

            // Simulate concurrent DELETE / reset while issuance is in flight.
            let before_epoch = RESET_EPOCH.load(Ordering::Acquire);
            reset_acme_cert_and_disable().unwrap();
            assert!(RESET_EPOCH.load(Ordering::Acquire) > before_epoch);
            let after_reset = load_config();
            assert!(!after_reset.enabled, "reset must disable ACME");

            // Even if a late account URL removal happens, it must NOT re-enable ACME.
            persist_account_url_update(
                "letsencrypt|https://acme-v02.api.letsencrypt.org/directory",
                None,
            )
            .unwrap();
            let final_cfg = load_config();
            assert!(!final_cfg.enabled, "account_urls update must never re-enable after reset");
            assert!(final_cfg.account_urls.is_empty());
        });
    }

    #[test]
    fn http01_ssrf_guard_rejects_internal_and_allows_public_ips() {
        let forbidden = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.120.240",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
        ];
        for s in forbidden {
            let ip: std::net::IpAddr = s.parse().unwrap();
            assert!(is_forbidden_http01_ip(ip), "{s} must be refused");
            assert!(validate_http01_ips("internal.test", &[ip]).is_err(), "{s}");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "2606:4700:4700::1111",
        ];
        for s in allowed {
            let ip: std::net::IpAddr = s.parse().unwrap();
            assert!(!is_forbidden_http01_ip(ip), "{s} should be allowed");
            assert!(validate_http01_ips("public.example.com", &[ip]).is_ok(), "{s}");
        }

        // Mixed resolution (one public + one private) must still fail closed.
        let mixed = [
            "1.1.1.1".parse::<std::net::IpAddr>().unwrap(),
            "192.168.224.1".parse::<std::net::IpAddr>().unwrap(),
        ];
        assert!(validate_http01_ips("split.example.com", &mixed).is_err());
        assert!(validate_http01_ips("empty.example.com", &[]).is_err());

        // ZoneCore CLI provider parses cleanly.
        assert_eq!(parse_dns_provider_cli("zonecore"), Ok(DnsProvider::Zonecore));
    }

    #[tokio::test]
    async fn post_acme_issue_sets_running_state_before_returning() {
        let sbx = crate::paths::TestSandbox::new("acme-issue-race");
        let ctx = crate::http::HttpCtx::for_tests(&sbx.root);
        // Use Custom issuer with invalid http:// directory URL so the background task
        // fails fast without touching the network, while verifying post_acme_issue
        // synchronously flips runState.running=true before returning 200 OK.
        let cfg = AcmeConfig {
            enabled: true,
            issuer: AcmeIssuer::Custom,
            custom_directory_url: "http://invalid.local/acme".into(),
            domains: vec!["gw.example.com".into()],
            validation: ValidationMethod::Dns01,
            ..Default::default()
        };
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                save_config(&cfg).unwrap();
                {
                    let mut st = run_state().write().await;
                    st.running = false;
                    st.last_error = Some("stale error".into());
                }
                let resp = post_acme_issue(State(ctx.clone())).await;
                assert_eq!(resp.status(), StatusCode::OK);
                // Immediately after post_acme_issue returns (before yielding), run_state
                // must already report running=true and cleared last_error.
                {
                    let st = run_state().read().await;
                    assert!(st.running, "runState.running must be true immediately when post_acme_issue returns");
                    assert!(st.last_error.is_none(), "stale last_error must be cleared before returning");
                }
                // Wait for the spawned background task to finish and release ISSUE_LOCK.
                let _settled = issue_lock().lock().await;
                let st = run_state().read().await;
                assert!(!st.running, "runState.running must clear once background task completes");
                assert!(st.last_error.as_deref().is_some_and(|e| e.contains("https://")));
            })
            .await;
    }
}
