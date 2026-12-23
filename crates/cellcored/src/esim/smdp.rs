//! GSMA `SGP.22 v2.x` `ES9+` SM-DP+ HTTPS client (`tokio-rustls` + `hyper`),
//! LPA activation code parser, confirmation code hashing, SSRF guard, and
//! full remote profile provisioning pipeline.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};

use axum::body::{Body, to_bytes};
use hyper::{Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::{
    apdu::{ApduError, Es10Session},
    asn1::{self, Asn1Error},
};

const SMDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SMDP_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Upper bound on SM-DP+ JSON responses (BPP base64 is typically 40–250 KiB).
const MAX_SMDP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const ESIM_EXTRA_CA_DIR: &str = "/etc/cellcore/esim-ca";
/// Root the carriers' eSIM download servers are signed with, as published on
/// <https://www.gsma.com/solutions-and-impact/technologies/esim/gsma-root-ci/>.
/// It is trusted for these downloads only; no public CA bundle has it.
const GSMA_ROOTS: [&[u8]; 1] = [include_bytes!("ca/gsma-rsp2-root-ci1.pem")];
const GSMA_ADMIN_PROTOCOL: &str = "gsma/rsp/v2.2.0";

const PATH_INITIATE_AUTH: &str = "/gsma/rsp2/es9plus/initiateAuthentication";
const PATH_AUTHENTICATE_CLIENT: &str = "/gsma/rsp2/es9plus/authenticateClient";
const PATH_GET_BPP: &str = "/gsma/rsp2/es9plus/getBoundProfilePackage";
const PATH_HANDLE_NOTIFICATION: &str = "/gsma/rsp2/es9plus/handleNotification";

#[derive(Debug)]
pub enum SmdpError {
    InvalidActivationCode(String),
    InvalidHost(String),
    SsrfBlocked(String),
    ConfirmationCodeRequired,
    InvalidConfirmationCode(String),
    Tls(String),
    Http(String),
    Protocol(String),
    Apdu(ApduError),
    Asn1(Asn1Error),
}

impl fmt::Display for SmdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidActivationCode(m) => write!(f, "invalid LPA activation code: {m}"),
            Self::InvalidHost(m) => write!(f, "invalid SM-DP+ host: {m}"),
            Self::SsrfBlocked(m) => write!(f, "SM-DP+ target blocked by SSRF guard: {m}"),
            Self::ConfirmationCodeRequired => {
                write!(f, "SM-DP+ requires a confirmation code for this profile")
            }
            Self::InvalidConfirmationCode(m) => write!(f, "invalid confirmation code: {m}"),
            Self::Tls(m) => write!(f, "SM-DP+ TLS error: {m}"),
            Self::Http(m) => write!(f, "SM-DP+ HTTP error: {m}"),
            Self::Protocol(m) => write!(f, "SM-DP+ ES9+ error: {m}"),
            Self::Apdu(e) => write!(f, "{e}"),
            Self::Asn1(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SmdpError {}

impl From<ApduError> for SmdpError {
    fn from(e: ApduError) -> Self {
        Self::Apdu(e)
    }
}

impl From<Asn1Error> for SmdpError {
    fn from(e: Asn1Error) -> Self {
        Self::Asn1(e)
    }
}

// ── Standard Base64 (RFC 4648) ──────────────────────────────────────────────

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = (u32::from(data[i]) << 16)
            | (u32::from(data[i + 1]) << 8)
            | u32::from(data[i + 2]);
        out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 63) as usize] as char);
        out.push(B64_TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = u32::from(data[i]) << 16;
            out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8);
            out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
            out.push(B64_TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

pub fn b64_decode(input: &str) -> Result<Vec<u8>, SmdpError> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut seen_pad = false;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return Err(SmdpError::Protocol("unexpected base64 data after padding".into()));
        }
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(SmdpError::Protocol("invalid base64 character".into())),
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if bits >= 6 || acc != 0 {
        return Err(SmdpError::Protocol("truncated or non-canonical base64".into()));
    }
    Ok(out)
}

// ── Activation Code Parser & Confirmation Code Hash ─────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationCode {
    pub smdp_address: String,
    pub matching_id: String,
    pub smdp_oid: Option<String>,
    pub confirmation_code_required: bool,
}

/// Parse a GSMA SGP.22 §4.1 activation code:
/// `LPA:1$<smdpAddress>$<matchingId>[$<oid>][$<confirmationCodeRequired>]`.
pub fn parse_activation_code(raw: &str) -> Result<ActivationCode, SmdpError> {
    let s = raw.trim();
    let rest = s.strip_prefix("LPA:1$").ok_or_else(|| {
        SmdpError::InvalidActivationCode("must start with 'LPA:1$'".into())
    })?;
    let parts: Vec<&str> = rest.split('$').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return Err(SmdpError::InvalidActivationCode(
            "expected LPA:1$<smdpAddress>$<matchingId>[$<oid>][$<ccRequired>]".into(),
        ));
    }
    let smdp_address = parts[0].trim();
    if smdp_address.is_empty() {
        return Err(SmdpError::InvalidActivationCode(
            "SM-DP+ address must not be empty".into(),
        ));
    }
    let matching_id = parts[1].trim();
    if matching_id.bytes().any(|b| b.is_ascii_control()) || matching_id.len() > 255 {
        return Err(SmdpError::InvalidActivationCode(
            "invalid matchingId".into(),
        ));
    }
    let smdp_oid = parts
        .get(2)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(|v| v.to_string());
    if let Some(ref oid) = smdp_oid
        && !oid.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err(SmdpError::InvalidActivationCode(
            "SM-DP+ OID must contain only digits and dots".into(),
        ));
    }
    let confirmation_code_required = match parts.get(3).map(|v| v.trim()) {
        None | Some("") | Some("0") => false,
        Some("1") => true,
        Some(other) => {
            return Err(SmdpError::InvalidActivationCode(format!(
                "invalid confirmationCodeRequired flag {other:?} (expected 0 or 1)"
            )));
        }
    };
    Ok(ActivationCode {
        smdp_address: smdp_address.to_string(),
        matching_id: matching_id.to_string(),
        smdp_oid,
        confirmation_code_required,
    })
}

/// Compute GSMA SGP.22 §5.7.17 `hashCc = SHA-256(SHA-256(confirmationCode) || transactionId)`.
pub fn hash_confirmation_code(
    confirmation_code: &str,
    transaction_id_hex: &str,
) -> Result<[u8; 32], SmdpError> {
    if confirmation_code.is_empty() {
        return Err(SmdpError::InvalidConfirmationCode(
            "confirmation code must not be empty".into(),
        ));
    }
    let tx_bytes = hex::decode(transaction_id_hex.trim()).map_err(|e| {
        SmdpError::Protocol(format!("invalid transactionId hex {transaction_id_hex:?}: {e}"))
    })?;
    let cc_digest = Sha256::digest(confirmation_code.as_bytes());
    let mut outer = Sha256::new();
    outer.update(cc_digest);
    outer.update(&tx_bytes);
    Ok(outer.finalize().into())
}

// ── Strict HTTPS-Only SM-DP+ Host & SSRF Validation ─────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmdpEndpoint {
    pub host: String,
    pub port: u16,
}

impl SmdpEndpoint {
    pub fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Returns `true` for any IP address prohibited for outbound SM-DP+ connections:
/// loopback (`127/8`, `::1`), RFC 1918 (`10/8`, `172.16/12`, `192.168/16`),
/// link-local (`169.254/16`, `fe80::/10`), deprecated site-local (`fec0::/10`),
/// CGNAT (`100.64/10`), ULA (`fc00::/7`), IETF protocol assignments (`192.0.0/24`
/// incl. local CLAT `192.0.0.2`), benchmarking (`198.18/15`), documentation
/// TEST-NETs (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`), discard (`100::/64`),
/// unspecified (`0/8`, `::`), multicast (`224/4`, `ff00::/8`), reserved/broadcast
/// (`240/4`), IPv4-compatible (`::/96`), IPv4-mapped (`::ffff:0:0/96`),
/// NAT64 well-known (`64:ff9b::/96`) targeting any forbidden IPv4, and
/// NAT64 local-use (`64:ff9b:1::/48`, RFC 8215).
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0 // 0.0.0.0/8 (unspecified / this-network)
        || a == 10 // 10.0.0.0/8 (RFC 1918)
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 (CGNAT RFC 6598)
        || a == 127 // 127.0.0.0/8 (loopback)
        || (a == 169 && b == 254) // 169.254.0.0/16 (link-local)
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 (RFC 1918)
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 (IETF protocol assignments incl. clat0 192.0.0.2)
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 (TEST-NET-1 RFC 5737)
        || (a == 192 && b == 168) // 192.168.0.0/16 (RFC 1918)
        || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 (benchmarking RFC 2544)
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 (TEST-NET-2 RFC 5737)
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 (TEST-NET-3 RFC 5737)
        || a >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let segs = ip.segments();
    // IPv4-compatible IPv6 (::/96, deprecated RFC 4291; also covers :: and ::1)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052): inspect embedded trailing IPv4
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_forbidden_ipv4(embedded);
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215): strictly private/local translation
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (segs[0] & 0xFFC0) == 0xFE80 // fe80::/10 link-local
        || (segs[0] & 0xFFC0) == 0xFEC0 // fec0::/10 deprecated site-local
        || (segs[0] & 0xFE00) == 0xFC00 // fc00::/7 ULA
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // 100::/64 discard
}

/// Strictly validate an SM-DP+ address before DNS resolution or connection.
///
/// Enforces HTTPS-only (rejects `http://` or any non-`https://` scheme), rejects
/// bare or bracketed IP literals, rejects path/query/userinfo smuggling, and
/// requires a valid multi-label public FQDN.
pub fn validate_smdp_host(raw: &str) -> Result<SmdpEndpoint, SmdpError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 260 {
        return Err(SmdpError::InvalidHost("SM-DP+ host is empty or too long".into()));
    }
    if s.bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SmdpError::InvalidHost(
            "SM-DP+ host contains control or whitespace characters".into(),
        ));
    }

    let authority = if let Some((scheme, rest)) = s.split_once("://") {
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(SmdpError::SsrfBlocked(format!(
                "non-HTTPS scheme {scheme:?} is forbidden"
            )));
        }
        rest
    } else {
        s
    };

    if authority
        .bytes()
        .any(|b| matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        return Err(SmdpError::InvalidHost(
            "SM-DP+ host must not contain userinfo, path, query, or fragment".into(),
        ));
    }

    if authority.starts_with('[') || authority.contains(']') {
        return Err(SmdpError::SsrfBlocked(
            "IPv6 literals are not permitted for SM-DP+ hosts".into(),
        ));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if h.contains(':') {
                // Unbracketed IPv6 literal
                return Err(SmdpError::SsrfBlocked(
                    "IP literals are not permitted for SM-DP+ hosts".into(),
                ));
            }
            let port_num: u16 = p.parse().map_err(|_| {
                SmdpError::InvalidHost(format!("invalid SM-DP+ port {p:?}"))
            })?;
            if port_num == 0 {
                return Err(SmdpError::InvalidHost("port 0 is invalid".into()));
            }
            (h, port_num)
        }
        None => (authority, 443u16),
    };

    let host_lower = host.to_ascii_lowercase();
    if host_lower.parse::<IpAddr>().is_ok() {
        return Err(SmdpError::SsrfBlocked(format!(
            "IP literal {host_lower:?} is not permitted for SM-DP+ hosts"
        )));
    }

    if host_lower.is_empty()
        || host_lower.len() > 253
        || !host_lower.contains('.')
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return Err(SmdpError::SsrfBlocked(format!(
            "hostname {host_lower:?} is not a valid public FQDN"
        )));
    }

    for label in host_lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(SmdpError::InvalidHost(format!(
                "invalid DNS label {label:?} in SM-DP+ host"
            )));
        }
    }

    Ok(SmdpEndpoint {
        host: host_lower,
        port,
    })
}

// ── TLS Root Store (GSMA root + system bundle + optional operator dir) ──────

static SMDP_TLS_CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();

fn build_smdp_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for pem in GSMA_ROOTS {
        let der = CertificateDer::from_pem_slice(pem).map_err(|e| format!("GSMA root: {e}"))?;
        roots.add(der).map_err(|e| format!("GSMA root: {e}"))?;
    }
    let gsma = roots.len();
    let bundle_paths = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-bundle.crt",
    ];
    for p in bundle_paths {
        if Path::new(p).exists()
            && let Ok(iter) = CertificateDer::pem_file_iter(p)
        {
            for cert in iter.flatten() {
                let _ = roots.add(cert);
            }
            if roots.len() > gsma {
                break;
            }
        }
    }
    if roots.len() == gsma
        && let Ok(rd) = std::fs::read_dir("/etc/ssl/certs")
    {
        for ent in rd.flatten() {
            let path = ent.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "pem" | "crt"))
                && let Ok(iter) = CertificateDer::pem_file_iter(&path)
            {
                for cert in iter.flatten() {
                    let _ = roots.add(cert);
                }
            }
        }
    }
    // Optional further roots installed by the operator.
    let extra_dir = crate::paths::p(ESIM_EXTRA_CA_DIR);
    if let Ok(rd) = std::fs::read_dir(&extra_dir) {
        for ent in rd.flatten() {
            let path = ent.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "pem" | "crt"))
                && let Ok(iter) = CertificateDer::pem_file_iter(&path)
            {
                for cert in iter.flatten() {
                    let _ = roots.add(cert);
                }
            }
        }
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS protocol config: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn smdp_tls_config() -> Result<Arc<rustls::ClientConfig>, SmdpError> {
    SMDP_TLS_CFG
        .get_or_init(build_smdp_tls_config)
        .clone()
        .map_err(SmdpError::Tls)
}

// ── ES9+ Wire JSON Types ────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Es9Header {
    function_execution_status: Option<FunctionExecutionStatus>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FunctionExecutionStatus {
    status: String,
    status_code_data: Option<StatusCodeData>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatusCodeData {
    subject_code: Option<String>,
    reason_code: Option<String>,
    message: Option<String>,
}

fn check_es9_header(hdr: Option<&Es9Header>, op: &str) -> Result<(), SmdpError> {
    let Some(st) = hdr.and_then(|h| h.function_execution_status.as_ref()) else {
        return Ok(());
    };
    if st.status == "Executed-Success" || st.status == "Executed-WithWarning" {
        return Ok(());
    }
    let detail = st
        .status_code_data
        .as_ref()
        .map(|d| {
            format!(
                "subject={} reason={} message={}",
                d.subject_code.as_deref().unwrap_or("-"),
                d.reason_code.as_deref().unwrap_or("-"),
                d.message.as_deref().unwrap_or("-")
            )
        })
        .unwrap_or_else(|| "no detail".into());
    Err(SmdpError::Protocol(format!(
        "{op} returned status={} ({detail})",
        st.status
    )))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitiateAuthResp {
    header: Option<Es9Header>,
    transaction_id: Option<String>,
    server_signed1: Option<String>,
    server_signature1: Option<String>,
    #[serde(rename = "euiccCiPKIdToBeUsed")]
    euicc_ci_pk_id_to_be_used: Option<String>,
    server_certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticateClientResp {
    header: Option<Es9Header>,
    transaction_id: Option<String>,
    profile_metadata: Option<String>,
    smdp_signed2: Option<String>,
    smdp_signature2: Option<String>,
    smdp_certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetBppResp {
    header: Option<Es9Header>,
    bound_profile_package: Option<String>,
}

// ── SM-DP+ HTTPS Client ─────────────────────────────────────────────────────

#[derive(Clone)]
pub struct SmdpClient {
    #[cfg(test)]
    test_loopback: Option<(SocketAddr, String)>,
}

impl Default for SmdpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SmdpClient {
    pub fn new() -> Self {
        Self {
            #[cfg(test)]
            test_loopback: None,
        }
    }

    #[cfg(test)]
    pub fn for_test_loopback(addr: SocketAddr, host: &str) -> Self {
        Self {
            test_loopback: Some((addr, host.to_string())),
        }
    }

    async fn post_json(
        &self,
        smdp_address: &str,
        path: &str,
        payload: &serde_json::Value,
    ) -> Result<(StatusCode, Vec<u8>), SmdpError> {
        let body_bytes = serde_json::to_vec(payload)
            .map_err(|e| SmdpError::Http(format!("serialize request JSON: {e}")))?;

        #[cfg(test)]
        if let Some((addr, ref host)) = self.test_loopback {
            let tcp = tokio::time::timeout(SMDP_CONNECT_TIMEOUT, TcpStream::connect(addr))
                .await
                .map_err(|_| SmdpError::Http("test SM-DP+ connect timed out".into()))?
                .map_err(|e| SmdpError::Http(format!("test SM-DP+ connect: {e}")))?;
            return send_http1_post(tcp, host, path, body_bytes).await;
        }

        let ep = validate_smdp_host(smdp_address)?;
        let addrs: Vec<SocketAddr> =
            tokio::time::timeout(SMDP_CONNECT_TIMEOUT, tokio::net::lookup_host((ep.host.as_str(), ep.port)))
                .await
                .map_err(|_| SmdpError::Http(format!("DNS lookup timed out for {}", ep.host)))?
                .map_err(|e| SmdpError::Http(format!("DNS lookup failed for {}: {e}", ep.host)))?
                .collect();

        if addrs.is_empty() {
            return Err(SmdpError::Http(format!(
                "DNS returned no addresses for {}",
                ep.host
            )));
        }
        // Reject if ANY resolved address is in a forbidden private/loopback/link-local/CGNAT range.
        for sa in &addrs {
            if is_forbidden_ip(sa.ip()) {
                return Err(SmdpError::SsrfBlocked(format!(
                    "{} resolved to prohibited address {}",
                    ep.host,
                    sa.ip()
                )));
            }
        }

        let mut last_err = None;
        let mut connected = None;
        for sa in addrs {
            match tokio::time::timeout(SMDP_CONNECT_TIMEOUT, TcpStream::connect(sa)).await {
                Ok(Ok(stream)) => {
                    connected = Some(stream);
                    break;
                }
                Ok(Err(e)) => last_err = Some(format!("{sa}: {e}")),
                Err(_) => last_err = Some(format!("{sa}: connect timed out")),
            }
        }
        let tcp = connected.ok_or_else(|| {
            SmdpError::Http(format!(
                "failed to connect to {}: {}",
                ep.host,
                last_err.unwrap_or_else(|| "no reachable address".into())
            ))
        })?;

        let tls_cfg = smdp_tls_config()?;
        let server_name = ServerName::try_from(ep.host.clone())
            .map_err(|_| SmdpError::Tls(format!("invalid TLS SNI {:?}", ep.host)))?;
        let connector = TlsConnector::from(tls_cfg);
        let tls_stream = tokio::time::timeout(SMDP_CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| SmdpError::Tls(format!("TLS handshake timed out for {}", ep.host)))?
            .map_err(|e| SmdpError::Tls(format!("TLS handshake failed for {}: {e}", ep.host)))?;

        send_http1_post(tls_stream, &ep.host_header(), path, body_bytes).await
    }

    async fn handle_notification_raw(
        &self,
        notification_address: &str,
        pending_notification_der: &[u8],
    ) -> Result<(), SmdpError> {
        let payload = serde_json::json!({
            "pendingNotification": b64_encode(pending_notification_der),
        });
        let (status, body) = self
            .post_json(notification_address, PATH_HANDLE_NOTIFICATION, &payload)
            .await?;
        if status == StatusCode::NO_CONTENT || status == StatusCode::OK {
            return Ok(());
        }
        Err(SmdpError::Http(format!(
            "handleNotification returned HTTP {} ({})",
            status.as_u16(),
            String::from_utf8_lossy(&body)
        )))
    }
}

async fn send_http1_post<IO>(
    io: IO,
    host_header: &str,
    path: &str,
    body_bytes: Vec<u8>,
) -> Result<(StatusCode, Vec<u8>), SmdpError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| SmdpError::Http(format!("HTTP/1.1 handshake failed: {e}")))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, host_header)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json")
        .header(header::USER_AGENT, "gsma-rsp-lpad")
        .header("X-Admin-Protocol", GSMA_ADMIN_PROTOCOL)
        .header(header::CONNECTION, "close")
        .body(Body::from(body_bytes))
        .map_err(|e| SmdpError::Http(format!("build request: {e}")))?;

    let resp = tokio::time::timeout(SMDP_REQUEST_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| SmdpError::Http(format!("request timed out on {path}")))?
        .map_err(|e| SmdpError::Http(format!("request failed on {path}: {e}")))?;

    let status = resp.status();
    let raw = tokio::time::timeout(
        SMDP_REQUEST_TIMEOUT,
        to_bytes(Body::new(resp.into_body()), MAX_SMDP_RESPONSE_BYTES),
    )
    .await
    .map_err(|_| SmdpError::Http(format!("response body timed out on {path}")))?
    .map_err(|e| SmdpError::Http(format!("read response body on {path}: {e}")))?;

    conn_task.abort();
    Ok((status, raw.to_vec()))
}

// ── Full GSMA SGP.22 Remote Provisioning Pipeline ───────────────────────────

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationFlushReport {
    pub flushed: usize,
    pub remaining: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadOutcome {
    pub transaction_id: String,
    pub smdp_address: String,
    pub iccid: Option<String>,
    pub profile_name: Option<String>,
    pub service_provider_name: Option<String>,
    pub isdp_aid: Option<String>,
    pub notifications_flushed: usize,
    /// `None` when the card did not list them.
    pub notifications_pending: Option<usize>,
}

/// Flush pending notifications on the eUICC by delivering each to its
/// `notificationAddress` via `ES9+.HandleNotification` and removing acknowledged
/// entries via `ES10b.RemoveNotificationFromList`.
pub async fn flush_notifications(
    session: &Es10Session,
    client_override: Option<&SmdpClient>,
) -> Result<NotificationFlushReport, SmdpError> {
    let retr_der = session
        .transceive(&asn1::encode_retrieve_notifications_req(None))
        .await?;
    let pending = asn1::decode_retrieve_notifications_resp(&retr_der)?;
    let default_client = SmdpClient::new();
    let client = client_override.unwrap_or(&default_client);

    let mut report = NotificationFlushReport::default();
    for note in pending {
        if note.notification_address.is_empty() {
            report.remaining += 1;
            continue;
        }
        match client
            .handle_notification_raw(&note.notification_address, &note.raw_der)
            .await
        {
            Ok(()) => {
                let rm_req = asn1::encode_remove_notification_req(note.seq_number);
                if let Ok(rm_resp) = session.transceive(&rm_req).await
                    && asn1::decode_remove_notification_resp(&rm_resp).is_ok()
                {
                    report.flushed += 1;
                } else {
                    report.remaining += 1;
                    report.errors.push(format!(
                        "delivered seq {} but RemoveNotificationFromList failed",
                        note.seq_number
                    ));
                }
            }
            Err(e) => {
                report.remaining += 1;
                report
                    .errors
                    .push(format!("seq {} ({}): {e}", note.seq_number, note.notification_address));
            }
        }
    }
    Ok(report)
}

/// Execute the full GSMA SGP.22 v2.x remote provisioning sequence:
/// 1. `ES10b.GetEuiccChallenge` + `ES10b.GetEuiccInfo1`
/// 2. `ES9+.InitiateAuthentication`
/// 3. `ES10b.AuthenticateServer`
/// 4. `ES9+.AuthenticateClient`
/// 5. `ES10b.PrepareDownload` (with optional `hashCc`)
/// 6. `ES9+.GetBoundProfilePackage`
/// 7. Segmented `ES10b.LoadBoundProfilePackage`
/// 8. Best-effort `ES9+.HandleNotification` + `ES10b.RemoveNotificationFromList`
pub async fn download_profile(
    session: &Es10Session,
    code: &ActivationCode,
    confirmation_code: Option<&str>,
    imei: Option<&str>,
    client: &SmdpClient,
) -> Result<DownloadOutcome, SmdpError> {
    let ep = validate_smdp_host(&code.smdp_address)?;
    let smdp_host_for_es9 = ep.host_header();

    if code.confirmation_code_required && confirmation_code.is_none_or(|c| c.is_empty()) {
        return Err(SmdpError::ConfirmationCodeRequired);
    }

    // Step 1: ES10b.GetEuiccChallenge + ES10b.GetEuiccInfo1
    let ch_resp = session
        .transceive(&asn1::encode_get_euicc_challenge_req())
        .await?;
    let challenge = asn1::decode_get_euicc_challenge_resp(&ch_resp)?;

    let info1_resp = session
        .transceive(&asn1::encode_get_euicc_info1_req())
        .await?;
    let info1 = asn1::decode_get_euicc_info1_resp(&info1_resp)?;

    // Step 2: ES9+.InitiateAuthentication
    let init_req = serde_json::json!({
        "euiccChallenge": b64_encode(&challenge),
        "euiccInfo1": b64_encode(&info1.raw_der),
        "smdpAddress": smdp_host_for_es9,
    });
    let (status, raw_init) = client
        .post_json(&code.smdp_address, PATH_INITIATE_AUTH, &init_req)
        .await?;
    if status != StatusCode::OK {
        return Err(SmdpError::Http(format!(
            "initiateAuthentication returned HTTP {}",
            status.as_u16()
        )));
    }
    let init: InitiateAuthResp = serde_json::from_slice(&raw_init)
        .map_err(|e| SmdpError::Protocol(format!("parse initiateAuthentication JSON: {e}")))?;
    check_es9_header(init.header.as_ref(), "initiateAuthentication")?;

    let tx_id = init
        .transaction_id
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SmdpError::Protocol("initiateAuthentication missing transactionId".into()))?;
    let server_signed1 = b64_decode(
        init.server_signed1
            .as_deref()
            .ok_or_else(|| SmdpError::Protocol("missing serverSigned1".into()))?,
    )?;
    let server_signature1 = b64_decode(
        init.server_signature1
            .as_deref()
            .ok_or_else(|| SmdpError::Protocol("missing serverSignature1".into()))?,
    )?;
    let euicc_ci_pk_id = b64_decode(
        init.euicc_ci_pk_id_to_be_used
            .as_deref()
            .ok_or_else(|| SmdpError::Protocol("missing euiccCiPKIdToBeUsed".into()))?,
    )?;
    let server_cert = b64_decode(
        init.server_certificate
            .as_deref()
            .ok_or_else(|| SmdpError::Protocol("missing serverCertificate".into()))?,
    )?;

    // Step 3: ES10b.AuthenticateServer
    let auth_srv_req = asn1::encode_authenticate_server_req(
        &server_signed1,
        &server_signature1,
        &euicc_ci_pk_id,
        &server_cert,
        &code.matching_id,
        imei,
    );
    let auth_srv_raw = session.transceive(&auth_srv_req).await?;
    let auth_srv_resp = asn1::decode_authenticate_server_resp(&auth_srv_raw)?;

    // Step 4: ES9+.AuthenticateClient
    let auth_cli_req = serde_json::json!({
        "transactionId": tx_id,
        "authenticateServerResponse": b64_encode(&auth_srv_resp),
    });
    let (status, raw_cli) = client
        .post_json(&code.smdp_address, PATH_AUTHENTICATE_CLIENT, &auth_cli_req)
        .await?;
    if status != StatusCode::OK {
        return Err(SmdpError::Http(format!(
            "authenticateClient returned HTTP {}",
            status.as_u16()
        )));
    }
    let cli: AuthenticateClientResp = serde_json::from_slice(&raw_cli)
        .map_err(|e| SmdpError::Protocol(format!("parse authenticateClient JSON: {e}")))?;
    check_es9_header(cli.header.as_ref(), "authenticateClient")?;

    let tx_id = cli.transaction_id.filter(|s| !s.is_empty()).unwrap_or(tx_id);
    let smdp_signed2 = b64_decode(
        cli.smdp_signed2
            .as_deref()
            .ok_or_else(|| SmdpError::Protocol("missing smdpSigned2".into()))?,
    )?;
    let smdp_signature2 = b64_decode(
        cli.smdp_signature2
            .as_deref()
            .ok_or_else(|| SmdpError::Protocol("missing smdpSignature2".into()))?,
    )?;
    let smdp_cert = b64_decode(
        cli.smdp_certificate
            .as_deref()
            .ok_or_else(|| SmdpError::Protocol("missing smdpCertificate".into()))?,
    )?;
    let preview = cli
        .profile_metadata
        .as_deref()
        .and_then(|b64| b64_decode(b64).ok())
        .and_then(|der| asn1::decode_store_metadata_preview(&der));

    // Step 5: ES10b.PrepareDownload
    let cc_required =
        code.confirmation_code_required || asn1::decode_smdp_signed2_cc_required(&smdp_signed2);
    let hash_cc = match confirmation_code.filter(|c| !c.is_empty()) {
        Some(cc) => Some(hash_confirmation_code(cc, &tx_id)?),
        None if cc_required => return Err(SmdpError::ConfirmationCodeRequired),
        None => None,
    };
    let prep_req = asn1::encode_prepare_download_req(
        &smdp_signed2,
        &smdp_signature2,
        hash_cc.as_ref(),
        &smdp_cert,
    );
    let prep_raw = session.transceive(&prep_req).await?;
    let prep_resp = asn1::decode_prepare_download_resp(&prep_raw)?;

    // Step 6: ES9+.GetBoundProfilePackage
    let bpp_req = serde_json::json!({
        "transactionId": tx_id,
        "prepareDownloadResponse": b64_encode(&prep_resp),
    });
    let (status, raw_bpp) = client
        .post_json(&code.smdp_address, PATH_GET_BPP, &bpp_req)
        .await?;
    if status != StatusCode::OK {
        return Err(SmdpError::Http(format!(
            "getBoundProfilePackage returned HTTP {}",
            status.as_u16()
        )));
    }
    let bpp_json: GetBppResp = serde_json::from_slice(&raw_bpp)
        .map_err(|e| SmdpError::Protocol(format!("parse getBoundProfilePackage JSON: {e}")))?;
    check_es9_header(bpp_json.header.as_ref(), "getBoundProfilePackage")?;
    let bpp_der = b64_decode(
        bpp_json
            .bound_profile_package
            .as_deref()
            .ok_or_else(|| SmdpError::Protocol("missing boundProfilePackage".into()))?,
    )?;

    // Step 7: Segmented ES10b.LoadBoundProfilePackage
    let segments = asn1::split_bpp_segments(&bpp_der)?;
    let mut install_resp = Vec::new();
    for seg in segments {
        let resp = session.transceive(&seg).await?;
        if !resp.is_empty() {
            install_resp = resp;
            // Early ProfileInstallationResult indicates either completion or abort.
            break;
        }
    }
    if install_resp.is_empty() {
        return Err(SmdpError::Protocol(
            "eUICC did not return ProfileInstallationResult (BF37)".into(),
        ));
    }
    let install_result = asn1::decode_profile_installation_result(&install_resp)?;

    // Step 8: Best-effort notification flush
    let flush = flush_notifications(session, Some(client)).await.ok();

    Ok(DownloadOutcome {
        transaction_id: tx_id,
        smdp_address: smdp_host_for_es9,
        iccid: preview.as_ref().and_then(|p| p.iccid.clone()),
        profile_name: preview.as_ref().and_then(|p| p.profile_name.clone()),
        service_provider_name: preview
            .as_ref()
            .and_then(|p| p.service_provider_name.clone()),
        isdp_aid: install_result.aid,
        notifications_flushed: flush.as_ref().map_or(0, |f| f.flushed),
        notifications_pending: flush.map(|f| f.remaining),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Json, Router, routing::post};
    use tokio::net::TcpListener;

    use crate::qmi::{
        QmiError,
        codec::{TlvWriter, find_tlv, make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
        uim::{UIM_CLOSE_LOGICAL_CHANNEL, UIM_OPEN_LOGICAL_CHANNEL, UIM_SEND_APDU},
    };

    /// The library must accept the GSMA root although it marks its policies critical.
    #[test]
    fn gsma_root_is_trusted_for_downloads() {
        assert!(build_smdp_tls_config().is_ok());
    }

    /// Needs the internet: `cargo test -p cellcored -- --ignored real_download_servers`.
    #[tokio::test]
    #[ignore = "contacts carrier download servers"]
    async fn real_download_servers_pass_the_certificate_check() {
        for host in ["t-mobile.idemia.io", "cust-005-v4-prod-atl2.gdsb.net", "rsp.truphone.com", "smdp.io"] {
            let tcp = TcpStream::connect((host, 443)).await.unwrap();
            let name = ServerName::try_from(host.to_string()).unwrap();
            let res = TlsConnector::from(smdp_tls_config().unwrap()).connect(name, tcp).await;
            assert!(res.is_ok(), "{host}: {:?}", res.err());
        }
    }

    #[test]
    fn parses_lpa_activation_codes() {
        let a = parse_activation_code("LPA:1$smdp.example.com$MATCH-001").unwrap();
        assert_eq!(a.smdp_address, "smdp.example.com");
        assert_eq!(a.matching_id, "MATCH-001");
        assert_eq!(a.smdp_oid, None);
        assert!(!a.confirmation_code_required);

        let b = parse_activation_code("LPA:1$smdp.example.com:8443$ABC$1.2.3.4$1").unwrap();
        assert_eq!(b.smdp_address, "smdp.example.com:8443");
        assert_eq!(b.matching_id, "ABC");
        assert_eq!(b.smdp_oid.as_deref(), Some("1.2.3.4"));
        assert!(b.confirmation_code_required);

        let c = parse_activation_code("LPA:1$smdp.example.com$ABC$$0").unwrap();
        assert_eq!(c.smdp_oid, None);
        assert!(!c.confirmation_code_required);

        assert!(parse_activation_code("https://smdp.example.com").is_err());
        assert!(parse_activation_code("LPA:2$smdp.example.com$ABC").is_err());
        assert!(parse_activation_code("LPA:1$$ABC").is_err());
        assert!(parse_activation_code("LPA:1$smdp.example.com$ABC$oid-bad$0").is_err());
        assert!(parse_activation_code("LPA:1$smdp.example.com$ABC$$2").is_err());
    }

    #[test]
    fn confirmation_code_hash_matches_sgp22_spec() {
        // SGP.22 §5.7.17: SHA-256(SHA-256("1234") || 0x01020304)
        let inner = Sha256::digest(b"1234");
        let mut expected = Sha256::new();
        expected.update(inner);
        expected.update([0x01, 0x02, 0x03, 0x04]);
        let expected_arr: [u8; 32] = expected.finalize().into();

        let got = hash_confirmation_code("1234", "01020304").unwrap();
        assert_eq!(got, expected_arr);
        assert!(hash_confirmation_code("", "01020304").is_err());
        assert!(hash_confirmation_code("1234", "ZZZZ").is_err());
    }

    #[test]
    fn ssrf_guard_rejects_private_loopback_link_local_ula_and_non_https() {
        // Valid public FQDNs
        let ep = validate_smdp_host("smdp.gsma.example.com").unwrap();
        assert_eq!(ep.host, "smdp.gsma.example.com");
        assert_eq!(ep.port, 443);
        let ep2 = validate_smdp_host("https://SMDP.Example.Com:8443").unwrap();
        assert_eq!(ep2.host, "smdp.example.com");
        assert_eq!(ep2.port, 8443);

        // Non-HTTPS schemes
        assert!(matches!(
            validate_smdp_host("http://smdp.example.com"),
            Err(SmdpError::SsrfBlocked(_))
        ));
        assert!(matches!(
            validate_smdp_host("file:///etc/passwd"),
            Err(SmdpError::SsrfBlocked(_))
        ));

        // IP literals & local hostnames
        for bad in [
            "127.0.0.1",
            "127.0.0.1:443",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "[::1]",
            "[fe80::1]",
            "[fc00::1]",
            "localhost",
            "smdp.localhost",
            "router.local",
            "metadata.internal",
            "singlelabel",
            "smdp.example.com/evil",
            "user@smdp.example.com",
        ] {
            assert!(
                validate_smdp_host(bad).is_err(),
                "expected validate_smdp_host({bad:?}) to fail"
            );
        }

        // Resolved IP checks
        for bad_ip in [
            "0.0.0.0",
            "127.0.0.1",
            "127.255.255.254",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.2",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::192.168.1.1",
            "100::1",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:10.0.0.1",
            "::ffff:192.0.0.2",
            "64:ff9b::192.168.1.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::192.0.0.2",
            "64:ff9b::198.18.0.1",
            "64:ff9b:1::10.0.0.1",
            "64:ff9b:1::1.1.1.1",
        ] {
            let ip: IpAddr = bad_ip.parse().unwrap();
            assert!(is_forbidden_ip(ip), "expected {bad_ip} to be forbidden");
        }

        for good_ip in [
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700::1",
            "2606:4700:4700::1111",
            "64:ff9b::1.1.1.1",
        ] {
            let ip: IpAddr = good_ip.parse().unwrap();
            assert!(!is_forbidden_ip(ip), "expected {good_ip} to be allowed");
        }
    }

    #[test]
    fn base64_roundtrip() {
        for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", &[0u8, 255, 128, 64, 1]] {
            let enc = b64_encode(sample);
            let dec = b64_decode(&enc).unwrap();
            assert_eq!(dec, sample);
        }
        assert!(b64_decode("not!valid").is_err());
    }

    #[tokio::test]
    async fn full_mock_es9plus_download_and_notification_flush() {
        let notif_count = Arc::new(AtomicUsize::new(0));
        let notif_count_srv = Arc::clone(&notif_count);

        // Build realistic minimal DER payloads for mock SM-DP+
        let bf23 = asn1::encode_tlv(asn1::TAG_INIT_SECURE_CHANNEL, &[0x11; 16]);
        let a0 = asn1::encode_tlv(0xA0, &asn1::encode_tlv(0x87, &[0x22; 8]));
        let a1 = asn1::encode_tlv(0xA1, &asn1::encode_tlv(0x88, &[0x33; 8]));
        let a3 = asn1::encode_tlv(0xA3, &asn1::encode_tlv(0x86, &[0x44; 16]));
        let mut bpp_body = Vec::new();
        bpp_body.extend_from_slice(&bf23);
        bpp_body.extend_from_slice(&a0);
        bpp_body.extend_from_slice(&a1);
        bpp_body.extend_from_slice(&a3);
        let bpp_der = asn1::encode_tlv(asn1::TAG_BOUND_PROFILE_PACKAGE, &bpp_body);
        let bpp_b64 = b64_encode(&bpp_der);

        let mut meta_preview = asn1::encode_tlv(
            asn1::TAG_ICCID_OR_EID,
            &asn1::encode_bcd_iccid("8901260012345678901").unwrap(),
        );
        meta_preview.extend_from_slice(&asn1::encode_utf8(0x91, "Test Carrier"));
        meta_preview.extend_from_slice(&asn1::encode_utf8(0x92, "5G Backup"));
        let meta_b64 = b64_encode(&asn1::encode_tlv(asn1::TAG_STORE_METADATA, &meta_preview));

        let app = Router::new()
            .route(
                PATH_INITIATE_AUTH,
                post(|| async move {
                    Json(serde_json::json!({
                        "header": { "functionExecutionStatus": { "status": "Executed-Success" } },
                        "transactionId": "01020304",
                        "serverSigned1": b64_encode(&asn1::encode_tlv(0x30, &[1, 2])),
                        "serverSignature1": b64_encode(&asn1::encode_tlv(0x5F37, &[3, 4])),
                        "euiccCiPKIdToBeUsed": b64_encode(&asn1::encode_tlv(0x04, &[5, 6])),
                        "serverCertificate": b64_encode(&asn1::encode_tlv(0x30, &[7, 8])),
                    }))
                }),
            )
            .route(
                PATH_AUTHENTICATE_CLIENT,
                post(move || {
                    let meta_b64 = meta_b64.clone();
                    async move {
                        let mut signed2 = asn1::encode_tlv(0x80, &[1, 2, 3, 4]);
                        signed2.extend_from_slice(&asn1::encode_bool(0x01, true)); // ccRequiredFlag = true
                        Json(serde_json::json!({
                            "header": { "functionExecutionStatus": { "status": "Executed-Success" } },
                            "transactionId": "01020304",
                            "profileMetadata": meta_b64,
                            "smdpSigned2": b64_encode(&asn1::encode_tlv(0x30, &signed2)),
                            "smdpSignature2": b64_encode(&asn1::encode_tlv(0x5F37, &[9, 10])),
                            "smdpCertificate": b64_encode(&asn1::encode_tlv(0x30, &[11, 12])),
                        }))
                    }
                }),
            )
            .route(
                PATH_GET_BPP,
                post(move || {
                    let bpp_b64 = bpp_b64.clone();
                    async move {
                        Json(serde_json::json!({
                            "header": { "functionExecutionStatus": { "status": "Executed-Success" } },
                            "transactionId": "01020304",
                            "boundProfilePackage": bpp_b64,
                        }))
                    }
                }),
            )
            .route(
                PATH_HANDLE_NOTIFICATION,
                post(move || {
                    let ctr = Arc::clone(&notif_count_srv);
                    async move {
                        ctr.fetch_add(1, Ordering::Relaxed);
                        StatusCode::NO_CONTENT
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let expected_bpp_segments = asn1::split_bpp_segments(&bpp_der).unwrap().len();
        let bpp_seen = Arc::new(AtomicUsize::new(0));
        let bpp_seen_mock = Arc::clone(&bpp_seen);

        let mock_qmi = Arc::new(MockQmiClient::new(move |msg_id, req| {
            let wrap = |resp: &[u8]| -> Result<Vec<(u8, Vec<u8>)>, QmiError> {
                let mut r = resp.to_vec();
                r.extend_from_slice(&[0x90, 0x00]);
                let mut w = TlvWriter::new();
                let mut buf = Vec::with_capacity(2 + r.len());
                buf.extend_from_slice(&(r.len() as u16).to_le_bytes());
                buf.extend_from_slice(&r);
                w.push_bytes(0x10, &buf)?;
                let mut out = parse_tlvs(&make_result_ok_tlv())?;
                out.extend(parse_tlvs(&w.finish())?);
                Ok(out)
            };
            match msg_id {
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
                    let apdu = &raw[2..2 + len];
                    let data = &apdu[5..];
                    if data.starts_with(&[0xBF, 0x2E]) {
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_GET_EUICC_CHALLENGE,
                            &asn1::encode_tlv(0x80, &[0x55; 16]),
                        ))
                    } else if data.starts_with(&[0xBF, 0x20]) {
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_GET_EUICC_INFO1,
                            &asn1::encode_tlv(0x82, &[2, 2, 0]),
                        ))
                    } else if data.starts_with(&[0xBF, 0x38]) {
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_AUTHENTICATE_SERVER,
                            &asn1::encode_tlv(0xA0, &[0x01]),
                        ))
                    } else if data.starts_with(&[0xBF, 0x21]) {
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_PREPARE_DOWNLOAD,
                            &asn1::encode_tlv(0xA0, &[0x02]),
                        ))
                    } else if data.starts_with(&[0xBF, 0x2B]) {
                        // Return 1 pending notification
                        let mut m = asn1::encode_uint(0x80, 7);
                        m.extend_from_slice(&asn1::encode_tlv(0x81, &[0x04, 0x80]));
                        m.extend_from_slice(&asn1::encode_utf8(0x0C, "smdp.example.com"));
                        let note = asn1::encode_tlv(0x30, &asn1::encode_tlv(asn1::TAG_NOTIFICATION_METADATA, &m));
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_RETRIEVE_NOTIFICATIONS_LIST,
                            &asn1::encode_tlv(0xA0, &note),
                        ))
                    } else if data.starts_with(&[0xBF, 0x30]) {
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_REMOVE_NOTIFICATION,
                            &asn1::encode_uint(0x80, 0),
                        ))
                    } else {
                        // BPP segments: return empty until final segment, then ProfileInstallationResult Ok
                        let n = bpp_seen_mock.fetch_add(1, Ordering::Relaxed) + 1;
                        if n < expected_bpp_segments {
                            wrap(&[])
                        } else {
                            let ok_res = asn1::encode_tlv(
                                asn1::TAG_PROFILE_INSTALL_RESULT,
                                &asn1::encode_tlv(
                                    asn1::TAG_INSTALL_RESULT_DATA,
                                    &asn1::encode_tlv(
                                        0xA2,
                                        &asn1::encode_tlv(
                                            0xA0,
                                            &asn1::encode_tlv(0x4F, &[0xA0, 0x00, 0x00, 0x05, 0x59]),
                                        ),
                                    ),
                                ),
                            );
                            wrap(&ok_res)
                        }
                    }
                }
                other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
        }));

        let session = Es10Session::open(mock_qmi, 1).await.unwrap();
        let code = parse_activation_code("LPA:1$smdp.example.com$MATCH-TEST$$1").unwrap();
        let smdp_client = SmdpClient::for_test_loopback(addr, "smdp.example.com");

        let outcome = download_profile(&session, &code, Some("1234"), Some("359123456789012"), &smdp_client)
            .await
            .unwrap();
        session.close().await.unwrap();
        srv.abort();

        assert_eq!(outcome.transaction_id, "01020304");
        assert_eq!(outcome.iccid.as_deref(), Some("8901260012345678901"));
        assert_eq!(outcome.service_provider_name.as_deref(), Some("Test Carrier"));
        assert_eq!(outcome.profile_name.as_deref(), Some("5G Backup"));
        assert_eq!(outcome.isdp_aid.as_deref(), Some("A000000559"));
        assert_eq!(outcome.notifications_flushed, 1);
        assert_eq!(outcome.notifications_pending, Some(0));
        assert_eq!(notif_count.load(Ordering::Relaxed), 1);
        assert_eq!(bpp_seen.load(Ordering::Relaxed), expected_bpp_segments);
    }

    async fn run_mock_bpp_download(final_bpp_resp: Vec<u8>) -> Result<DownloadOutcome, SmdpError> {
        let bf23 = asn1::encode_tlv(asn1::TAG_INIT_SECURE_CHANNEL, &[0x11; 16]);
        let a0 = asn1::encode_tlv(0xA0, &asn1::encode_tlv(0x87, &[0x22; 8]));
        let a1 = asn1::encode_tlv(0xA1, &asn1::encode_tlv(0x88, &[0x33; 8]));
        let a3 = asn1::encode_tlv(0xA3, &asn1::encode_tlv(0x86, &[0x44; 16]));
        let mut bpp_body = Vec::new();
        bpp_body.extend_from_slice(&bf23);
        bpp_body.extend_from_slice(&a0);
        bpp_body.extend_from_slice(&a1);
        bpp_body.extend_from_slice(&a3);
        let bpp_der = asn1::encode_tlv(asn1::TAG_BOUND_PROFILE_PACKAGE, &bpp_body);
        let bpp_b64 = b64_encode(&bpp_der);
        let expected_bpp_segments = asn1::split_bpp_segments(&bpp_der).unwrap().len();

        let app = Router::new()
            .route(
                PATH_INITIATE_AUTH,
                post(|| async move {
                    Json(serde_json::json!({
                        "header": { "functionExecutionStatus": { "status": "Executed-Success" } },
                        "transactionId": "01020304",
                        "serverSigned1": b64_encode(&asn1::encode_tlv(0x30, &[1, 2])),
                        "serverSignature1": b64_encode(&asn1::encode_tlv(0x5F37, &[3, 4])),
                        "euiccCiPKIdToBeUsed": b64_encode(&asn1::encode_tlv(0x04, &[5, 6])),
                        "serverCertificate": b64_encode(&asn1::encode_tlv(0x30, &[7, 8])),
                    }))
                }),
            )
            .route(
                PATH_AUTHENTICATE_CLIENT,
                post(|| async move {
                    let signed2 = asn1::encode_tlv(0x80, &[1, 2, 3, 4]);
                    Json(serde_json::json!({
                        "header": { "functionExecutionStatus": { "status": "Executed-Success" } },
                        "transactionId": "01020304",
                        "smdpSigned2": b64_encode(&asn1::encode_tlv(0x30, &signed2)),
                        "smdpSignature2": b64_encode(&asn1::encode_tlv(0x5F37, &[9, 10])),
                        "smdpCertificate": b64_encode(&asn1::encode_tlv(0x30, &[11, 12])),
                    }))
                }),
            )
            .route(
                PATH_GET_BPP,
                post(move || {
                    let bpp_b64 = bpp_b64.clone();
                    async move {
                        Json(serde_json::json!({
                            "header": { "functionExecutionStatus": { "status": "Executed-Success" } },
                            "transactionId": "01020304",
                            "boundProfilePackage": bpp_b64,
                        }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let bpp_seen = Arc::new(AtomicUsize::new(0));
        let bpp_seen_mock = Arc::clone(&bpp_seen);
        let mock_qmi = Arc::new(MockQmiClient::new(move |msg_id, req| {
            let wrap = |resp: &[u8]| -> Result<Vec<(u8, Vec<u8>)>, QmiError> {
                let mut r = resp.to_vec();
                r.extend_from_slice(&[0x90, 0x00]);
                let mut w = TlvWriter::new();
                let mut buf = Vec::with_capacity(2 + r.len());
                buf.extend_from_slice(&(r.len() as u16).to_le_bytes());
                buf.extend_from_slice(&r);
                w.push_bytes(0x10, &buf)?;
                let mut out = parse_tlvs(&make_result_ok_tlv())?;
                out.extend(parse_tlvs(&w.finish())?);
                Ok(out)
            };
            match msg_id {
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
                    if data.starts_with(&[0xBF, 0x2E]) {
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_GET_EUICC_CHALLENGE,
                            &asn1::encode_tlv(0x80, &[0x55; 16]),
                        ))
                    } else if data.starts_with(&[0xBF, 0x20]) {
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_GET_EUICC_INFO1,
                            &asn1::encode_tlv(0x82, &[2, 2, 0]),
                        ))
                    } else if data.starts_with(&[0xBF, 0x38]) {
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_AUTHENTICATE_SERVER,
                            &asn1::encode_tlv(0xA0, &[0x01]),
                        ))
                    } else if data.starts_with(&[0xBF, 0x21]) {
                        wrap(&asn1::encode_tlv(
                            asn1::TAG_PREPARE_DOWNLOAD,
                            &asn1::encode_tlv(0xA0, &[0x02]),
                        ))
                    } else {
                        let n = bpp_seen_mock.fetch_add(1, Ordering::Relaxed) + 1;
                        if n < expected_bpp_segments {
                            wrap(&[])
                        } else {
                            wrap(&final_bpp_resp)
                        }
                    }
                }
                other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
        }));

        let session = Es10Session::open(mock_qmi, 1).await.unwrap();
        let code = parse_activation_code("LPA:1$smdp.example.com$MATCH-FAILCLOSED").unwrap();
        let smdp_client = SmdpClient::for_test_loopback(addr, "smdp.example.com");
        let res = download_profile(&session, &code, None, None, &smdp_client).await;
        let _ = session.close().await;
        srv.abort();
        res
    }

    #[tokio::test]
    async fn download_fails_closed_when_bf37_missing_or_error() {
        // Missing BF37 (all segments return empty 90 00) -> MUST fail closed with Protocol error
        let missing_err = run_mock_bpp_download(Vec::new()).await.unwrap_err();
        assert!(
            matches!(missing_err, SmdpError::Protocol(ref m) if m.contains("BF37")),
            "expected SmdpError::Protocol mentioning BF37, got {missing_err:?}"
        );

        // Error BF37 (errorResult 0xA1 reason 9 = iccidAlreadyExistsOnEuicc) -> MUST return Err
        let err_bf37 = asn1::encode_tlv(
            asn1::TAG_PROFILE_INSTALL_RESULT,
            &asn1::encode_tlv(
                asn1::TAG_INSTALL_RESULT_DATA,
                &asn1::encode_tlv(
                    0xA2,
                    &asn1::encode_tlv(0xA1, &asn1::encode_uint(0x81, 9)),
                ),
            ),
        );
        let euicc_err = run_mock_bpp_download(err_bf37).await.unwrap_err();
        assert!(
            matches!(
                euicc_err,
                SmdpError::Asn1(Asn1Error::EuiccError {
                    op: "LoadBoundProfilePackage",
                    code: 9,
                    ..
                })
            ),
            "expected EuiccError code 9, got {euicc_err:?}"
        );
    }
}
