use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

pub struct TlsSources<'a> {
    pub acme_cert: &'a str,
    pub acme_key: &'a str,
    pub self_cert: &'a str,
    pub self_key: &'a str,
    pub fallback_cert: &'a str,
    pub fallback_key: &'a str,
}

pub(super) const TLS_SOURCES: TlsSources<'static> = TlsSources {
    acme_cert: "/etc/ssl/acme/fullchain.pem",
    acme_key: "/etc/ssl/acme/privkey.pem",
    self_cert: "/etc/cellcore/tls/cert.pem",
    self_key: "/etc/cellcore/tls/key.pem",
    fallback_cert: "/etc/uhttpd.crt",
    fallback_key: "/etc/uhttpd.key",
};

/// Resolve the active TLS certificate/key pair in priority order:
/// 1. Trusted ACME pair (`/etc/ssl/acme/{fullchain,privkey}.pem`)
/// 2. CellCore-managed self-signed ECDSA pair (`/etc/cellcore/tls/{cert,key}.pem`)
/// 3. Existing OpenWrt `uhttpd` self-signed pair (`/etc/uhttpd.{crt,key}`)
///
/// Both halves must exist so cert and key always match.
pub fn resolve_tls_pair(src: &TlsSources) -> (PathBuf, PathBuf) {
    let p = crate::paths::p;
    for (c, k) in [
        (src.acme_cert, src.acme_key),
        (src.self_cert, src.self_key),
        (src.fallback_cert, src.fallback_key),
    ] {
        if c.is_empty() || k.is_empty() {
            continue;
        }
        let (cp, kp) = (p(c), p(k));
        if Path::new(&cp).exists() && Path::new(&kp).exists() {
            return (PathBuf::from(cp), PathBuf::from(kp));
        }
    }
    let target_c = if !src.self_cert.is_empty() { src.self_cert } else { src.fallback_cert };
    let target_k = if !src.self_key.is_empty() { src.self_key } else { src.fallback_key };
    (PathBuf::from(p(target_c)), PathBuf::from(p(target_k)))
}

/// Generate a fresh 10-year ECDSA P-384 self-signed cert/key pair (signed
/// with SHA-384) using `openssl`. P-384 is the certificate key type for
/// every certificate CellCore creates; see docs/TLS.md.
pub fn generate_self_signed_cert(cert_path: &Path, key_path: &Path, lan_ip: Option<&str>) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = cert_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }

    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'))
        .unwrap_or_else(|| "cellcore".into());

    let mut san = format!("DNS:{hostname},DNS:cellcore.local,IP:127.0.0.1");
    if let Some(ip) = lan_ip
        && ip.parse::<std::net::IpAddr>().is_ok()
    {
        san.push_str(&format!(",IP:{ip}"));
    }

    let tmp_cert = cert_path.with_extension("pem.tmp");
    let tmp_key = key_path.with_extension("pem.tmp");
    let _ = fs::remove_file(&tmp_cert);
    let _ = fs::remove_file(&tmp_key);

    let subj = format!("/CN={hostname}");
    let san_arg = format!("subjectAltName={san}");
    let run_openssl = |with_san: bool| -> Result<std::process::Output, String> {
        let mut cmd = std::process::Command::new("openssl");
        cmd.args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:secp384r1",
            "-sha384",
            "-nodes",
            "-days",
            "3650",
            "-keyout",
        ])
        .arg(&tmp_key)
        .arg("-out")
        .arg(&tmp_cert)
        .args(["-subj", &subj]);
        if with_san {
            cmd.args(["-addext", &san_arg]);
        }
        cmd.output().map_err(|e| format!("spawn openssl: {e}"))
    };

    let out = match run_openssl(true) {
        Ok(o) if o.status.success() => o,
        _ => run_openssl(false)?,
    };
    if !out.status.success() {
        let _ = fs::remove_file(&tmp_cert);
        let _ = fs::remove_file(&tmp_key);
        return Err(format!(
            "openssl self-signed cert failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let key_bytes = fs::read(&tmp_key).map_err(|e| format!("read {}: {e}", tmp_key.display()))?;
    let cert_bytes = fs::read(&tmp_cert).map_err(|e| format!("read {}: {e}", tmp_cert.display()))?;
    let _ = fs::remove_file(&tmp_key);
    let _ = fs::remove_file(&tmp_cert);
    crate::state::atomic_write(key_path, &key_bytes, 0o600)?;
    crate::state::atomic_write(cert_path, &cert_bytes, 0o644)?;
    eprintln!(
        "cellcored: generated self-signed ECDSA P-384 TLS certificate at {}",
        cert_path.display()
    );
    Ok(())
}

/// Ensure a valid self-signed fallback pair exists and loads cleanly in rustls.
pub(super) fn ensure_self_signed_fallback(src: &TlsSources, lan_ip: Option<&str>) -> Result<(PathBuf, PathBuf), String> {
    let p = crate::paths::p;
    let target_c = PathBuf::from(p(if !src.self_cert.is_empty() {
        src.self_cert
    } else {
        src.fallback_cert
    }));
    let target_k = PathBuf::from(p(if !src.self_key.is_empty() {
        src.self_key
    } else {
        src.fallback_key
    }));
    if target_c.exists() && target_k.exists() && load_tls_config(&target_c, &target_k).is_ok() {
        return Ok((target_c, target_k));
    }
    generate_self_signed_cert(&target_c, &target_k, lan_ip)?;
    Ok((target_c, target_k))
}

/// Ensure a valid, loadable TLS pair exists (auto-generating a self-signed ECDSA P-384
/// cert under `/etc/cellcore/tls/` on factory modems that have no cert yet, or falling
/// back to self-signed if the ACME pair has a mismatched/corrupt key).
pub fn ensure_tls_pair(src: &TlsSources, lan_ip: Option<&str>) -> Result<(PathBuf, PathBuf), String> {
    let (cp, kp) = resolve_tls_pair(src);
    if cp.exists() && kp.exists() && load_tls_config(&cp, &kp).is_ok() {
        return Ok((cp, kp));
    }
    ensure_self_signed_fallback(src, lan_ip)
}

pub(super) fn der_read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_b = input.get(1)?;
    let (len, hdr_len) = if (len_b & 0x80) == 0 {
        (usize::from(len_b), 2usize)
    } else {
        let count = usize::from(len_b & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = (l << 8) | usize::from(b);
        }
        (l, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

pub(super) fn parse_asn1_time_unix(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?.trim();
    let s = s.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ (RFC 5280: >=50 -> 19xx, <50 -> 20xx)
            if s.len() < 12 {
                return None;
            }
            let yy: i32 = s[0..2].parse().ok()?;
            let yr = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (yr, &s[2..])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if s.len() < 14 {
                return None;
            }
            let yr: i32 = s[0..4].parse().ok()?;
            (yr, &s[4..])
        }
        _ => return None,
    };
    let month: u32 = rest[0..2].parse().ok()?;
    let day: u32 = rest[2..4].parse().ok()?;
    let hour: i64 = rest[4..6].parse().ok()?;
    let min: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }
    let days = crate::obs::usage_cycle::Civil::new(year, month, day).days();
    Some(days * 86_400 + hour * 3600 + min * 60 + sec)
}

/// Extract the leaf certificate's `notAfter` Unix timestamp directly in-process
/// from PEM bytes (zero `openssl` subprocess forks).
pub fn parse_pem_leaf_not_after_unix(pem_bytes: &[u8]) -> Result<i64, String> {
    let cert = CertificateDer::pem_slice_iter(pem_bytes)
        .next()
        .ok_or_else(|| "no PEM certificate found".to_string())?
        .map_err(|e| format!("invalid PEM cert: {e}"))?;
    let (tag, cert_seq, _) = der_read_tlv(cert.as_ref()).ok_or("malformed DER cert")?;
    if tag != 0x30 {
        return Err("expected SEQUENCE at cert root".into());
    }
    let (tbs_tag, mut tbs, _) = der_read_tlv(cert_seq).ok_or("malformed TBSCertificate")?;
    if tbs_tag != 0x30 {
        return Err("expected SEQUENCE for TBSCertificate".into());
    }
    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rem) = der_read_tlv(tbs).ok_or("malformed TBS version")?;
        tbs = rem;
    }
    // Skip serialNumber, signature AlgorithmIdentifier, issuer Name
    for _ in 0..3 {
        let (_, _, rem) = der_read_tlv(tbs).ok_or("malformed TBS prefix")?;
        tbs = rem;
    }
    let (val_tag, validity, _) = der_read_tlv(tbs).ok_or("malformed TBS validity")?;
    if val_tag != 0x30 {
        return Err("expected SEQUENCE for validity".into());
    }
    // Skip notBefore, read notAfter
    let (_, _, after_nb) = der_read_tlv(validity).ok_or("malformed notBefore")?;
    let (na_tag, na_val, _) = der_read_tlv(after_nb).ok_or("malformed notAfter")?;
    parse_asn1_time_unix(na_tag, na_val).ok_or_else(|| "invalid notAfter timestamp".into())
}

pub(super) type CertExpiryCacheEntry = (PathBuf, Option<(i64, i64, u64, u64)>, i64);
pub(super) static SELF_CERT_EXPIRY_CACHE: std::sync::Mutex<Option<CertExpiryCacheEntry>> =
    std::sync::Mutex::new(None);

pub(super) fn cached_cert_not_after_unix(cert_path: &Path) -> Result<i64, String> {
    let stamp = file_stamp(cert_path);
    if let Ok(g) = SELF_CERT_EXPIRY_CACHE.lock()
        && let Some((ref p, cached_stamp, exp)) = *g
        && p == cert_path
        && cached_stamp == stamp
    {
        return Ok(exp);
    }
    let pem = fs::read(cert_path).map_err(|e| format!("read {}: {e}", cert_path.display()))?;
    let exp = parse_pem_leaf_not_after_unix(&pem)?;
    if let Ok(mut g) = SELF_CERT_EXPIRY_CACHE.lock() {
        *g = Some((cert_path.to_path_buf(), stamp, exp));
    }
    Ok(exp)
}

/// If the active TLS certificate is the CellCore self-signed fallback (`/etc/cellcore/tls/cert.pem`)
/// and the wall clock has synced (`>= 2025-01-01`), check cached in-process DER `notAfter`
/// (re-parsing only when the file's mtime/size/ino stamp changes — zero `openssl` forks!).
/// If expired/corrupt (e.g. generated at `1970` pre-NTP!), regenerate a fresh 10-year ECDSA P-256
/// pair so the TLS watcher hot-reloads it automatically. Returns `Ok(true)` when regenerated.
pub fn check_and_heal_self_signed_cert(
    src: &TlsSources,
    wall_now_secs: u64,
    lan_ip: Option<&str>,
) -> Result<bool, String> {
    if wall_now_secs < crate::state::MIN_VALID_WALL_CLOCK_SECS || src.self_cert.is_empty() {
        return Ok(false);
    }
    let (cp, kp) = resolve_tls_pair(src);
    let self_cp = PathBuf::from(crate::paths::p(src.self_cert));
    if cp != self_cp || !cp.exists() {
        return Ok(false);
    }
    let check_ok = cached_cert_not_after_unix(&cp)
        .is_ok_and(|not_after| not_after > wall_now_secs as i64);
    if check_ok {
        return Ok(false);
    }
    eprintln!(
        "cellcored: self-signed TLS cert {} is expired (likely pre-NTP 1970 boot); regenerating 10-year cert",
        cp.display()
    );
    generate_self_signed_cert(&cp, &kp, lan_ip)?;
    if let Ok(mut g) = SELF_CERT_EXPIRY_CACHE.lock() {
        *g = None;
    }
    Ok(true)
}

pub(super) fn file_stamp(path: &Path) -> Option<(i64, i64, u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path).ok()?;
    Some((m.mtime(), m.mtime_nsec(), m.size(), m.ino()))
}

pub type TlsFingerprint = (PathBuf, PathBuf, Option<(i64, i64, u64, u64)>, Option<(i64, i64, u64, u64)>);

pub fn tls_fingerprint(cert: &Path, key: &Path) -> TlsFingerprint {
    (cert.to_path_buf(), key.to_path_buf(), file_stamp(cert), file_stamp(key))
}

pub(super) fn extract_cert_public_key_bytes(cert_der: &[u8]) -> Result<&[u8], String> {
    let (tag, cert_seq, _) = der_read_tlv(cert_der).ok_or("malformed DER cert")?;
    if tag != 0x30 {
        return Err("expected SEQUENCE at cert root".into());
    }
    let (tbs_tag, mut tbs, _) = der_read_tlv(cert_seq).ok_or("malformed TBSCertificate")?;
    if tbs_tag != 0x30 {
        return Err("expected SEQUENCE for TBSCertificate".into());
    }
    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rem) = der_read_tlv(tbs).ok_or("malformed TBS version")?;
        tbs = rem;
    }
    // Skip serialNumber, signature AlgorithmIdentifier, issuer Name, validity, subject Name
    for _ in 0..5 {
        let (_, _, rem) = der_read_tlv(tbs).ok_or("malformed TBS field before SPKI")?;
        tbs = rem;
    }
    let (spki_tag, spki_body, _) = der_read_tlv(tbs).ok_or("malformed SubjectPublicKeyInfo")?;
    if spki_tag != 0x30 {
        return Err("expected SEQUENCE for SubjectPublicKeyInfo".into());
    }
    let (_, _, spki_rem) = der_read_tlv(spki_body).ok_or("malformed SPKI algorithm")?;
    let (bs_tag, bs_body, _) = der_read_tlv(spki_rem).ok_or("malformed SPKI BIT STRING")?;
    if bs_tag != 0x03 || bs_body.is_empty() || bs_body[0] != 0 {
        return Err("unexpected SPKI BIT STRING encoding".into());
    }
    Ok(&bs_body[1..])
}

/// Public-key algorithm of a certificate, read from its SubjectPublicKeyInfo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertKeyKind {
    EcP256,
    EcP384,
    EcOther,
    Ed25519,
    /// RSA with the modulus size in bits.
    Rsa(u32),
    Unknown,
}

impl CertKeyKind {
    pub fn label(self) -> String {
        match self {
            Self::EcP256 => "ECDSA P-256".into(),
            Self::EcP384 => "ECDSA P-384".into(),
            Self::EcOther => "ECDSA (other curve)".into(),
            Self::Ed25519 => "Ed25519".into(),
            Self::Rsa(bits) => format!("RSA-{bits}"),
            Self::Unknown => "unknown".into(),
        }
    }
}

/// Key algorithm of a DER certificate (no subprocess).
pub fn cert_key_kind_der(cert_der: &[u8]) -> CertKeyKind {
    const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    let parse = || -> Option<CertKeyKind> {
        let (_, cert_seq, _) = der_read_tlv(cert_der)?;
        let (_, mut tbs, _) = der_read_tlv(cert_seq)?;
        if tbs.first() == Some(&0xA0) {
            tbs = der_read_tlv(tbs)?.2;
        }
        for _ in 0..5 {
            tbs = der_read_tlv(tbs)?.2;
        }
        let (_, spki, _) = der_read_tlv(tbs)?;
        let (_, alg, spki_rem) = der_read_tlv(spki)?;
        let (oid_tag, oid, params) = der_read_tlv(alg)?;
        if oid_tag != 0x06 {
            return None;
        }
        Some(if oid == OID_EC {
            match der_read_tlv(params) {
                Some((0x06, c, _)) if c == OID_P256 => CertKeyKind::EcP256,
                Some((0x06, c, _)) if c == OID_P384 => CertKeyKind::EcP384,
                _ => CertKeyKind::EcOther,
            }
        } else if oid == OID_ED25519 {
            CertKeyKind::Ed25519
        } else if oid == OID_RSA {
            // BIT STRING { 0 unused bits, SEQUENCE { INTEGER modulus, ... } }
            let bits = (|| {
                let (_, bs, _) = der_read_tlv(spki_rem)?;
                let (_, rsa_seq, _) = der_read_tlv(bs.get(1..)?)?;
                let (_, modulus, _) = der_read_tlv(rsa_seq)?;
                let m = modulus.iter().skip_while(|b| **b == 0).count();
                Some((m * 8) as u32)
            })()
            .unwrap_or(0);
            CertKeyKind::Rsa(bits)
        } else {
            CertKeyKind::Unknown
        })
    };
    parse().unwrap_or(CertKeyKind::Unknown)
}

/// Key algorithm of the leaf certificate in a PEM file; `Unknown` when the
/// file cannot be read or parsed.
pub fn cert_key_kind_pem_file(path: &Path) -> CertKeyKind {
    let Ok(pem) = fs::read(path) else {
        return CertKeyKind::Unknown;
    };
    match CertificateDer::pem_slice_iter(&pem).next() {
        Some(Ok(der)) => cert_key_kind_der(der.as_ref()),
        _ => CertKeyKind::Unknown,
    }
}

pub(super) fn load_tls_config(cert_path: &Path, key_path: &Path) -> Result<rustls::ServerConfig, String> {
    // PEM parsing is rustls-pki-types' own (the unmaintained rustls-pemfile
    // wrapper is gone). Read the files ourselves so the error names the path.
    let cert_pem = fs::read(cert_path).map_err(|e| format!("open {}: {e}", cert_path.display()))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse certs {}: {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!("No certificates in {}", cert_path.display()));
    }

    let key_pem = fs::read(key_path).map_err(|e| format!("open {}: {e}", key_path.display()))?;
    let key: PrivateKeyDer<'static> = match PrivateKeyDer::from_pem_slice(&key_pem) {
        Ok(k) => k,
        Err(rustls::pki_types::pem::Error::NoItemsFound) => {
            return Err(format!("No private key in {}", key_path.display()));
        }
        Err(e) => return Err(format!("parse key {}: {e}", key_path.display())),
    };

    // Validate that the private key actually matches the leaf certificate's public key
    // (ServerConfig::with_single_cert only checks algorithm compatibility, not key equality).
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
    let signing_key = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|e| format!("load private key {}: {e}", key_path.display()))?;
    let ck = rustls::sign::CertifiedKey::new(certs.clone(), signing_key);
    match ck.keys_match() {
        Ok(()) => {}
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {
            // Provider did not expose raw SPKI on SigningKey; verify a live signature against
            // the leaf certificate's public key using the provider's verification algorithms.
            let pub_key_bytes = extract_cert_public_key_bytes(certs[0].as_ref())?;
            let probe = b"cellcore-tls-key-cert-match-probe";
            let schemes = [
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
            ];
            let signer = ck
                .key
                .choose_scheme(&schemes)
                .ok_or_else(|| "TLS private key has no supported signature scheme".to_string())?;
            let scheme = signer.scheme();
            let sig = signer
                .sign(probe)
                .map_err(|e| format!("TLS key probe sign failed: {e}"))?;
            let verifiers = provider
                .signature_verification_algorithms
                .mapping
                .iter()
                .find(|(s, _)| *s == scheme)
                .map(|(_, algs)| *algs)
                .ok_or_else(|| format!("no verifier for TLS signature scheme {scheme:?}"))?;
            if !verifiers
                .iter()
                .any(|alg| alg.verify_signature(pub_key_bytes, probe, &sig).is_ok())
            {
                return Err("TLS certificate and private key mismatch".into());
            }
        }
        Err(e) => {
            return Err(format!("TLS certificate and private key mismatch: {e}"));
        }
    }

    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("rustls config error: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Stateless resumption for TLS 1.2 and 1.3 with one process-wide,
    // self-rotating ticket key, so a certificate hot-reload does not
    // invalidate the tickets clients already hold. Without it the default
    // in-memory session cache still provides resumption.
    static TICKETER: std::sync::OnceLock<Option<Arc<dyn rustls::server::ProducesTickets>>> = std::sync::OnceLock::new();
    if let Some(t) = TICKETER.get_or_init(|| rustls::crypto::ring::Ticketer::new().ok()) {
        cfg.ticketer = Arc::clone(t);
    }
    Ok(cfg)
}

