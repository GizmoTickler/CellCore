//! Native DNS-01 challenge solvers for CellCore's ACME client.
//!
//! Zero external shell scripts or binaries required: uses `curl` over HTTPS (for
//! REST DNS APIs) and pure-Rust UDP/TCP wire framing + HMAC-SHA256 TSIG (for
//! RFC 2136 dynamic DNS such as Knot DNS / BIND).

use std::{
    collections::HashMap,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::admin::exec::{ExecOpts, run};

const API_TIMEOUT_SECS: u64 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsProvider {
    #[default]
    Cloudflare,
    Route53,
    Digitalocean,
    Hetzner,
    Porkbun,
    Duckdns,
    Desec,
    Rfc2136,
    Webhook,
    #[serde(rename = "zonecore")]
    Zonecore,
}

impl DnsProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Route53 => "route53",
            Self::Digitalocean => "digitalocean",
            Self::Hetzner => "hetzner",
            Self::Porkbun => "porkbun",
            Self::Duckdns => "duckdns",
            Self::Desec => "desec",
            Self::Rfc2136 => "rfc2136",
            Self::Webhook => "webhook",
            Self::Zonecore => "zonecore",
        }
    }
}

/// Opaque handle returned by `present` so `cleanup` can delete the exact TXT record.
#[derive(Debug, Clone)]
pub struct DnsRecordHandle {
    pub provider: DnsProvider,
    pub fqdn: String,
    pub domain: String,
    pub value: String,
    pub zone_id: Option<String>,
    pub record_id: Option<String>,
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k[..32].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

fn curl_escape(val: &str) -> String {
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

async fn https_req(
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: Option<&str>,
) -> Result<(u16, String), String> {
    https_req_with_tls(method, url, headers, body, None, None).await
}

async fn https_req_with_tls(
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: Option<&str>,
    ca_pem_path: Option<&str>,
    resolve_entry: Option<&str>,
) -> Result<(u16, String), String> {
    let mut cfg = format!(
        "url = {}\nrequest = {}\nsilent\nshow-error\nmax-time = {API_TIMEOUT_SECS}\nproto = \"=https\"\nwrite-out = \"\\n%{{http_code}}\"\n",
        curl_escape(url),
        curl_escape(method),
    );
    if let Some(ca) = ca_pem_path {
        cfg.push_str(&format!("cacert = {}\n", curl_escape(ca)));
    }
    if let Some(res) = resolve_entry {
        cfg.push_str(&format!("resolve = {}\n", curl_escape(res)));
    }
    for (k, v) in headers {
        cfg.push_str(&format!("header = {}\n", curl_escape(&format!("{k}: {v}"))));
    }
    if let Some(b) = body {
        cfg.push_str(&format!("data-raw = {}\n", curl_escape(b)));
    }
    let out = run(
        "curl",
        &["-q", "-K", "-"],
        ExecOpts::new(API_TIMEOUT_SECS + 3, 256 * 1024).stdin(cfg.into_bytes()),
    )
    .await?;
    if !out.ok() {
        return Err(out.err_summary("dns-api"));
    }
    let raw = out.stdout_str();
    let (resp_body, code_str) = raw.rsplit_once('\n').unwrap_or(("", raw.trim()));
    let code: u16 = code_str.trim().parse().unwrap_or(0);
    Ok((code, resp_body.to_string()))
}

/// Candidate parent zones for a domain, longest first (e.g. `a.b.example.com` -> `["a.b.example.com", "b.example.com", "example.com"]`).
pub fn candidate_zones(domain: &str) -> Vec<String> {
    let d = domain.trim().trim_start_matches("*.").trim_end_matches('.');
    let labels: Vec<&str> = d.split('.').filter(|s| !s.is_empty()).collect();
    let mut out = Vec::new();
    for i in 0..labels.len().saturating_sub(1) {
        out.push(labels[i..].join("."));
    }
    out
}

fn relative_subname(fqdn: &str, zone: &str) -> String {
    let f = fqdn.trim_end_matches('.');
    let z = zone.trim_end_matches('.');
    if f.eq_ignore_ascii_case(z) {
        "@".into()
    } else if let Some(prefix) = f.strip_suffix(&format!(".{z}")) {
        prefix.to_string()
    } else {
        f.to_string()
    }
}

fn require_cred<'a>(creds: &'a HashMap<String, String>, key: &str, provider: &str) -> Result<&'a str, String> {
    creds
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("DNS provider '{provider}' requires credential '{key}'"))
}

pub async fn present_txt(
    provider: DnsProvider,
    creds: &HashMap<String, String>,
    domain: &str,
    txt_value: &str,
) -> Result<DnsRecordHandle, String> {
    let clean_domain = domain.trim().trim_start_matches("*.").trim_end_matches('.').to_string();
    let fqdn = format!("_acme-challenge.{clean_domain}");
    match provider {
        DnsProvider::Cloudflare => cf_present(creds, &clean_domain, &fqdn, txt_value).await,
        DnsProvider::Route53 => r53_change(creds, &clean_domain, &fqdn, txt_value, "UPSERT").await,
        DnsProvider::Digitalocean => do_present(creds, &clean_domain, &fqdn, txt_value).await,
        DnsProvider::Hetzner => hetzner_present(creds, &clean_domain, &fqdn, txt_value).await,
        DnsProvider::Porkbun => porkbun_present(creds, &clean_domain, &fqdn, txt_value).await,
        DnsProvider::Duckdns => duckdns_present(creds, &clean_domain, &fqdn, txt_value).await,
        DnsProvider::Desec => desec_present(creds, &clean_domain, &fqdn, txt_value).await,
        DnsProvider::Rfc2136 => rfc2136_update(creds, &clean_domain, &fqdn, txt_value, false).await,
        DnsProvider::Webhook => webhook_call(creds, &clean_domain, &fqdn, txt_value, "present").await,
        DnsProvider::Zonecore => zonecore_present(creds, &clean_domain, &fqdn, txt_value).await,
    }
}

pub async fn cleanup_txt(creds: &HashMap<String, String>, h: &DnsRecordHandle) -> Result<(), String> {
    match h.provider {
        DnsProvider::Cloudflare => cf_cleanup(creds, h).await,
        DnsProvider::Route53 => r53_change(creds, &h.domain, &h.fqdn, &h.value, "DELETE").await.map(|_| ()),
        DnsProvider::Digitalocean => do_cleanup(creds, h).await,
        DnsProvider::Hetzner => hetzner_cleanup(creds, h).await,
        DnsProvider::Porkbun => porkbun_cleanup(creds, h).await,
        DnsProvider::Duckdns => duckdns_cleanup(creds, h).await,
        DnsProvider::Desec => desec_cleanup(creds, h).await,
        DnsProvider::Rfc2136 => rfc2136_update(creds, &h.domain, &h.fqdn, &h.value, true).await.map(|_| ()),
        DnsProvider::Webhook => webhook_call(creds, &h.domain, &h.fqdn, &h.value, "cleanup").await.map(|_| ()),
        DnsProvider::Zonecore => zonecore_cleanup(creds, h).await,
    }
}

// ---------------------------------------------------------------------------
// 1. Cloudflare DNS API v4
// ---------------------------------------------------------------------------

async fn cf_resolve_zone(token: &str, creds: &HashMap<String, String>, domain: &str) -> Result<String, String> {
    if let Some(zid) = creds.get("zoneId").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return Ok(zid.to_string());
    }
    let hdrs = [("Authorization", format!("Bearer {token}"))];
    for zone in candidate_zones(domain) {
        let url = format!("https://api.cloudflare.com/client/v4/zones?name={zone}&status=active");
        let (code, body) = https_req("GET", &url, &hdrs, None).await?;
        if code == 200
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&body)
            && let Some(id) = v
                .get("result")
                .and_then(|r| r.as_array())
                .and_then(|a| a.first())
                .and_then(|z| z.get("id"))
                .and_then(|x| x.as_str())
        {
            return Ok(id.to_string());
        }
    }
    Err(format!("Cloudflare: could not find active zone for {domain}"))
}

async fn cf_present(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<DnsRecordHandle, String> {
    let token = require_cred(creds, "apiToken", "cloudflare")?;
    let zone_id = cf_resolve_zone(token, creds, domain).await?;
    let payload = serde_json::json!({
        "type": "TXT",
        "name": fqdn,
        "content": txt_value,
        "ttl": 120
    })
    .to_string();
    let hdrs = [
        ("Authorization", format!("Bearer {token}")),
        ("Content-Type", "application/json".into()),
    ];
    let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
    let (code, body) = https_req("POST", &url, &hdrs, Some(&payload)).await?;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    if !(200..300).contains(&code) || v.get("success").and_then(|b| b.as_bool()) != Some(true) {
        return Err(format!("Cloudflare TXT create failed (HTTP {code}): {body}"));
    }
    let rec_id = v
        .get("result")
        .and_then(|r| r.get("id"))
        .and_then(|x| x.as_str())
        .map(str::to_string);
    Ok(DnsRecordHandle {
        provider: DnsProvider::Cloudflare,
        fqdn: fqdn.into(),
        domain: domain.into(),
        value: txt_value.into(),
        zone_id: Some(zone_id),
        record_id: rec_id,
    })
}

async fn cf_cleanup(creds: &HashMap<String, String>, h: &DnsRecordHandle) -> Result<(), String> {
    let token = require_cred(creds, "apiToken", "cloudflare")?;
    let (Some(zone_id), Some(rec_id)) = (&h.zone_id, &h.record_id) else {
        return Ok(());
    };
    let hdrs = [("Authorization", format!("Bearer {token}"))];
    let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rec_id}");
    let _ = https_req("DELETE", &url, &hdrs, None).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. AWS Route 53 (pure-Rust SigV4)
// ---------------------------------------------------------------------------

fn utc_amz_timestamps() -> (String, String) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = now.div_euclid(86400);
    let secs = now.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    (
        format!("{y:04}{m:02}{d:02}"),
        format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z"),
    )
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m, d)
}

#[allow(clippy::too_many_arguments)]
pub fn aws_sigv4_headers(
    access_key: &str,
    secret_key: &str,
    method: &str,
    canonical_uri: &str,
    host: &str,
    region: &str,
    service: &str,
    payload: &str,
    date_stamp: &str,
    amz_date: &str,
) -> Vec<(&'static str, String)> {
    let payload_hash = hex::encode(Sha256::digest(payload.as_bytes()));
    let canonical_headers = format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_req = format!("{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let cred_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{cred_scope}\n{}",
        hex::encode(Sha256::digest(canonical_req.as_bytes()))
    );
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{cred_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    vec![
        ("Authorization", auth),
        ("x-amz-date", amz_date.to_string()),
        ("x-amz-content-sha256", payload_hash),
        ("Content-Type", "application/xml".into()),
    ]
}

async fn r53_change(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
    action: &str,
) -> Result<DnsRecordHandle, String> {
    let access_key = require_cred(creds, "accessKeyId", "route53")?;
    let secret_key = require_cred(creds, "secretAccessKey", "route53")?;
    let zone_id = require_cred(creds, "hostedZoneId", "route53")?
        .trim_start_matches("/hostedzone/");
    let canonical_uri = format!("/2013-04-01/hostedzone/{zone_id}/rrset/");
    let host = "route53.amazonaws.com";
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeBatch><Changes><Change><Action>{action}</Action><ResourceRecordSet><Name>{fqdn}.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>"{txt_value}"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"#
    );
    let (date_stamp, amz_date) = utc_amz_timestamps();
    let hdrs = aws_sigv4_headers(
        access_key,
        secret_key,
        "POST",
        &canonical_uri,
        host,
        "us-east-1",
        "route53",
        &xml,
        &date_stamp,
        &amz_date,
    );
    let url = format!("https://{host}{canonical_uri}");
    let (code, body) = https_req("POST", &url, &hdrs, Some(&xml)).await?;
    if !(200..300).contains(&code) {
        return Err(format!("Route53 {action} failed (HTTP {code}): {body}"));
    }
    Ok(DnsRecordHandle {
        provider: DnsProvider::Route53,
        fqdn: fqdn.into(),
        domain: domain.into(),
        value: txt_value.into(),
        zone_id: Some(zone_id.into()),
        record_id: None,
    })
}

// ---------------------------------------------------------------------------
// 3. DigitalOcean DNS API v2
// ---------------------------------------------------------------------------

async fn do_present(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<DnsRecordHandle, String> {
    let token = require_cred(creds, "apiToken", "digitalocean")?;
    let hdrs = [
        ("Authorization", format!("Bearer {token}")),
        ("Content-Type", "application/json".into()),
    ];
    for zone in candidate_zones(domain) {
        let url = format!("https://api.digitalocean.com/v2/domains/{zone}/records");
        let name = relative_subname(fqdn, &zone);
        let payload = serde_json::json!({
            "type": "TXT",
            "name": name,
            "data": txt_value,
            "ttl": 60
        })
        .to_string();
        let (code, body) = https_req("POST", &url, &hdrs, Some(&payload)).await?;
        if (200..300).contains(&code) {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let rec_id = v
                .get("domain_record")
                .and_then(|r| r.get("id"))
                .and_then(|x| x.as_u64())
                .map(|n| n.to_string());
            return Ok(DnsRecordHandle {
                provider: DnsProvider::Digitalocean,
                fqdn: fqdn.into(),
                domain: domain.into(),
                value: txt_value.into(),
                zone_id: Some(zone),
                record_id: rec_id,
            });
        }
    }
    Err(format!("DigitalOcean: failed to create TXT record for {domain}"))
}

async fn do_cleanup(creds: &HashMap<String, String>, h: &DnsRecordHandle) -> Result<(), String> {
    let token = require_cred(creds, "apiToken", "digitalocean")?;
    let (Some(zone), Some(rec_id)) = (&h.zone_id, &h.record_id) else {
        return Ok(());
    };
    let hdrs = [("Authorization", format!("Bearer {token}"))];
    let url = format!("https://api.digitalocean.com/v2/domains/{zone}/records/{rec_id}");
    let _ = https_req("DELETE", &url, &hdrs, None).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Hetzner DNS API
// ---------------------------------------------------------------------------

async fn hetzner_present(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<DnsRecordHandle, String> {
    let token = require_cred(creds, "apiToken", "hetzner")?;
    let hdrs = [
        ("Auth-API-Token", token.to_string()),
        ("Content-Type", "application/json".into()),
    ];
    let mut found_zone: Option<(String, String)> = None;
    for zone in candidate_zones(domain) {
        let url = format!("https://dns.hetzner.com/api/v1/zones?name={zone}");
        let (code, body) = https_req("GET", &url, &hdrs, None).await?;
        if code == 200
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&body)
            && let Some(id) = v
                .get("zones")
                .and_then(|z| z.as_array())
                .and_then(|a| a.first())
                .and_then(|z| z.get("id"))
                .and_then(|x| x.as_str())
        {
            found_zone = Some((id.to_string(), zone));
            break;
        }
    }
    let (zone_id, zone_name) = found_zone.ok_or_else(|| format!("Hetzner: zone not found for {domain}"))?;
    let payload = serde_json::json!({
        "zone_id": zone_id,
        "type": "TXT",
        "name": relative_subname(fqdn, &zone_name),
        "value": txt_value,
        "ttl": 60
    })
    .to_string();
    let (code, body) = https_req("POST", "https://dns.hetzner.com/api/v1/records", &hdrs, Some(&payload)).await?;
    if !(200..300).contains(&code) {
        return Err(format!("Hetzner TXT create failed (HTTP {code}): {body}"));
    }
    let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    let rec_id = v
        .get("record")
        .and_then(|r| r.get("id"))
        .and_then(|x| x.as_str())
        .map(str::to_string);
    Ok(DnsRecordHandle {
        provider: DnsProvider::Hetzner,
        fqdn: fqdn.into(),
        domain: domain.into(),
        value: txt_value.into(),
        zone_id: Some(zone_id),
        record_id: rec_id,
    })
}

async fn hetzner_cleanup(creds: &HashMap<String, String>, h: &DnsRecordHandle) -> Result<(), String> {
    let token = require_cred(creds, "apiToken", "hetzner")?;
    let Some(rec_id) = &h.record_id else { return Ok(()) };
    let hdrs = [("Auth-API-Token", token.to_string())];
    let url = format!("https://dns.hetzner.com/api/v1/records/{rec_id}");
    let _ = https_req("DELETE", &url, &hdrs, None).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Porkbun API v3
// ---------------------------------------------------------------------------

async fn porkbun_present(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<DnsRecordHandle, String> {
    let api_key = require_cred(creds, "apiKey", "porkbun")?;
    let secret = require_cred(creds, "secretApiKey", "porkbun")?;
    let hdrs = [("Content-Type", "application/json".into())];
    for zone in candidate_zones(domain) {
        let url = format!("https://api.porkbun.com/api/json/v3/dns/create/{zone}");
        let payload = serde_json::json!({
            "apikey": api_key,
            "secretapikey": secret,
            "name": relative_subname(fqdn, &zone),
            "type": "TXT",
            "content": txt_value,
            "ttl": "600"
        })
        .to_string();
        let (code, body) = https_req("POST", &url, &hdrs, Some(&payload)).await?;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        if code == 200 && v.get("status").and_then(|s| s.as_str()) == Some("SUCCESS") {
            let rec_id = v.get("id").and_then(|x| x.as_u64()).map(|n| n.to_string())
                .or_else(|| v.get("id").and_then(|x| x.as_str()).map(str::to_string));
            return Ok(DnsRecordHandle {
                provider: DnsProvider::Porkbun,
                fqdn: fqdn.into(),
                domain: domain.into(),
                value: txt_value.into(),
                zone_id: Some(zone),
                record_id: rec_id,
            });
        }
    }
    Err(format!("Porkbun: failed to create TXT record for {domain}"))
}

async fn porkbun_cleanup(creds: &HashMap<String, String>, h: &DnsRecordHandle) -> Result<(), String> {
    let api_key = require_cred(creds, "apiKey", "porkbun")?;
    let secret = require_cred(creds, "secretApiKey", "porkbun")?;
    let (Some(zone), Some(rec_id)) = (&h.zone_id, &h.record_id) else {
        return Ok(());
    };
    let hdrs = [("Content-Type", "application/json".into())];
    let payload = serde_json::json!({ "apikey": api_key, "secretapikey": secret }).to_string();
    let url = format!("https://api.porkbun.com/api/json/v3/dns/delete/{zone}/{rec_id}");
    let _ = https_req("POST", &url, &hdrs, Some(&payload)).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. DuckDNS
// ---------------------------------------------------------------------------

async fn duckdns_present(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<DnsRecordHandle, String> {
    let token = require_cred(creds, "token", "duckdns")?;
    let sub = domain.trim_end_matches(".duckdns.org");
    let url = format!("https://www.duckdns.org/update?domains={sub}&token={token}&txt={txt_value}");
    let (code, body) = https_req("GET", &url, &[], None).await?;
    if code != 200 || body.trim() != "OK" {
        return Err(format!("DuckDNS TXT update failed (HTTP {code}): {body}"));
    }
    Ok(DnsRecordHandle {
        provider: DnsProvider::Duckdns,
        fqdn: fqdn.into(),
        domain: domain.into(),
        value: txt_value.into(),
        zone_id: Some(sub.into()),
        record_id: None,
    })
}

async fn duckdns_cleanup(creds: &HashMap<String, String>, h: &DnsRecordHandle) -> Result<(), String> {
    let token = require_cred(creds, "token", "duckdns")?;
    let sub = h.zone_id.as_deref().unwrap_or(h.domain.trim_end_matches(".duckdns.org"));
    let url = format!("https://www.duckdns.org/update?domains={sub}&token={token}&txt=&clear=true");
    let _ = https_req("GET", &url, &[], None).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. deSEC
// ---------------------------------------------------------------------------

async fn desec_present(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<DnsRecordHandle, String> {
    let token = require_cred(creds, "apiToken", "desec")?;
    let hdrs = [
        ("Authorization", format!("Token {token}")),
        ("Content-Type", "application/json".into()),
    ];
    for zone in candidate_zones(domain) {
        let sub = relative_subname(fqdn, &zone);
        let url = format!("https://desec.io/api/v1/domains/{zone}/rrsets/");
        let payload = serde_json::json!({
            "subname": sub,
            "type": "TXT",
            "ttl": 3600,
            "records": [format!("\"{txt_value}\"")]
        })
        .to_string();
        let (code, body) = https_req("POST", &url, &hdrs, Some(&payload)).await?;
        if (200..300).contains(&code) {
            return Ok(DnsRecordHandle {
                provider: DnsProvider::Desec,
                fqdn: fqdn.into(),
                domain: domain.into(),
                value: txt_value.into(),
                zone_id: Some(zone),
                record_id: Some(sub),
            });
        }
        if code == 400 && body.contains("already exists") {
            let patch_url = format!("https://desec.io/api/v1/domains/{zone}/rrsets/{sub}/TXT/");
            let patch_body = serde_json::json!({ "records": [format!("\"{txt_value}\"")] }).to_string();
            let (pc, _) = https_req("PATCH", &patch_url, &hdrs, Some(&patch_body)).await?;
            if (200..300).contains(&pc) {
                return Ok(DnsRecordHandle {
                    provider: DnsProvider::Desec,
                    fqdn: fqdn.into(),
                    domain: domain.into(),
                    value: txt_value.into(),
                    zone_id: Some(zone),
                    record_id: Some(sub),
                });
            }
        }
    }
    Err(format!("deSEC: failed to set TXT record for {domain}"))
}

async fn desec_cleanup(creds: &HashMap<String, String>, h: &DnsRecordHandle) -> Result<(), String> {
    let token = require_cred(creds, "apiToken", "desec")?;
    let (Some(zone), Some(sub)) = (&h.zone_id, &h.record_id) else {
        return Ok(());
    };
    let hdrs = [("Authorization", format!("Token {token}"))];
    let url = format!("https://desec.io/api/v1/domains/{zone}/rrsets/{sub}/TXT/");
    let _ = https_req("DELETE", &url, &hdrs, None).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. RFC 2136 Dynamic DNS with HMAC-SHA256 TSIG (Knot DNS / BIND / PowerDNS)
// ---------------------------------------------------------------------------

pub fn encode_dns_name(name: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(out);
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in '{name}'"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

pub fn decode_base64_std(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in clean.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err("invalid base64 character".into()),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn build_rfc2136_packet(
    tx_id: u16,
    zone: &str,
    fqdn: &str,
    txt_value: &str,
    delete: bool,
    tsig_key_name: Option<&str>,
    tsig_secret: Option<&[u8]>,
    now_secs: u64,
) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(256);
    // Header: ID, Flags (OPCODE=5 UPDATE -> 0x2800), ZOCOUNT=1, PRCOUNT=0, UPCOUNT=1, ADCOUNT=0 (updated if TSIG)
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x2800u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    // Zone section: ZNAME, ZTYPE=SOA(6), ZCLASS=IN(1)
    pkt.extend_from_slice(&encode_dns_name(zone)?);
    pkt.extend_from_slice(&6u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());

    // Update section: NAME, TYPE=TXT(16)
    pkt.extend_from_slice(&encode_dns_name(fqdn)?);
    pkt.extend_from_slice(&16u16.to_be_bytes());
    if delete {
        // Delete RRset: CLASS=ANY(255), TTL=0, RDLENGTH=0
        pkt.extend_from_slice(&255u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
    } else {
        // Add TXT RR: CLASS=IN(1), TTL=60, RDATA=<len><txt>
        let tb = txt_value.as_bytes();
        if tb.len() > 255 {
            return Err("TXT value exceeds 255 bytes".into());
        }
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&((tb.len() + 1) as u16).to_be_bytes());
        pkt.push(tb.len() as u8);
        pkt.extend_from_slice(tb);
    }

    if let (Some(key_name), Some(secret)) = (tsig_key_name, tsig_secret) {
        let alg_wire = encode_dns_name("hmac-sha256")?;
        let key_wire = encode_dns_name(key_name)?;
        // RFC 2845 TSIG digest input = original message (ADCOUNT=0) + TSIG variables
        let mut to_sign = pkt.clone();
        to_sign.extend_from_slice(&key_wire);
        to_sign.extend_from_slice(&255u16.to_be_bytes()); // CLASS=ANY
        to_sign.extend_from_slice(&0u32.to_be_bytes()); // TTL=0
        to_sign.extend_from_slice(&alg_wire);
        // 48-bit time signed
        let t_hi = ((now_secs >> 32) & 0xffff) as u16;
        let t_lo = (now_secs & 0xffff_ffff) as u32;
        to_sign.extend_from_slice(&t_hi.to_be_bytes());
        to_sign.extend_from_slice(&t_lo.to_be_bytes());
        to_sign.extend_from_slice(&300u16.to_be_bytes()); // fudge 300s
        to_sign.extend_from_slice(&0u16.to_be_bytes()); // error=0
        to_sign.extend_from_slice(&0u16.to_be_bytes()); // other_len=0

        let mac = hmac_sha256(secret, &to_sign);

        // Build TSIG RDATA
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&alg_wire);
        rdata.extend_from_slice(&t_hi.to_be_bytes());
        rdata.extend_from_slice(&t_lo.to_be_bytes());
        rdata.extend_from_slice(&300u16.to_be_bytes());
        rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
        rdata.extend_from_slice(&mac);
        rdata.extend_from_slice(&tx_id.to_be_bytes());
        rdata.extend_from_slice(&0u16.to_be_bytes());
        rdata.extend_from_slice(&0u16.to_be_bytes());

        // Set ADCOUNT=1 and append TSIG RR (TYPE=250, CLASS=ANY(255), TTL=0)
        pkt[10..12].copy_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&key_wire);
        pkt.extend_from_slice(&250u16.to_be_bytes());
        pkt.extend_from_slice(&255u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
    }

    Ok(pkt)
}

async fn rfc2136_update(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
    delete: bool,
) -> Result<DnsRecordHandle, String> {
    let server = require_cred(creds, "server", "rfc2136")?.to_string();
    let zone = creds
        .get("zone")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| candidate_zones(domain).last().cloned())
        .ok_or_else(|| format!("RFC 2136: unable to determine zone for {domain}"))?;
    let key_name = creds
        .get("tsigKeyName")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let key_secret = match creds.get("tsigSecret").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(b64) => Some(decode_base64_std(b64)?),
        None => None,
    };

    let mut id_bytes = [0u8; 2];
    let _ = getrandom::getrandom(&mut id_bytes);
    let tx_id = u16::from_be_bytes(id_bytes);
    let now = crate::auth::now_secs();
    let pkt = build_rfc2136_packet(
        tx_id,
        &zone,
        fqdn,
        txt_value,
        delete,
        key_name.as_deref(),
        key_secret.as_deref(),
        now,
    )?;

    let target = if server.contains(':') {
        server.clone()
    } else {
        format!("{server}:53")
    };
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let addr: SocketAddr = target
            .to_socket_addrs()
            .map_err(|e| format!("resolve RFC2136 server '{target}': {e}"))?
            .next()
            .ok_or_else(|| format!("no address for RFC2136 server '{target}'"))?;
        let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("udp bind: {e}"))?;
        sock.set_read_timeout(Some(Duration::from_secs(8))).ok();
        sock.set_write_timeout(Some(Duration::from_secs(8))).ok();
        sock.send_to(&pkt, addr).map_err(|e| format!("udp send: {e}"))?;
        let mut resp = [0u8; 512];
        let n = sock.recv(&mut resp).map_err(|e| format!("udp recv from {target}: {e}"))?;
        if n < 12 {
            return Err("short RFC2136 DNS response".into());
        }
        let rcode = resp[3] & 0x0f;
        if rcode != 0 {
            return Err(format!("RFC2136 server returned DNS RCODE {rcode}"));
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("rfc2136 task join: {e}"))??;

    Ok(DnsRecordHandle {
        provider: DnsProvider::Rfc2136,
        fqdn: fqdn.into(),
        domain: domain.into(),
        value: txt_value.into(),
        zone_id: Some(zone),
        record_id: None,
    })
}

// ---------------------------------------------------------------------------
// 9. Generic HTTPS Webhook
// ---------------------------------------------------------------------------

async fn webhook_call(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
    action: &str,
) -> Result<DnsRecordHandle, String> {
    let url = require_cred(creds, "url", "webhook")?;
    if !url.starts_with("https://") {
        return Err("Webhook DNS URL must use https://".into());
    }
    let mut hdrs = vec![("Content-Type", "application/json".into())];
    if let Some(tok) = creds.get("bearerToken").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        hdrs.push(("Authorization", format!("Bearer {tok}")));
    }
    let payload = serde_json::json!({
        "action": action,
        "domain": domain,
        "fqdn": fqdn,
        "value": txt_value
    })
    .to_string();
    let (code, body) = https_req("POST", url, &hdrs, Some(&payload)).await?;
    if !(200..300).contains(&code) {
        return Err(format!("Webhook DNS {action} failed (HTTP {code}): {body}"));
    }
    Ok(DnsRecordHandle {
        provider: DnsProvider::Webhook,
        fqdn: fqdn.into(),
        domain: domain.into(),
        value: txt_value.into(),
        zone_id: None,
        record_id: None,
    })
}

// ---------------------------------------------------------------------------
// 10. Native ZoneCore v2.1 REST DNS API
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ZonecoreReqPlan {
    pub url: String,
    pub resolve_entry: Option<String>,
    pub payload: String,
    pub record_name: String,
    pub zone: String,
}

fn first_cred<'a>(creds: &'a HashMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        creds
            .get(*k)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
}

/// Credential keys that hold a secret sent to (or keyed for) the server that
/// [`destination`] names.
const DESTINATION_SECRETS: &[&str] = &["apiToken", "token", "bearerToken", "tsigSecret"];

/// What decides which server receives the secrets of a self-hosted provider:
/// its address plus the TLS name and CA it is authenticated by. `None` for the
/// public providers, whose endpoints are compiled in.
fn destination(provider: DnsProvider, creds: &HashMap<String, String>) -> Option<Vec<String>> {
    let get = |keys: &[&str]| first_cred(creds, keys).unwrap_or_default().to_string();
    let origin = |keys: &[&str]| {
        let raw = get(keys);
        crate::obs::config::url_origin(&raw).map_or(raw, |(s, h, p)| format!("{s}://{h}:{p}"))
    };
    match provider {
        DnsProvider::Webhook => Some(vec![origin(&["url"])]),
        DnsProvider::Rfc2136 => Some(vec![get(&["server"]).to_ascii_lowercase()]),
        DnsProvider::Zonecore => Some(vec![
            origin(&["apiUrl", "endpoint", "url"]),
            get(&["tlsSni", "tls_sni", "sni"]).to_ascii_lowercase(),
            get(&["caPem", "ca_pem"]),
            get(&["caPemPath", "ca_pem_path"]),
        ]),
        _ => None,
    }
}

/// Merge `update` (blank values mean "keep") into stored credentials, without those named in
/// `remove`.
///
/// Stored secrets do not follow a changed destination: the request must carry
/// the secret again, and stored ones it did not replace are dropped (an alias
/// such as `token` next to a new `apiToken` could otherwise still be sent).
pub(super) fn merge_credentials(
    provider: DnsProvider,
    stored: &HashMap<String, String>,
    update: HashMap<String, String>,
    remove: &[String],
) -> Result<HashMap<String, String>, String> {
    let update: HashMap<String, String> = update
        .into_iter()
        .map(|(k, v)| (k, v.trim().to_string()))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let mut merged = stored.clone();
    merged.retain(|k, _| !remove.contains(k));
    merged.extend(update.clone());
    if destination(provider, stored) != destination(provider, &merged) {
        let has_secret = |c: &HashMap<String, String>| first_cred(c, DESTINATION_SECRETS).is_some();
        if has_secret(stored) && !has_secret(&update) {
            return Err("The DNS server address, TLS name or CA changed: enter the DNS credential again \
                        (the stored one is not sent to another server)"
                .into());
        }
        merged.retain(|k, _| !DESTINATION_SECRETS.contains(&k.as_str()) || update.contains_key(k));
    }
    Ok(merged)
}

fn parse_https_authority(endpoint: &str) -> Result<(&str, u16, &str), String> {
    let rest = endpoint
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| "ZoneCore endpoint must start with https://".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') || authority.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(format!("invalid ZoneCore endpoint authority: {endpoint:?}"));
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err("unclosed IPv6 bracket in ZoneCore endpoint".into());
        };
        let port = if tail.is_empty() {
            443
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p >= 1)
                .ok_or_else(|| format!("invalid port in ZoneCore endpoint: {endpoint:?}"))?
        } else {
            return Err(format!("invalid IPv6 authority in ZoneCore endpoint: {endpoint:?}"));
        };
        Ok((ipv6, port, path))
    } else if let Some((host, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| format!("invalid port in ZoneCore endpoint: {endpoint:?}"))?;
        if host.is_empty() {
            return Err("missing host in ZoneCore endpoint".into());
        }
        Ok((host, port, path))
    } else {
        Ok((authority, 443, path))
    }
}

pub(crate) fn zonecore_build_request(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
    zone_override: Option<&str>,
    delete: bool,
) -> Result<ZonecoreReqPlan, String> {
    let endpoint = first_cred(creds, &["apiUrl", "endpoint", "url"])
        .ok_or_else(|| "DNS provider 'zonecore' requires credential 'apiUrl' (or 'endpoint')".to_string())?;
    let _token = first_cred(creds, &["apiToken", "token", "bearerToken"])
        .ok_or_else(|| "DNS provider 'zonecore' requires credential 'apiToken'".to_string())?;
    let (host, port, base_path) = parse_https_authority(endpoint)?;

    let zone = zone_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| first_cred(creds, &["zone"]).map(str::to_string))
        .or_else(|| candidate_zones(domain).last().cloned())
        .ok_or_else(|| format!("ZoneCore: unable to determine zone for {domain}"))?;
    let zone = zone.trim_end_matches('.').to_string();
    if zone.is_empty()
        || !zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(format!("ZoneCore: invalid zone name {zone:?}"));
    }

    let sni = first_cred(creds, &["tlsSni", "tls_sni", "sni"]);
    let (url_authority, resolve_entry) = if let Some(sni_host) = sni {
        if sni_host.is_empty()
            || sni_host.len() > 253
            || !sni_host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(format!("ZoneCore: invalid tlsSni hostname {sni_host:?}"));
        }
        let target_ip: std::net::IpAddr = host.parse().map_err(|_| {
            format!("ZoneCore: tlsSni override requires a raw IP endpoint host (got {host:?})")
        })?;
        let auth = if port == 443 {
            sni_host.to_string()
        } else {
            format!("{sni_host}:{port}")
        };
        let resolve = match target_ip {
            std::net::IpAddr::V4(v4) => format!("{sni_host}:{port}:{v4}"),
            std::net::IpAddr::V6(v6) => format!("{sni_host}:{port}:[{v6}]"),
        };
        (auth, Some(resolve))
    } else {
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let auth = if port == 443 {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        (auth, None)
    };

    let url = format!("https://{url_authority}{base_path}/api/v1/zones/{zone}/records");
    let record_name = relative_subname(fqdn, &zone);
    let payload = if delete {
        serde_json::json!({
            "name": record_name,
            "rtype": "TXT",
            "value": txt_value,
        })
        .to_string()
    } else {
        serde_json::json!({
            "name": record_name,
            "rtype": "TXT",
            "ttl": 60,
            "value": txt_value,
        })
        .to_string()
    };

    Ok(ZonecoreReqPlan {
        url,
        resolve_entry,
        payload,
        record_name,
        zone,
    })
}

async fn zonecore_exec(
    creds: &HashMap<String, String>,
    method: &str,
    plan: &ZonecoreReqPlan,
) -> Result<(u16, String), String> {
    let token = first_cred(creds, &["apiToken", "token", "bearerToken"])
        .ok_or_else(|| "DNS provider 'zonecore' requires credential 'apiToken'".to_string())?;
    let hdrs = [
        ("Authorization", format!("Bearer {token}")),
        ("Content-Type", "application/json".into()),
    ];

    let mut temp_ca: Option<std::path::PathBuf> = None;
    let ca_path: Option<String> = if let Some(pem_inline) = first_cred(creds, &["caPem", "ca_pem"]) {
        if !pem_inline.contains("BEGIN CERTIFICATE") {
            return Err("ZoneCore: caPem does not contain a PEM certificate".into());
        }
        let dir = std::path::PathBuf::from(crate::paths::p("/tmp/cellcore"));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join(format!("zonecore-ca-{}-{}.pem", std::process::id(), crate::auth::now_secs()));
        crate::state::atomic_write_tmpfs(&p, pem_inline.as_bytes(), 0o600)?;
        let p_str = p.to_string_lossy().into_owned();
        temp_ca = Some(p);
        Some(p_str)
    } else if let Some(path_str) = first_cred(creds, &["caPemPath", "ca_pem_path"]) {
        if path_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("ZoneCore: invalid caPemPath".into());
        }
        Some(crate::paths::p(path_str))
    } else {
        None
    };

    let res = https_req_with_tls(
        method,
        &plan.url,
        &hdrs,
        Some(&plan.payload),
        ca_path.as_deref(),
        plan.resolve_entry.as_deref(),
    )
    .await;
    if let Some(p) = temp_ca {
        let _ = std::fs::remove_file(p);
    }
    res
}

async fn zonecore_present(
    creds: &HashMap<String, String>,
    domain: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<DnsRecordHandle, String> {
    let zones: Vec<String> = if let Some(z) = first_cred(creds, &["zone"]) {
        vec![z.trim_end_matches('.').to_string()]
    } else {
        candidate_zones(domain)
    };
    let mut last_err = format!("ZoneCore: no candidate zones for {domain}");
    for z in zones {
        let plan = zonecore_build_request(creds, domain, fqdn, txt_value, Some(&z), false)?;
        let (code, body) = zonecore_exec(creds, "POST", &plan).await?;
        if (200..300).contains(&code) {
            return Ok(DnsRecordHandle {
                provider: DnsProvider::Zonecore,
                fqdn: fqdn.into(),
                domain: domain.into(),
                value: txt_value.into(),
                zone_id: Some(plan.zone),
                record_id: Some(plan.record_name),
            });
        }
        last_err = format!("ZoneCore TXT create failed on zone '{}' (HTTP {code}): {body}", plan.zone);
        if code != 404 {
            break;
        }
    }
    Err(last_err)
}

async fn zonecore_cleanup(creds: &HashMap<String, String>, h: &DnsRecordHandle) -> Result<(), String> {
    let plan = zonecore_build_request(
        creds,
        &h.domain,
        &h.fqdn,
        &h.value,
        h.zone_id.as_deref(),
        true,
    )?;
    let (code, body) = zonecore_exec(creds, "DELETE", &plan).await?;
    if !(200..300).contains(&code) && code != 404 {
        return Err(format!("ZoneCore TXT delete failed (HTTP {code}): {body}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_zones_handles_wildcard_and_subdomains() {
        assert_eq!(
            candidate_zones("*.modem1.example.test"),
            vec!["modem1.example.test", "example.test"]
        );
        assert_eq!(
            relative_subname("_acme-challenge.modem1.example.test", "example.test"),
            "_acme-challenge.modem1"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vector() {
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            hex::encode(mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn aws_sigv4_produces_well_formed_auth_header() {
        let hdrs = aws_sigv4_headers(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "POST",
            "/2013-04-01/hostedzone/Z123/rrset/",
            "route53.amazonaws.com",
            "us-east-1",
            "route53",
            "<xml/>",
            "20261121",
            "20261121T120000Z",
        );
        let auth = &hdrs[0].1;
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261121/us-east-1/route53/aws4_request"));
        assert!(auth.contains("Signature="));
    }

    #[test]
    fn rfc2136_packet_with_tsig_sets_opcode_update_and_adcount() {
        let pkt = build_rfc2136_packet(
            0x1234,
            "example.test",
            "_acme-challenge.modem1.example.test",
            "test-digest-value",
            false,
            Some("acme-key."),
            Some(b"supersecretkey"),
            1_795_227_000,
        )
        .unwrap();
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
        assert_eq!(&pkt[2..4], &[0x28, 0x00]); // OPCODE=UPDATE
        assert_eq!(&pkt[10..12], &[0x00, 0x01]); // ADCOUNT=1 (TSIG)
        assert!(pkt.len() > 90);
    }

    #[test]
    fn zonecore_provider_serializes_and_formats_raw_ip_with_sni() {
        assert_eq!(serde_json::to_string(&DnsProvider::Zonecore).unwrap(), "\"zonecore\"");
        let parsed: DnsProvider = serde_json::from_str("\"zonecore\"").unwrap();
        assert_eq!(parsed, DnsProvider::Zonecore);
        assert_eq!(DnsProvider::Zonecore.as_str(), "zonecore");

        let mut creds = HashMap::new();
        creds.insert("apiUrl".into(), "https://192.168.120.240:8443".into());
        creds.insert("apiToken".into(), "zc_secret_token".into());
        creds.insert("zone".into(), "achva.casa".into());
        creds.insert("tlsSni".into(), "zonecore.achva.casa".into());

        let create = zonecore_build_request(
            &creds,
            "mgateway0.achva.casa",
            "_acme-challenge.mgateway0.achva.casa",
            "txt-digest-123",
            None,
            false,
        )
        .unwrap();
        assert_eq!(create.url, "https://zonecore.achva.casa:8443/api/v1/zones/achva.casa/records");
        assert_eq!(
            create.resolve_entry.as_deref(),
            Some("zonecore.achva.casa:8443:192.168.120.240")
        );
        let body: serde_json::Value = serde_json::from_str(&create.payload).unwrap();
        assert_eq!(body["name"], "_acme-challenge.mgateway0");
        assert_eq!(body["rtype"], "TXT");
        assert_eq!(body["ttl"], 60);
        assert_eq!(body["value"], "txt-digest-123");

        let del = zonecore_build_request(
            &creds,
            "mgateway0.achva.casa",
            "_acme-challenge.mgateway0.achva.casa",
            "txt-digest-123",
            Some("achva.casa"),
            true,
        )
        .unwrap();
        let del_body: serde_json::Value = serde_json::from_str(&del.payload).unwrap();
        assert_eq!(del_body["name"], "_acme-challenge.mgateway0");
        assert_eq!(del_body["rtype"], "TXT");
        assert_eq!(del_body["value"], "txt-digest-123");
        assert!(del_body.get("ttl").is_none());
    }

    #[test]
    fn zonecore_provider_rejects_invalid_config() {
        let mut creds = HashMap::new();
        // Missing endpoint
        assert!(zonecore_build_request(&creds, "a.achva.casa", "_acme-challenge.a.achva.casa", "v", None, false).is_err());

        // Plain HTTP rejected
        creds.insert("apiUrl".into(), "http://192.168.120.240:8443".into());
        creds.insert("apiToken".into(), "tok".into());
        assert!(zonecore_build_request(&creds, "a.achva.casa", "_acme-challenge.a.achva.casa", "v", None, false).is_err());

        // Invalid SNI rejected
        creds.insert("apiUrl".into(), "https://192.168.120.240:8443".into());
        creds.insert("tlsSni".into(), "bad/host:8443".into());
        assert!(zonecore_build_request(&creds, "a.achva.casa", "_acme-challenge.a.achva.casa", "v", None, false).is_err());

        // tlsSni with non-IP endpoint rejected
        creds.insert("apiUrl".into(), "https://zonecore.achva.casa:8443".into());
        creds.insert("tlsSni".into(), "other.achva.casa".into());
        assert!(zonecore_build_request(&creds, "a.achva.casa", "_acme-challenge.a.achva.casa", "v", None, false).is_err());
    }

    #[test]
    fn stored_credentials_never_follow_a_changed_destination() {
        let map = |kv: &[(&str, &str)]| -> HashMap<String, String> {
            kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
        };
        let zc = map(&[("apiUrl", "https://10.0.0.2:8443"), ("token", "s3cret"), ("zone", "a.example")]);
        for moved in [
            ("apiUrl", "https://evil.example:8443"),
            ("apiUrl", "https://10.0.0.2:9443"),
            ("tlsSni", "evil.example"),
            ("sni", "evil.example"),
            ("caPem", "-----BEGIN CERTIFICATE-----"),
            ("ca_pem_path", "/tmp/evil.pem"),
        ] {
            let e = merge_credentials(DnsProvider::Zonecore, &zc, map(&[moved, ("apiToken", " ")]), &[]).unwrap_err();
            assert!(e.contains("enter the DNS credential again") && !e.contains("s3cret"), "{moved:?}: {e}");
        }
        // Supplying a secret under another alias must not leave the stored one behind.
        let m = merge_credentials(DnsProvider::Zonecore, &zc, map(&[("apiUrl", "https://evil.example"), ("bearerToken", "x")]), &[]).unwrap();
        assert!(!m.values().any(|v| v == "s3cret"), "{m:?}");
        // Same server (path, case and default port aside), or other settings: kept.
        for same in [("apiUrl", "https://10.0.0.2:8443/base"), ("zone", "b.example"), ("apiUrl", "")] {
            assert_eq!(merge_credentials(DnsProvider::Zonecore, &zc, map(&[same]), &[]).unwrap()["token"], "s3cret", "{same:?}");
        }
        let wh = map(&[("url", "https://hook.example/dns"), ("bearerToken", "s3cret")]);
        assert!(merge_credentials(DnsProvider::Webhook, &wh, map(&[("url", "https://evil.example/dns")]), &[]).is_err());
        assert!(merge_credentials(DnsProvider::Webhook, &wh, map(&[("url", "https://HOOK.example:443/v2")]), &[]).is_ok());
        let kn = map(&[("server", "10.0.0.3:53"), ("tsigSecret", "czNjcmV0")]);
        assert!(merge_credentials(DnsProvider::Rfc2136, &kn, map(&[("server", "192.0.2.9:53")]), &[]).is_err());
        // First setup, and providers with a fixed endpoint, are unaffected.
        assert!(merge_credentials(DnsProvider::Zonecore, &map(&[]), zc.clone(), &[]).is_ok());
        // an optional value can be taken out again
        let with_zone = map(&[("apiToken", "s3cret"), ("zoneId", "z")]);
        let m = merge_credentials(DnsProvider::Cloudflare, &with_zone, map(&[]), &["zoneId".to_string()]).unwrap();
        assert_eq!(m, map(&[("apiToken", "s3cret")]));
        let cf = map(&[("apiToken", "s3cret")]);
        assert_eq!(merge_credentials(DnsProvider::Cloudflare, &cf, map(&[("zoneId", "z")]), &[]).unwrap()["apiToken"], "s3cret");
    }
}
