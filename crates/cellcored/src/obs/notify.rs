//! Event-driven notifications: a gate (per-type enable, quiet hours,
//! dedupe, rate limit) in front of three sinks — msmtp (the existing
//! `/etc/msmtprc`), a generic / Alertmanager-compatible webhook, and ntfy.
//!
//! No shell anywhere: msmtp and curl run argv-only through
//! [`crate::admin::exec::run`] with a hard timeout. curl reads its whole
//! request (URL, headers, body) from a config on stdin, so tokens and
//! header values never appear in a process listing. Every URL and header
//! was validated when it was saved (`config::validate_*`).

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use super::{
    config::{NotifyConfig, NtfySink, WebhookFormat, WebhookSink},
    events::{Event, EventKind, Severity, emit},
    lock, obs,
};
use crate::{
    admin::exec::{ExecOpts, KIB, run},
    auth::now_secs,
    state::AppState,
};

pub const QUEUE_CAP: usize = 64;
pub const SMS_MIN_INTERVAL_SECS: u64 = 120;
const SINK_TIMEOUT_SECS: u64 = 15;
const DEDUPE_MAP_CAP: usize = 256;
pub const SMS_SEEN_CAP: usize = 1024;
/// Cap how many SMS events a single poll tick emits so an inbox burst cannot flood the notifier queue.
const MAX_SMS_EMIT_PER_TICK: usize = 16;
pub const MSMTPRC: &str = "/etc/msmtprc";
pub const RECIPIENT_FILE: &str = "/etc/cellcore_alert_recipient";

/// What a sink sends: an event, or a test message.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    pub id: u64,
    pub ts: u64,
    #[serde(rename = "type")]
    pub kind: String,
    pub severity: Severity,
    pub title: String,
    pub detail: serde_json::Value,
}

impl From<&Event> for Notice {
    fn from(e: &Event) -> Self {
        Self {
            id: e.id,
            ts: e.ts,
            kind: e.kind.as_str().to_string(),
            severity: e.severity,
            title: e.title.clone(),
            detail: e.detail.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Suppress {
    Disabled,
    TypeOff,
    Quiet,
    Dedupe,
    Rate,
}

impl Suppress {
    pub fn as_str(self) -> &'static str {
        match self {
            Suppress::Disabled => "disabled",
            Suppress::TypeOff => "type_off",
            Suppress::Quiet => "quiet_hours",
            Suppress::Dedupe => "dedupe",
            Suppress::Rate => "rate_limit",
        }
    }

    pub const ALL: [Suppress; 5] = [Suppress::Disabled, Suppress::TypeOff, Suppress::Quiet, Suppress::Dedupe, Suppress::Rate];
}

/// Minutes-of-day window; start > end wraps past midnight; start == end is empty.
pub fn in_window(now: u16, start: u16, end: u16) -> bool {
    if start == end {
        false
    } else if start < end {
        now >= start && now < end
    } else {
        now >= start || now < end
    }
}

/// Dedupe map and rolling-hour send window for one class of events.
#[derive(Debug, Default)]
struct Bucket {
    last_sent: HashMap<String, u64>,
    window: VecDeque<u64>,
}

#[derive(Debug, Default)]
pub struct Gate {
    /// Everything the device itself raises (WAN, failover, modem, system).
    device: Bucket,
    /// `EventKind::SmsReceived`: anyone who knows the number can send SMS.
    sms: Bucket,
    /// `EventKind::LoginThrottled`: anyone on the LAN can fail a login.
    login: Bucket,
}

impl Gate {
    /// Decide whether `ev` goes out now. Records the send when it does.
    pub fn decide(&mut self, cfg: &NotifyConfig, kind: EventKind, severity: Severity, title: &str, now: u64, local_min: u16) -> Result<(), Suppress> {
        if !cfg.enabled {
            return Err(Suppress::Disabled);
        }
        if !cfg.kind_enabled(kind) {
            return Err(Suppress::TypeOff);
        }
        if cfg.quiet.enabled
            && !(cfg.quiet.allow_critical && severity == Severity::Critical)
            && let (Some(s), Some(e)) = (crate::profiles::parse_hhmm(&cfg.quiet.start), crate::profiles::parse_hhmm(&cfg.quiet.end))
            && in_window(local_min, s, e)
        {
            return Err(Suppress::Quiet);
        }
        // Events an outside party can cause at will are deduped and
        // rate-limited apart from the device's own, so a flood of them can
        // never use up the budget WAN/failover/modem alerts are sent from.
        let Bucket { last_sent, window } = match kind {
            EventKind::SmsReceived => &mut self.sms,
            EventKind::LoginThrottled => &mut self.login,
            _ => &mut self.device,
        };
        let key = format!("{}|{title}", kind.as_str());
        if cfg.dedupe_secs > 0
            && last_sent.get(&key).is_some_and(|t| now.saturating_sub(*t) < cfg.dedupe_secs)
        {
            return Err(Suppress::Dedupe);
        }
        while window.front().is_some_and(|t| now.saturating_sub(*t) >= 3600) {
            window.pop_front();
        }
        if window.len() >= cfg.rate_per_hour as usize {
            return Err(Suppress::Rate);
        }
        window.push_back(now);
        if last_sent.len() >= DEDUPE_MAP_CAP {
            let horizon = cfg.dedupe_secs.max(1);
            last_sent.retain(|_, t| now.saturating_sub(*t) < horizon);
            if last_sent.len() >= DEDUPE_MAP_CAP {
                last_sent.clear();
            }
        }
        last_sent.insert(key, now);
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct NotifyRuntime {
    pub gate: Gate,
    pub sent: BTreeMap<&'static str, u64>,
    pub failed: BTreeMap<&'static str, u64>,
    pub suppressed: BTreeMap<&'static str, u64>,
    /// Events dropped because the notifier queue was full.
    pub dropped: u64,
    pub last_error: Option<serde_json::Value>,
    pub last_sent_at: u64,
}

pub const SINKS: [&str; 3] = ["email", "webhook", "ntfy"];

// ---------------------------------------------------------------------------
// Payload builders (pure)
// ---------------------------------------------------------------------------

pub fn rfc3339(ts: u64) -> String {
    let (d, s) = super::usage_cycle::civil_from_unix(ts as i64, 0);
    format!("{}T{:02}:{:02}:{:02}Z", d.ymd(), s / 3600, (s % 3600) / 60, s % 60)
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.').take(64).collect::<String>())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "quecmanager".into())
}

pub fn detail_text(detail: &serde_json::Value) -> String {
    match detail {
        serde_json::Value::Object(m) if !m.is_empty() => m
            .iter()
            .map(|(k, v)| match v {
                serde_json::Value::String(s) => format!("{k}: {s}"),
                other => format!("{k}: {other}"),
            })
            .collect::<Vec<_>>()
            .join("\n"),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

pub fn webhook_body(n: &Notice, fmt: WebhookFormat, host: &str, version: &str) -> String {
    let v = match fmt {
        WebhookFormat::Json => serde_json::json!({
            "source": "quecmanager",
            "host": host,
            "version": version,
            "event": n,
        }),
        WebhookFormat::Alertmanager => serde_json::json!([{
            "labels": {
                "alertname": format!("CellCore_{}", n.kind),
                "severity": n.severity.as_str(),
                "instance": host,
                "type": n.kind,
                "job": "quecmanager",
            },
            "annotations": {
                "summary": n.title,
                "description": detail_text(&n.detail),
            },
            "startsAt": rfc3339(n.ts),
            // Events are points in time: let Alertmanager resolve them.
            "endsAt": rfc3339(n.ts + 900),
        }]),
    };
    v.to_string()
}

/// ntfy JSON publishing: POST to the server root with the topic in the body
/// (UTF-8 titles work this way, unlike the Title header).
pub fn ntfy_target(url: &str) -> Result<(String, String), String> {
    let (base, topic) = url.trim().trim_end_matches('/').rsplit_once('/').ok_or("ntfy URL must end in /<topic>")?;
    if !base.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return Err("ntfy URL must be https://server/<topic>".into());
    }
    let server = base.get(8..).unwrap_or("");
    if server.is_empty()
        || server.starts_with('/')
        || server.ends_with('/')
        || server.starts_with(':')
        || server.ends_with(':')
        || server.chars().any(char::is_whitespace)
    {
        return Err("ntfy URL must be https://server/<topic>".into());
    }
    if topic.is_empty() || topic.len() > 64 || !topic.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("ntfy topic must be 1-64 letters, digits, '-' or '_'".into());
    }
    Ok((format!("https://{server}/"), topic.to_string()))
}

pub fn ntfy_body(n: &Notice, topic: &str) -> String {
    let priority = match n.severity {
        Severity::Critical => 5,
        Severity::Warning => 4,
        Severity::Info => 3,
    };
    let msg = {
        let d = detail_text(&n.detail);
        if d.is_empty() { n.title.clone() } else { d }
    };
    serde_json::json!({
        "topic": topic,
        "title": n.title,
        "message": msg,
        "priority": priority,
        "tags": [n.kind],
    })
    .to_string()
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// One header line, no CR/LF; RFC 2047 encoded when not plain ASCII.
pub fn mail_header_value(s: &str) -> String {
    let clean: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(200).collect();
    if clean.is_ascii() { clean } else { format!("=?UTF-8?B?{}?=", b64(clean.as_bytes())) }
}

pub fn email_message(recipient: &str, n: &Notice, host: &str) -> String {
    let mut body = format!("{}\n\nSeverity: {}\nType: {}\nTime: {}\nHost: {host}\n", n.title, n.severity.as_str(), n.kind, rfc3339(n.ts));
    let d = detail_text(&n.detail);
    if !d.is_empty() {
        body.push('\n');
        body.push_str(&d);
        body.push('\n');
    }
    // Dot-lines and bare CRs are left to msmtp; strip other controls.
    let body: String = body.chars().filter(|c| *c == '\n' || !c.is_control()).collect();
    format!(
        "To: {recipient}\nSubject: {}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n{body}",
        mail_header_value(&format!("[CellCore] {}", n.title))
    )
}

/// Quote a value for a curl config file line.
pub fn curl_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The complete curl request as a config read from stdin (`curl -q -K -`).
/// `pin` is a `host:port:addr[,addr]` entry for curl's `resolve` option: curl
/// then connects to exactly the addresses that passed the SSRF check instead
/// of resolving the name a second time.
pub fn curl_config(url: &str, headers: &[(String, String)], body: &str, pin: Option<&str>) -> String {
    let mut cfg = String::from("silent\nshow-error\nfail\nproto = \"=http,https\"\nmax-time = 12\nconnect-timeout = 6\nrequest = \"POST\"\n");
    cfg.push_str(&format!("url = {}\n", curl_quote(url)));
    if let Some(pin) = pin {
        cfg.push_str(&format!("resolve = {}\n", curl_quote(pin)));
    }
    cfg.push_str("header = \"Content-Type: application/json\"\n");
    for (k, v) in headers {
        cfg.push_str(&format!("header = {}\n", curl_quote(&format!("{k}: {v}"))));
    }
    // data-raw: a leading '@' is never read as a file name.
    cfg.push_str(&format!("data-raw = {}\n", curl_quote(body)));
    cfg
}

/// An ID for this event that is the same on every delivery attempt and differs
/// between events and gateways. A sink that timed out after accepting the
/// message can tell the retry from a second event.
pub fn delivery_id(n: &Notice, host: &str) -> String {
    let mut h = Sha256::new();
    for part in [host, &n.id.to_string(), &n.ts.to_string(), &n.kind, &n.title] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    format!("cellcore-{}", hex::encode(&h.finalize()[..16]))
}

/// The mail equivalent: mail servers and clients drop a second copy with the
/// same Message-ID. Prepended to [`email_message`].
fn message_id_header(n: &Notice, host: &str) -> String {
    format!("Message-ID: <{}@cellcore.invalid>\n", delivery_id(n, host))
}

/// `headers` plus `Idempotency-Key`, unless the user configured their own.
fn with_idempotency_key(mut headers: Vec<(String, String)>, n: &Notice, host: &str) -> Vec<(String, String)> {
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("Idempotency-Key")) {
        headers.push(("Idempotency-Key".into(), delivery_id(n, host)));
    }
    headers
}

// ---------------------------------------------------------------------------
// Sinks
// ---------------------------------------------------------------------------

/// Check resolved IPs against the SSRF blocklist (protects against DNS rebinding
/// or hostnames resolving to loopback / link-local / cloud metadata addresses).
pub fn check_resolved_webhook_ips(ips: &[std::net::IpAddr]) -> Result<(), String> {
    for &ip in ips {
        if super::config::is_blocked_webhook_ip(ip) {
            return Err(format!("Webhook target resolved to blocked address {ip}"));
        }
    }
    Ok(())
}

/// curl `resolve` entry for a vetted set of addresses (IPv6 in brackets).
pub fn resolve_pin(host: &str, port: u16, ips: &[std::net::IpAddr]) -> String {
    let addrs: Vec<String> = ips
        .iter()
        .take(4)
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        })
        .collect();
    format!("{host}:{port}:{}", addrs.join(","))
}

/// A validated webhook URL with its host in the one spelling used for both
/// the lookup and curl: lower case, no trailing dot. curl keys its `resolve`
/// entries on the host exactly as it appears in the URL, so `Hooks.Example.COM`
/// or `hooks.example.com.` in the URL would miss a pin written for
/// `hooks.example.com` and curl would resolve the name a second time, unvetted.
/// Returns `(url, host_without_brackets, port)`.
pub fn canonical_webhook_url(url: &str) -> Result<(String, String, u16), String> {
    let (scheme, rest) = url.split_once("://").ok_or("Webhook URL has no scheme")?;
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (_, port) = super::config::extract_url_host_port(url).ok_or("Webhook URL has no host")?;
    // Everything before the port, as written (an IPv6 literal keeps its brackets).
    let host_part = if authority.starts_with('[') {
        &authority[..=authority.find(']').ok_or("Webhook URL has no host")?]
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    let explicit_port = authority.len() > host_part.len();
    let host = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err("Webhook URL has no host".into());
    }
    let port_part = if explicit_port { format!(":{port}") } else { String::new() };
    let bare = host.trim_start_matches('[').trim_end_matches(']').to_string();
    Ok((format!("{scheme}://{host}{port_part}{path}"), bare, port))
}

/// Resolve the webhook host once, refuse blocked addresses, and return the
/// URL to give curl together with the pin that makes curl use those same
/// addresses. The URL is rewritten to the canonical host spelling so the pin
/// key always matches it. Checking one lookup and
/// letting curl do another would let a rebinding name answer "public" here
/// and "127.0.0.1" there. A name that does not resolve is refused: nothing
/// unchecked is ever handed to curl. IP literals were vetted by
/// `validate_url` and need no pin.
async fn vet_and_pin(url: &str) -> Result<(String, Option<String>), String> {
    let (url, host, port) = canonical_webhook_url(url)?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        // Checked again here: the canonical spelling is what curl will parse.
        check_resolved_webhook_ips(&[ip])?;
        return Ok((url, None));
    }
    let addrs = tokio::time::timeout(std::time::Duration::from_secs(3), tokio::net::lookup_host((host.as_str(), port)))
        .await
        .map_err(|_| format!("Webhook host {host} did not resolve in time"))?
        .map_err(|_| format!("Webhook host {host} did not resolve"))?;
    let mut ips: Vec<std::net::IpAddr> = Vec::new();
    for ip in addrs.map(|sa| sa.ip()) {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        return Err(format!("Webhook host {host} did not resolve"));
    }
    check_resolved_webhook_ips(&ips)?;
    Ok((url, Some(resolve_pin(&host, port, &ips))))
}

async fn curl_post(url: &str, headers: &[(String, String)], body: &str) -> Result<(), String> {
    // Re-validate at send time: the stored config may predate a validator.
    let url = super::config::validate_url(url)?;
    let (url, pin) = vet_and_pin(&url).await?;
    for (k, v) in headers {
        super::config::validate_header_name(k)?;
        super::config::validate_header_value(v)?;
    }
    let cfg = curl_config(&url, headers, body, pin.as_deref());
    let out = run("curl", &["-q", "-K", "-"], ExecOpts::new(SINK_TIMEOUT_SECS, 16 * KIB).stdin(cfg.into_bytes())).await?;
    if out.ok() { Ok(()) } else { Err(out.err_summary("curl")) }
}

pub struct EmailSummary {
    pub smtp_configured: bool,
    pub recipient: String,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_sender: String,
    /// Empty when it is the sender's address.
    pub smtp_user: String,
}

/// The mail program brings a sample file with a made-up server; that is no account.
fn is_sample(msmtprc: &str) -> bool {
    msmtprc.lines().filter_map(|l| l.trim().strip_prefix("host ")).any(|h| h.trim().ends_with(".example"))
}

fn read_msmtprc_raw() -> Option<String> {
    std::fs::read_to_string(crate::paths::p(MSMTPRC)).ok().filter(|t| !is_sample(t))
}

pub fn mail_account_set() -> bool {
    read_msmtprc_raw().is_some()
}

pub fn read_email_summary() -> EmailSummary {
    let recipient = std::fs::read_to_string(crate::paths::p(RECIPIENT_FILE))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| crate::handlers::is_plain_email(s))
        .unwrap_or_default();
    let mut smtp_host = String::from("smtp.gmail.com");
    let mut smtp_port = 587u16;
    let mut smtp_sender = String::new();
    let mut smtp_user = String::new();
    let raw = read_msmtprc_raw();
    let smtp_configured = raw.is_some();
    if let Some(txt) = raw {
        for line in txt.lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("host ") {
                let h = v.trim();
                if !h.is_empty() {
                    smtp_host = h.to_string();
                }
            } else if let Some(v) = trimmed.strip_prefix("port ") {
                if let Ok(p) = v.trim().parse::<u16>()
                    && p > 0
                {
                    smtp_port = p;
                }
            } else if let Some(v) = trimmed.strip_prefix("user ") {
                smtp_user = v.trim().to_string();
            } else if let Some(v) = trimmed.strip_prefix("from ") {
                let f = v.trim();
                if !f.is_empty() {
                    smtp_sender = f.to_string();
                }
            }
        }
    }
    if smtp_user == smtp_sender {
        smtp_user.clear();
    }
    EmailSummary { smtp_configured, recipient, smtp_host, smtp_port, smtp_sender, smtp_user }
}

pub fn read_msmtprc_password() -> Option<String> {
    let txt = read_msmtprc_raw()?;
    for line in txt.lines() {
        if let Some(v) = line.trim().strip_prefix("password ") {
            let p = v.trim();
            if !p.is_empty() {
                return Some(p.to_string());
            }
        }
    }
    None
}

/// `user` empty: signs in as the sender.
pub fn build_msmtprc_custom(host: &str, port: u16, sender: &str, user: &str, password: &str) -> Result<String, String> {
    let host = host.trim();
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
        || !(crate::admin::validate::is_hostname(host) || host.parse::<std::net::IpAddr>().is_ok())
    {
        return Err("Invalid SMTP host (must be a hostname or IP address)".into());
    }
    if port == 0 {
        return Err("SMTP port must be between 1 and 65535".into());
    }
    let sender = sender.trim();
    if !crate::handlers::is_plain_email(sender) {
        return Err("Invalid SMTP sender address".into());
    }
    let user = match user.trim() {
        "" => sender,
        u if u.len() > 128 || u.chars().any(|c| c.is_control() || c.is_whitespace()) => return Err("Invalid SMTP user name".into()),
        u => u,
    };
    if password.is_empty() || password.len() > 256 || password.chars().any(|c| c.is_control()) {
        return Err("Invalid SMTP password".into());
    }
    if password != password.trim() {
        return Err("SMTP password must not start or end with whitespace".into());
    }
    let starttls = if port == 465 { "tls_starttls off\n" } else { "" };
    Ok(format!(
        "defaults\nauth on\ntls on\n{starttls}tls_trust_file /etc/ssl/certs/ca-certificates.crt\n\naccount default\nhost {host}\nport {port}\nfrom {sender}\nuser {user}\npassword {password}\n"
    ))
}

/// The package does not bring the program that sends mail; older installs have it.
pub fn mail_program_installed() -> bool {
    crate::vpn::have("msmtp")
}

pub fn email_ready() -> Option<String> {
    if !mail_account_set() {
        return None;
    }
    let r = std::fs::read_to_string(crate::paths::p(RECIPIENT_FILE)).ok()?.trim().to_string();
    crate::handlers::is_plain_email(&r).then_some(r)
}

async fn send_email(n: &Notice, host: &str) -> Result<(), String> {
    let recip = email_ready().ok_or("Email is not configured (set SMTP server, sender, password, and recipient first)")?;
    if !mail_program_installed() {
        return Err("The mail program msmtp is not installed on this gateway".into());
    }
    let msg = message_id_header(n, host) + &email_message(&recip, n, host);
    let out = run("msmtp", &["-C", &crate::paths::p(MSMTPRC), "--", &recip], ExecOpts::new(SINK_TIMEOUT_SECS + 15, 16 * KIB).stdin(msg.into_bytes())).await?;
    if out.ok() { Ok(()) } else { Err(out.err_summary("msmtp")) }
}

async fn send_webhook(w: &WebhookSink, n: &Notice, host: &str, version: &str) -> Result<(), String> {
    let headers: Vec<(String, String)> = w.headers.iter().map(|h| (h.name.clone(), h.value.clone())).collect();
    let headers = with_idempotency_key(headers, n, host);
    curl_post(&w.url, &headers, &webhook_body(n, w.format, host, version)).await
}

async fn send_ntfy(s: &NtfySink, n: &Notice, host: &str) -> Result<(), String> {
    let (base, topic) = ntfy_target(&s.url)?;
    let mut headers = Vec::new();
    if !s.token.is_empty() {
        headers.push(("Authorization".to_string(), format!("Bearer {}", s.token)));
    }
    let headers = with_idempotency_key(headers, n, host);
    curl_post(&base, &headers, &ntfy_body(n, &topic)).await
}

/// Send to every enabled sink (or only `only`); retries once after 2 s on transient failure
/// during background event delivery so brief radio handovers do not drop alerts.
/// Both attempts carry the same [`delivery_id`], so a receiver can drop the
/// second when only the reply to the first was lost.
pub async fn dispatch(cfg: &NotifyConfig, n: &Notice, only: Option<&str>) -> Vec<(&'static str, Result<(), String>)> {
    let host = hostname();
    let version = env!("CARGO_PKG_VERSION");
    let allow_retry = only.is_none();
    let mut res = Vec::new();
    let want = |s: &str, enabled: bool| only.map_or(enabled, |o| o == s);
    if want("email", cfg.email.enabled) {
        let mut r = send_email(n, &host).await;
        if r.is_err() && allow_retry {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            r = send_email(n, &host).await;
        }
        res.push(("email", r));
    }
    if want("webhook", cfg.webhook.enabled) {
        let r = if cfg.webhook.url.is_empty() {
            Err("Webhook URL is not set".into())
        } else {
            let first = send_webhook(&cfg.webhook, n, &host, version).await;
            if first.is_err() && allow_retry {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                send_webhook(&cfg.webhook, n, &host, version).await
            } else {
                first
            }
        };
        res.push(("webhook", r));
    }
    if want("ntfy", cfg.ntfy.enabled) {
        let r = if cfg.ntfy.url.is_empty() {
            Err("ntfy URL is not set".into())
        } else {
            let first = send_ntfy(&cfg.ntfy, n, &host).await;
            if first.is_err() && allow_retry {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                send_ntfy(&cfg.ntfy, n, &host).await
            } else {
                first
            }
        };
        res.push(("ntfy", r));
    }
    let mut rt = lock(&obs().notify);
    for (sink, r) in &res {
        match r {
            Ok(()) => {
                *rt.sent.entry(sink).or_insert(0) += 1;
                rt.last_sent_at = now_secs();
            }
            Err(e) => {
                *rt.failed.entry(sink).or_insert(0) += 1;
                rt.last_error = Some(serde_json::json!({ "sink": sink, "error": e, "ts": now_secs() }));
            }
        }
    }
    res
}

fn local_minute() -> u16 {
    let (_, secs) = super::usage_cycle::local_now();
    (secs / 60) as u16
}

/// Alerts that found no way out, mostly because the link they report on was down.
#[derive(Default)]
struct Undelivered(VecDeque<(&'static str, Notice, u64)>);

impl Undelivered {
    const MAX: usize = 20;
    const MAX_AGE_SECS: u64 = 24 * 3600;
    const RETRY: std::time::Duration = std::time::Duration::from_secs(60);

    fn add(&mut self, sink: &'static str, n: Notice, mono_secs: u64) {
        if self.0.len() >= Self::MAX {
            self.0.pop_front();
        }
        self.0.push_back((sink, n, mono_secs));
    }

    fn drop_old(&mut self, mono_secs: u64) {
        self.0.retain(|(_, _, at)| mono_secs.saturating_sub(*at) < Self::MAX_AGE_SECS);
    }

    /// Oldest first, until one still cannot be sent.
    async fn retry(&mut self) {
        self.drop_old(crate::state::mono_ms() / 1000);
        let cfg = lock(&obs().config).notify.clone();
        self.0.retain(|(sink, ..)| {
            cfg.enabled
                && match *sink {
                    "email" => cfg.email.enabled,
                    "webhook" => cfg.webhook.enabled,
                    _ => cfg.ntfy.enabled,
                }
        });
        while let Some((sink, n, _)) = self.0.front() {
            if dispatch(&cfg, n, Some(sink)).await.iter().any(|(_, r)| r.is_err()) {
                return;
            }
            self.0.pop_front();
        }
    }
}

pub async fn run_notifier(mut rx: mpsc::Receiver<Event>) {
    let mut undelivered = Undelivered::default();
    loop {
        let ev = if undelivered.0.is_empty() {
            rx.recv().await
        } else {
            match tokio::time::timeout(Undelivered::RETRY, rx.recv()).await {
                Ok(ev) => ev,
                Err(_) => {
                    undelivered.retry().await;
                    continue;
                }
            }
        };
        let Some(ev) = ev else { return };
        let cfg = lock(&obs().config).notify.clone();
        let mono_secs = crate::state::mono_ms() / 1000;
        let verdict = lock(&obs().notify).gate.decide(&cfg, ev.kind, ev.severity, &ev.title, mono_secs, local_minute());
        match verdict {
            Err(why) => {
                *lock(&obs().notify).suppressed.entry(why.as_str()).or_insert(0) += 1;
            }
            Ok(()) => {
                let notice = Notice::from(&ev);
                for (sink, r) in dispatch(&cfg, &notice, None).await {
                    if r.is_err() {
                        undelivered.add(sink, notice.clone(), mono_secs);
                    }
                }
            }
        }
    }
}

pub async fn send_test(only: Option<&str>) -> serde_json::Value {
    let cfg = lock(&obs().config).notify.clone();
    let n = Notice {
        id: 0,
        ts: now_secs(),
        kind: "test".into(),
        severity: Severity::Info,
        title: "CellCore test notification".into(),
        detail: serde_json::json!({ "note": "If you can read this, this channel works." }),
    };
    let res = dispatch(&cfg, &n, only).await;
    let results: Vec<_> = res
        .iter()
        .map(|(s, r)| serde_json::json!({ "sink": s, "ok": r.is_ok(), "error": r.as_ref().err() }))
        .collect();
    serde_json::json!({ "results": results })
}

pub fn status_json() -> serde_json::Value {
    let rt = lock(&obs().notify);
    serde_json::json!({
        "sent": rt.sent,
        "failed": rt.failed,
        "suppressed": rt.suppressed,
        "dropped": rt.dropped,
        "lastError": rt.last_error,
        "lastSentAt": rt.last_sent_at,
        "emailReady": email_ready().is_some(),
    })
}

// ---------------------------------------------------------------------------
// Optional carrier-SMS forwarding (the one feature that adds AT traffic)
// ---------------------------------------------------------------------------

pub fn sms_key(sender: &str, timestamp: &str, text: &str) -> String {
    let mut h = Sha256::new();
    h.update(sender.as_bytes());
    h.update([0]);
    h.update(timestamp.as_bytes());
    h.update([0]);
    h.update(text.as_bytes());
    hex::encode(&h.finalize()[..12])
}

/// High-water-mark timestamp (`YYYY-MM-DD hh:mm:ss`) of messages evicted from
/// `sms_seen` (or already observed during initialization) so bursts exceeding
/// [`SMS_SEEN_CAP`] never replay older inbox messages.
static SMS_WATERMARK: LazyLock<Mutex<Option<String>>> = LazyLock::new(|| Mutex::new(None));
static SMS_POLL_INFLIGHT: AtomicBool = AtomicBool::new(false);

/// Which of `keys` are new. The first poll after enabling only learns what
/// is already in the inbox (no flood of old messages).
#[cfg(test)]
pub fn sms_new(seen: &mut VecDeque<String>, initialized: &mut bool, keys: &[String]) -> Vec<usize> {
    let mut seen_set: HashSet<String> = seen.iter().cloned().collect();
    let mut new = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        if seen_set.contains(k) {
            continue;
        }
        if *initialized {
            new.push(i);
        }
        if seen.len() >= SMS_SEEN_CAP
            && let Some(evicted) = seen.pop_front()
        {
            seen_set.remove(&evicted);
        }
        seen.push_back(k.clone());
        seen_set.insert(k.clone());
    }
    *initialized = true;
    new
}

/// Watermark-assisted SMS dedup: uses `seen` (bounded to [`SMS_SEEN_CAP`]) AND
/// tracks the highest valid SCTS timestamp (`YYYY-MM-DD hh:mm:ss`) observed so
/// bursts > [`SMS_SEEN_CAP`] cannot cause older inbox messages to replay once
/// their keys are evicted from `seen`.
///
/// Expects `items` as `(key, timestamp)` pairs in chronological (oldest-first) order.
pub fn sms_new_with_watermark(
    seen: &mut VecDeque<String>,
    initialized: &mut bool,
    watermark: &mut Option<String>,
    items: &[(String, String)],
) -> Vec<usize> {
    let mut seen_set: HashSet<String> = seen.iter().cloned().collect();
    let prev_watermark = watermark.clone();
    let mut new = Vec::new();
    for (i, (k, ts)) in items.iter().enumerate() {
        let valid_ts = crate::sms::is_valid_sms_timestamp(ts);
        let already_seen = seen_set.contains(k)
            || (valid_ts
                && prev_watermark
                    .as_deref()
                    .is_some_and(|wm| ts.as_str() < wm));
        if valid_ts
            && watermark
                .as_deref()
                .is_none_or(|wm| ts.as_str() > wm)
        {
            *watermark = Some(ts.clone());
        }
        if already_seen {
            continue;
        }
        if *initialized {
            new.push(i);
        }
        if seen.len() >= SMS_SEEN_CAP
            && let Some(evicted) = seen.pop_front()
        {
            seen_set.remove(&evicted);
        }
        seen.push_back(k.clone());
        seen_set.insert(k.clone());
    }
    *initialized = true;
    new
}

/// Schedule an SMS inbox poll on a detached background task so slow AT reads
/// (`AT+CMGL=4`) never stall the 1 Hz failover/usage loop.
pub async fn sms_forward_tick(state: &AppState) {
    if SMS_POLL_INFLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let st = state.clone();
    tokio::spawn(async move {
        struct InflightGuard;
        impl Drop for InflightGuard {
            fn drop(&mut self) {
                SMS_POLL_INFLIGHT.store(false, Ordering::Release);
            }
        }
        let _guard = InflightGuard;
        sms_forward_poll_once(&st).await;
    });
}

/// Perform one SMS inbox poll over SMD and emit `EventKind::SmsReceived` for
/// newly arrived messages (oldest-first for watermark stability, capped per tick).
pub async fn sms_forward_poll_once(state: &AppState) {
    // The same list the inbox shows, messages on the SIM included. It is sorted newest-first;
    // iterate oldest-first so oldest keys evict first if the ring ever fills, and the watermark
    // advances monotonically.
    let Some(mut msgs) = crate::qmi::wms::poll_inbox(state).await else {
        return;
    };
    msgs.reverse();
    let items: Vec<(String, String)> = msgs
        .iter()
        .map(|m| (sms_key(&m.sender, &m.timestamp, &m.text), m.timestamp.clone()))
        .collect();
    let new = {
        let mut p = lock(&obs().persisted);
        let mut wm = lock(&SMS_WATERMARK);
        // Older versions did not look at the SIM: what is there already is not new.
        let mut init = p.sms_seen_initialized && p.sms_seen_sim;
        p.sms_seen_sim = true;
        let n = sms_new_with_watermark(&mut p.sms_seen, &mut init, &mut wm, &items);
        p.sms_seen_initialized = init;
        n
    };
    // Emit at most MAX_SMS_EMIT_PER_TICK newest messages per poll tick so a
    // massive SMS burst cannot saturate the notifier queue.
    let start = new.len().saturating_sub(MAX_SMS_EMIT_PER_TICK);
    for i in &new[start..] {
        let m = &msgs[*i];
        let text: String = m.text.chars().take(480).collect();
        emit(
            EventKind::SmsReceived,
            Severity::Info,
            format!("SMS from {}", m.sender.chars().take(32).collect::<String>()),
            serde_json::json!({ "from": m.sender, "time": m.timestamp, "text": text }),
        );
    }
}

/// Reset the "first poll learns the inbox" state when forwarding is turned on.
pub fn sms_forward_enabled_changed(enabled: bool) {
    if enabled {
        lock(&obs().persisted).sms_seen_initialized = false;
        *lock(&SMS_WATERMARK) = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::config::QuietHours;

    fn cfg() -> NotifyConfig {
        NotifyConfig { enabled: true, dedupe_secs: 600, rate_per_hour: 3, ..Default::default() }
    }

    #[test]
    fn the_sample_mail_file_is_no_account() {
        assert!(is_sample("account default\nhost mail.oursite.example\nport 465\n"));
        assert!(!is_sample("account default\nhost smtp.gmail.com\nport 587\n"));
    }

    #[test]
    fn a_mail_account_can_sign_in_with_another_name() {
        let own = build_msmtprc_custom("smtp.example.net", 587, "gw@example.net", "apikey", "pw").unwrap();
        assert!(own.contains("from gw@example.net\nuser apikey\n"), "{own}");
        let same = build_msmtprc_custom("smtp.example.net", 587, "gw@example.net", " ", "pw").unwrap();
        assert!(same.contains("user gw@example.net\n"), "{same}");
        assert!(build_msmtprc_custom("smtp.example.net", 587, "gw@example.net", "a\npasswordeval x", "pw").is_err());
    }

    #[test]
    fn undelivered_alerts_are_kept_for_a_day_and_never_pile_up() {
        let notice = |id| Notice { id, ts: 0, kind: "x".into(), severity: Severity::Info, title: String::new(), detail: serde_json::Value::Null };
        let mut u = Undelivered::default();
        for id in 0..(Undelivered::MAX as u64 + 5) {
            u.add("ntfy", notice(id), 100 + id);
        }
        assert_eq!(u.0.len(), Undelivered::MAX);
        assert_eq!(u.0.front().unwrap().1.id, 5, "the oldest give way");
        u.drop_old(110 + Undelivered::MAX_AGE_SECS);
        assert_eq!(u.0.front().unwrap().1.id, 11);
        u.drop_old(1000 + Undelivered::MAX_AGE_SECS);
        assert!(u.0.is_empty());
    }

    #[test]
    fn every_attempt_of_one_event_carries_the_same_id() {
        let n = notice();
        let id = delivery_id(&n, "mgw");
        assert_eq!(id, delivery_id(&n, "mgw"));
        assert_ne!(id, delivery_id(&Notice { id: n.id + 1, ..n.clone() }, "mgw"));
        assert_ne!(id, delivery_id(&n, "other"));
        let h = with_idempotency_key(vec![], &n, "mgw");
        assert_eq!(h, vec![("Idempotency-Key".to_string(), id.clone())]);
        for (k, v) in &h {
            super::super::config::validate_header_name(k).unwrap();
            super::super::config::validate_header_value(v).unwrap();
        }
        let own = vec![("idempotency-key".to_string(), "mine".to_string())];
        assert_eq!(with_idempotency_key(own.clone(), &n, "mgw"), own);
        assert_eq!(message_id_header(&n, "mgw"), format!("Message-ID: <{id}@cellcore.invalid>\n"));
    }

    #[test]
    fn gate_type_enable_and_defaults() {
        let mut g = Gate::default();
        let mut c = cfg();
        assert_eq!(g.decide(&c, EventKind::Handover, Severity::Info, "h", 0, 600), Err(Suppress::TypeOff), "handover is off by default");
        c.kinds.insert("handover".into(), true);
        assert_eq!(g.decide(&c, EventKind::Handover, Severity::Info, "h", 0, 600), Ok(()));
        c.kinds.insert("registration_lost".into(), false);
        assert_eq!(g.decide(&c, EventKind::RegistrationLost, Severity::Critical, "x", 0, 600), Err(Suppress::TypeOff));
        c.enabled = false;
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "x", 0, 600), Err(Suppress::Disabled));
    }

    #[test]
    fn gate_dedupes_within_window() {
        let mut g = Gate::default();
        let c = cfg();
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "A", 100, 0), Ok(()));
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "A", 699, 0), Err(Suppress::Dedupe));
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "B", 699, 0), Ok(()), "different title");
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "A", 700, 0), Ok(()), "window passed");
    }

    #[test]
    fn gate_rate_limits_per_rolling_hour() {
        let mut g = Gate::default();
        let c = cfg();
        for (i, t) in [0u64, 10, 20].iter().enumerate() {
            assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, &format!("e{i}"), *t, 0), Ok(()));
        }
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "e3", 30, 0), Err(Suppress::Rate));
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "e3", 3599, 0), Err(Suppress::Rate));
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "e3", 3600, 0), Ok(()), "first slot freed");
        // a rate-limited event does not consume the dedupe key
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "e4", 3601, 0), Err(Suppress::Rate));
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "e4", 3610, 0), Ok(()));
    }

    #[test]
    fn gate_quiet_hours_wrap_midnight_and_let_critical_through() {
        let mut g = Gate::default();
        let mut c = cfg();
        c.rate_per_hour = 100;
        c.dedupe_secs = 0;
        c.quiet = QuietHours { enabled: true, start: "22:00".into(), end: "07:00".into(), allow_critical: true };
        let at = |h: u16, m: u16| h * 60 + m;
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "q", 0, at(23, 30)), Err(Suppress::Quiet));
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "q", 0, at(6, 59)), Err(Suppress::Quiet));
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "q", 0, at(7, 0)), Ok(()));
        assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, "q", 0, at(21, 59)), Ok(()));
        assert_eq!(g.decide(&c, EventKind::RegistrationLost, Severity::Critical, "q", 0, at(2, 0)), Ok(()));
        c.quiet.allow_critical = false;
        assert_eq!(g.decide(&c, EventKind::RegistrationLost, Severity::Critical, "q", 0, at(2, 0)), Err(Suppress::Quiet));
        assert!(!in_window(100, 100, 100), "empty window");
        assert!(in_window(600, 540, 1020));
    }

    #[test]
    fn dedupe_map_is_bounded() {
        let mut g = Gate::default();
        let mut c = cfg();
        c.rate_per_hour = u32::MAX;
        for i in 0..(DEDUPE_MAP_CAP as u64 * 3) {
            let _ = g.decide(&c, EventKind::FailoverStart, Severity::Warning, &format!("t{i}"), i, 0);
        }
        assert!(g.device.last_sent.len() <= DEDUPE_MAP_CAP);
    }

    fn notice() -> Notice {
        Notice {
            id: 7,
            ts: 1_772_953_200,
            kind: "failover_start".into(),
            severity: Severity::Warning,
            title: "Carrying \"failover\" traffic → now".into(),
            detail: serde_json::json!({ "source": "hint" }),
        }
    }

    #[test]
    fn curl_config_cannot_be_escaped() {
        let body = webhook_body(&notice(), WebhookFormat::Json, "mgw", "4.1.1");
        let cfg = curl_config("https://h/x", &[("X-Token".into(), "abc".into())], &body, Some("h:443:93.184.216.34"));
        // every line is a known directive; the JSON body stays on one quoted line
        for line in cfg.lines() {
            let ok = ["silent", "show-error", "fail"].contains(&line)
                || ["proto = ", "max-time = ", "connect-timeout = ", "request = ", "url = ", "resolve = ", "header = ", "data-raw = "].iter().any(|p| line.starts_with(p));
            assert!(ok, "unexpected line {line:?}");
        }
        assert_eq!(cfg.lines().filter(|l| l.starts_with("data-raw")).count(), 1);
        assert!(cfg.contains("resolve = \"h:443:93.184.216.34\"\n"), "{cfg}");
        assert!(!curl_config("https://192.0.2.1/x", &[], "{}", None).contains("resolve"));
        assert!(cfg.contains(r#"\"title\":\"Carrying \\\"failover\\\" traffic → now\""#), "{cfg}");
        let evil = curl_quote("a\"\nurl = \"file:///etc/shadow");
        assert!(!evil.contains('\n'));
        assert_eq!(evil.matches('"').count() - evil.matches("\\\"").count(), 2, "only the outer quotes are live");
    }

    #[test]
    fn alertmanager_payload_shape() {
        let v: serde_json::Value = serde_json::from_str(&webhook_body(&notice(), WebhookFormat::Alertmanager, "mgw", "4.1.1")).unwrap();
        let a = &v[0];
        assert_eq!(a["labels"]["alertname"], "CellCore_failover_start");
        assert_eq!(a["labels"]["severity"], "warning");
        assert_eq!(a["labels"]["instance"], "mgw");
        assert_eq!(a["startsAt"], "2026-03-08T07:00:00Z");
        assert_eq!(a["endsAt"], "2026-03-08T07:15:00Z");
        assert_eq!(a["annotations"]["description"], "source: hint");
        let j: serde_json::Value = serde_json::from_str(&webhook_body(&notice(), WebhookFormat::Json, "mgw", "4.1.1")).unwrap();
        assert_eq!(j["event"]["type"], "failover_start");
        assert_eq!(j["event"]["id"], 7);
    }

    #[test]
    fn ntfy_url_and_body() {
        assert_eq!(ntfy_target("https://ntfy.sh/my-topic").unwrap(), ("https://ntfy.sh/".into(), "my-topic".into()));
        assert_eq!(ntfy_target("HTTPS://ntfy.sh/my-topic").unwrap(), ("https://ntfy.sh/".into(), "my-topic".into()));
        assert_eq!(ntfy_target("https://n.example.com/sub/alerts_1/").unwrap(), ("https://n.example.com/sub/".into(), "alerts_1".into()));
        assert!(ntfy_target("https://ntfy.sh").is_err());
        assert!(ntfy_target("https://ntfy.sh/a.b").is_err());
        assert!(ntfy_target("http://ntfy.sh/my-topic").is_err());
        assert!(ntfy_target("https:///my-topic").is_err());
        assert!(ntfy_target("https://ntfy.sh//my-topic").is_err());
        let b: serde_json::Value = serde_json::from_str(&ntfy_body(&notice(), "t")).unwrap();
        assert_eq!(b["priority"], 4);
        assert_eq!(b["topic"], "t");
        assert_eq!(b["tags"][0], "failover_start");
    }

    #[test]
    fn email_headers_cannot_be_injected() {
        let mut n = notice();
        n.title = "evil\r\nBcc: victim@example.com".into();
        let m = email_message("me@example.com", &n, "mgw");
        let (headers, _) = m.split_once("\n\n").unwrap();
        assert!(!headers.lines().any(|l| l.starts_with("Bcc")), "{headers}");
        assert_eq!(headers.lines().count(), 5);
        let enc = mail_header_value("[CellCore] Band n41 → n71");
        assert!(enc.starts_with("=?UTF-8?B?") && enc.is_ascii());
        assert_eq!(b64(b"Man"), "TWFu");
        assert_eq!(b64(b"Ma"), "TWE=");
        assert_eq!(b64(b"M"), "TQ==");
    }

    #[test]
    fn sms_first_poll_learns_then_reports_new() {
        let mut seen = VecDeque::new();
        let mut init = false;
        let k = |s: &str| sms_key("+1555", "26/11/18", s);
        assert!(sms_new(&mut seen, &mut init, &[k("old1"), k("old2")]).is_empty());
        assert_eq!(sms_new(&mut seen, &mut init, &[k("old1"), k("new"), k("old2")]), vec![1]);
        assert!(sms_new(&mut seen, &mut init, &[k("new")]).is_empty());
        assert_ne!(k("a"), sms_key("+1555", "26/11/18", "b"));
        for i in 0..(SMS_SEEN_CAP * 2) {
            sms_new(&mut seen, &mut init, &[k(&i.to_string())]);
        }
        assert!(seen.len() <= SMS_SEEN_CAP);
    }

    #[test]
    fn sms_flood_rate_limit_is_isolated_from_failover_and_critical_alerts() {
        let mut g = Gate::default();
        let c = cfg(); // rate_per_hour = 3
        // Exhaust the SMS rate-limit bucket with 3 SMS messages.
        for i in 0..3 {
            assert_eq!(
                g.decide(&c, EventKind::SmsReceived, Severity::Info, &format!("SMS {i}"), i * 10, 600),
                Ok(())
            );
        }
        // 4th SMS is rate-limited.
        assert_eq!(
            g.decide(&c, EventKind::SmsReceived, Severity::Info, "SMS 3", 30, 600),
            Err(Suppress::Rate)
        );
        // Critical failover and registration alerts STILL pass unimpeded!
        assert_eq!(
            g.decide(&c, EventKind::FailoverStart, Severity::Warning, "failover", 31, 600),
            Ok(())
        );
        assert_eq!(
            g.decide(&c, EventKind::RegistrationLost, Severity::Critical, "reg lost", 32, 600),
            Ok(())
        );
        assert_eq!(
            g.decide(&c, EventKind::FailoverEnd, Severity::Info, "failover end", 33, 600),
            Ok(())
        );
    }

    /// Lockouts cost an unauthenticated LAN client six requests each. However
    /// many addresses it uses, they collapse into one notification per dedupe
    /// window and never touch the budget the device's own alerts use.
    #[test]
    fn login_lockouts_cannot_starve_device_alerts() {
        let mut g = Gate::default();
        let c = cfg(); // rate_per_hour = 3, dedupe 900 s
        let title = crate::handlers::LOGIN_THROTTLED_PEER_TITLE;
        let mut sent = 0;
        for i in 0..20u64 {
            // 20 lockouts from 20 addresses inside ten minutes
            if g.decide(&c, EventKind::LoginThrottled, Severity::Warning, title, i * 30, 600).is_ok() {
                sent += 1;
            }
        }
        assert_eq!(sent, 1, "one notification for the whole burst");
        for (kind, sev, what) in [
            (EventKind::FailoverStart, Severity::Warning, "failover"),
            (EventKind::RegistrationLost, Severity::Critical, "reg lost"),
            (EventKind::ModemSsr, Severity::Critical, "ssr"),
        ] {
            assert_eq!(g.decide(&c, kind, sev, what, 601, 600), Ok(()), "{what}");
        }

        // Even with dedupe off and a different title each time, the lockouts
        // only ever spend their own hourly budget.
        let mut g = Gate::default();
        let mut c = cfg();
        c.dedupe_secs = 0;
        let sent = (0..20u64)
            .filter(|i| g.decide(&c, EventKind::LoginThrottled, Severity::Warning, &format!("lockout {i}"), i * 30, 600).is_ok())
            .count();
        assert_eq!(sent, c.rate_per_hour as usize);
        for i in 0..c.rate_per_hour as u64 {
            assert_eq!(g.decide(&c, EventKind::FailoverStart, Severity::Warning, &format!("failover {i}"), 700 + i, 600), Ok(()));
        }
    }

    #[test]
    fn sms_watermark_prevents_replaying_old_messages_after_burst_exceeds_seen_cap() {
        let mut seen = VecDeque::new();
        let mut init = false;
        let mut wm = None;
        let make = |n: usize| {
            let secs = n % 60;
            let mins = (n / 60) % 60;
            let hrs = (n / 3600) % 24;
            let ts = format!("2026-11-23 {hrs:02}:{mins:02}:{secs:02}");
            let key = sms_key("+15550001", &ts, &format!("msg-{n}"));
            (key, ts)
        };
        let old = make(1);
        // Initial poll learns old message.
        assert!(sms_new_with_watermark(&mut seen, &mut init, &mut wm, std::slice::from_ref(&old)).is_empty());
        // Flood SMS_SEEN_CAP + 50 newer messages to completely evict `old` from `seen`.
        let burst: Vec<(String, String)> = (2..=(SMS_SEEN_CAP + 51)).map(make).collect();
        let reported = sms_new_with_watermark(&mut seen, &mut init, &mut wm, &burst);
        assert_eq!(reported.len(), burst.len());
        assert!(!seen.contains(&old.0), "old key should have been evicted from seen ring");
        // Next poll still sees `old` in the inbox alongside one brand-new message:
        // `old` must NOT replay because its timestamp is below the watermark!
        let newest = make(SMS_SEEN_CAP + 52);
        let next_poll = vec![old.clone(), newest.clone()];
        let replayed = sms_new_with_watermark(&mut seen, &mut init, &mut wm, &next_poll);
        assert_eq!(replayed, vec![1], "only the genuinely new message should be reported");
    }

    #[test]
    fn the_vetted_addresses_are_the_ones_curl_connects_to() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let v6 = IpAddr::V6("2606:2800:220:1::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(resolve_pin("hooks.example.com", 443, &[v4]), "hooks.example.com:443:93.184.216.34");
        assert_eq!(resolve_pin("hooks.example.com", 8443, &[v4, v6]), "hooks.example.com:8443:93.184.216.34,[2606:2800:220:1::1]");
    }

    #[test]
    fn the_pin_key_is_the_host_exactly_as_curl_sees_it() {
        // Case and a trailing dot are removed from the URL itself, so the
        // host curl looks up in its resolve table is the pinned one.
        for (given, url, host, port) in [
            ("https://Hooks.Example.COM/a?b=C", "https://hooks.example.com/a?b=C", "hooks.example.com", 443),
            ("https://hooks.example.com./x", "https://hooks.example.com/x", "hooks.example.com", 443),
            ("http://HOOKS.example.com.:8080/x", "http://hooks.example.com:8080/x", "hooks.example.com", 8080),
            ("https://hooks.example.com..", "https://hooks.example.com", "hooks.example.com", 443),
            ("https://[2606:2800:220:1::1]:8443/x", "https://[2606:2800:220:1::1]:8443/x", "2606:2800:220:1::1", 8443),
            ("http://93.184.216.34/x", "http://93.184.216.34/x", "93.184.216.34", 80),
        ] {
            let (u, h, p) = canonical_webhook_url(given).unwrap();
            assert_eq!((u.as_str(), h.as_str(), p), (url, host, port), "{given}");
            let pin = resolve_pin(&h, p, &["93.184.216.34".parse().unwrap()]);
            assert!(pin.starts_with(&format!("{host}:{port}:")), "{pin}");
            // the URL handed to curl names exactly the pinned host
            let authority = u.split_once("://").unwrap().1.split(['/', '?']).next().unwrap().to_string();
            let written = authority.trim_start_matches('[').split(']').next().unwrap().split(':').next().unwrap().to_string();
            if !host.contains(':') {
                assert_eq!(written, host, "{given}");
            }
        }
        assert!(canonical_webhook_url("https://./x").is_err());
    }

    #[tokio::test]
    async fn webhook_names_are_vetted_and_fail_closed() {
        // an IP literal needs no lookup and no pin
        assert_eq!(vet_and_pin("https://93.184.216.34/hook").await, Ok(("https://93.184.216.34/hook".to_string(), None)));
        // spelled with capitals and a trailing dot it is still loopback
        let e = vet_and_pin("https://LocalHost./hook").await.unwrap_err();
        assert!(e.contains("blocked address"), "{e}");
        let e = vet_and_pin("http://127.0.0.1./hook").await.unwrap_err();
        assert!(e.contains("blocked address"), "{e}");
        // a name that resolves to loopback is refused, not handed to curl
        let e = vet_and_pin("https://localhost/hook").await.unwrap_err();
        assert!(e.contains("blocked address"), "{e}");
        // a name that does not resolve is refused as well (RFC 6761 .invalid)
        let e = vet_and_pin("https://no-such-host.invalid/hook").await.unwrap_err();
        assert!(e.contains("did not resolve"), "{e}");
    }

    #[test]
    fn resolved_webhook_ip_ssrf_check_blocks_loopback_and_metadata() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        assert!(check_resolved_webhook_ips(&[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]).is_err());
        assert!(check_resolved_webhook_ips(&[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]).is_err());
        assert!(check_resolved_webhook_ips(&[IpAddr::V6(Ipv6Addr::LOCALHOST)]).is_err());
        assert!(check_resolved_webhook_ips(&[IpAddr::V4(Ipv4Addr::new(192, 168, 120, 10))]).is_ok());
        assert!(check_resolved_webhook_ips(&[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]).is_ok());
    }

    #[tokio::test]
    async fn sms_forward_tick_returns_immediately_without_blocking_on_slow_smd() {
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixStream;
        let (a, _b) = UnixStream::pair().unwrap();
        let fd_slot = std::sync::Mutex::new(Some(a.into_raw_fd()));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_slot.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));
        let dir = std::env::temp_dir().join(format!("qm-sms-nonblock-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let auth = crate::auth::AuthStore::new(dir.join("sessions"));
        let app = AppState::for_tests_with_smd(dir.clone(), auth, smd);

        // Even though the peer never answers AT+CMGF=0/AT+CMGL=4, sms_forward_tick spawns
        // asynchronously and returns well under 100 ms so the 1 Hz failover loop never stalls.
        let t0 = std::time::Instant::now();
        sms_forward_tick(&app).await;
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(100),
            "sms_forward_tick blocked caller for {:?}",
            t0.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
