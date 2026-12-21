//! Observability settings (`/etc/cellcore/observability.json`, 0600: it
//! holds sink credentials) and the validators for every user-supplied URL
//! and header. Secrets are write-only: [`ObsConfig::public_view`] never
//! returns them.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::events::EventKind;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct FailoverConfig {
    /// Infer "carrying traffic" from rmnet throughput when no fresh hint.
    pub throughput_detect: bool,
    /// Average rx+tx (bit/s) that counts as production traffic.
    pub baseline_bps: u64,
    /// The average must stay at or above the baseline this long to go active.
    pub sustain_secs: u64,
    /// ... and below half the baseline this long to go back to standby.
    pub release_secs: u64,
    /// A `r10-modem-ctl role` hint wins for this long after it was sent.
    pub hint_ttl_secs: u64,
    /// Light-traffic signal: an average rx+tx packet rate (packets/s) at or
    /// above this, together with at least `activity_min_bps`, also counts as
    /// carrying traffic (same sustain/release timers; released below half of
    /// both). 0 turns the packet signal off. See `obs::failover` for why 50.
    pub activity_pps: u64,
    /// Byte floor for the packet signal (bit/s), so a burst of tiny probe
    /// packets never counts on its own.
    pub activity_min_bps: u64,
}

impl Default for FailoverConfig {
    fn default() -> Self {
        Self {
            throughput_detect: true,
            baseline_bps: 2_000_000,
            sustain_secs: 20,
            release_secs: 300,
            hint_ttl_secs: 180,
            activity_pps: 50,
            activity_min_bps: 64_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct UsageAlertConfig {
    /// Raise events at 50/80/95/100 % of the quota.
    pub thresholds_enabled: bool,
    /// Bytes per local day while not in failover above which a "standby
    /// leak" is raised; 0 disables.
    pub standby_floor_bytes: u64,
}

impl Default for UsageAlertConfig {
    fn default() -> Self {
        Self {
            thresholds_enabled: true,
            standby_floor_bytes: 200 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct QuietHours {
    pub enabled: bool,
    pub start: String,
    pub end: String,
    /// Critical events still go out during quiet hours.
    pub allow_critical: bool,
}

impl Default for QuietHours {
    fn default() -> Self {
        Self {
            enabled: false,
            start: "22:00".into(),
            end: "07:00".into(),
            allow_critical: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct EmailSink {
    /// Uses `/etc/msmtprc` and the recipient set under Maintenance › Alerts.
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    #[default]
    Json,
    Alertmanager,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Header {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct WebhookSink {
    pub enabled: bool,
    pub url: String,
    pub format: WebhookFormat,
    /// Values are secrets (e.g. an Authorization header).
    pub headers: Vec<Header>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct NtfySink {
    pub enabled: bool,
    /// Full topic URL, e.g. https://ntfy.sh/my-topic
    pub url: String,
    /// Optional access token (secret).
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SmsForward {
    pub enabled: bool,
    pub interval_secs: u64,
}

impl Default for SmsForward {
    fn default() -> Self {
        Self { enabled: false, interval_secs: 300 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct NotifyConfig {
    pub enabled: bool,
    /// Per event type; a type missing here uses [`EventKind::notify_default`].
    pub kinds: BTreeMap<String, bool>,
    /// The same event (type + title) is sent at most once per window.
    pub dedupe_secs: u64,
    /// At most this many notifications per rolling hour.
    pub rate_per_hour: u32,
    pub quiet: QuietHours,
    pub email: EmailSink,
    pub webhook: WebhookSink,
    pub ntfy: NtfySink,
    pub sms_forward: SmsForward,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            kinds: BTreeMap::new(),
            dedupe_secs: 900,
            rate_per_hour: 12,
            quiet: QuietHours::default(),
            email: EmailSink::default(),
            webhook: WebhookSink::default(),
            ntfy: NtfySink::default(),
            sms_forward: SmsForward::default(),
        }
    }
}

impl NotifyConfig {
    pub fn kind_enabled(&self, kind: EventKind) -> bool {
        self.kinds.get(kind.as_str()).copied().unwrap_or_else(|| kind.notify_default())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ObsConfig {
    pub failover: FailoverConfig,
    pub usage: UsageAlertConfig,
    pub notify: NotifyConfig,
}

impl ObsConfig {
    /// What the API returns: secrets replaced by "is set" flags.
    pub fn public_view(&self) -> serde_json::Value {
        let n = &self.notify;
        let kinds: BTreeMap<&str, bool> = EventKind::ALL.iter().map(|k| (k.as_str(), n.kind_enabled(*k))).collect();
        serde_json::json!({
            "failover": self.failover,
            "usage": self.usage,
            "notify": {
                "enabled": n.enabled,
                "kinds": kinds,
                "dedupeSecs": n.dedupe_secs,
                "ratePerHour": n.rate_per_hour,
                "quiet": n.quiet,
                "email": n.email,
                "webhook": {
                    "enabled": n.webhook.enabled,
                    "url": n.webhook.url,
                    "format": n.webhook.format,
                    "headers": n.webhook.headers.iter().map(|h| serde_json::json!({
                        "name": h.name,
                        "valueSet": !h.value.is_empty(),
                    })).collect::<Vec<_>>(),
                },
                "ntfy": {
                    "enabled": n.ntfy.enabled,
                    "url": n.ntfy.url,
                    "tokenSet": !n.ntfy.token.is_empty(),
                },
                "smsForward": n.sms_forward,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

pub const MAX_URL_LEN: usize = 512;
pub const MAX_HEADERS: usize = 8;
pub const MAX_HEADER_VALUE_LEN: usize = 1024;
pub const MAX_TOKEN_LEN: usize = 512;

/// Headers the sink sets itself or that would change request framing.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "expect",
    "te",
    "upgrade",
    "proxy-authorization",
    "proxy-connection",
];

/// SSRF IP guard for webhook and ntfy sinks.
///
/// Blocks loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`),
/// link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), broadcast,
/// multicast, and IPv4-mapped IPv6 equivalents (`::ffff:127.0.0.1`, etc.).
/// RFC1918 LAN (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`) and IPv6 ULA
/// (`fc00::/7`) are intentionally permitted so on-LAN Alertmanager, ntfy, and
/// Home Assistant sinks work on this gateway.
pub fn is_blocked_webhook_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_blocked_webhook_v4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_webhook_v4(mapped);
            }
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_link_local
        }
    }
}

fn is_blocked_webhook_v4(v4: std::net::Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_loopback()
        || v4.is_unspecified()
        || oct[0] == 0
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
}

/// Hostnames that resolve to loopback or cloud instance metadata services.
pub fn is_blocked_webhook_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "ip6-localhost"
            | "ip6-loopback"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.com"
            | "instance-data"
    ) || h.ends_with(".localhost")
}

/// An http(s) URL with a plain host (DNS name or IP literal), optional port
/// and a conservative path/query character set. No userinfo, no fragment,
/// no whitespace, quotes, backslashes or control characters: the value ends
/// up in a curl config line and must not be able to escape its quotes.
/// Blocks loopback, unspecified, link-local, and cloud-metadata SSRF targets.
pub fn validate_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    if url.is_empty() {
        return Err("URL is required".into());
    }
    if url.len() > MAX_URL_LEN {
        return Err(format!("URL is longer than {MAX_URL_LEN} characters"));
    }
    let (scheme, rest) = url.split_once("://").ok_or("URL must start with http:// or https://")?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return Err("Only http:// and https:// URLs are allowed".into());
    }
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("URL has no host".into());
    }
    if authority.contains('@') {
        return Err("Credentials in the URL are not allowed; use a header or token".into());
    }
    let (host, port) = split_host_port(authority)?;
    if let Some(v6_str) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let v6 = v6_str
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "URL host is not a valid host name or IP address".to_string())?;
        if is_blocked_webhook_ip(std::net::IpAddr::V6(v6)) {
            return Err("URL host targets a blocked loopback, unspecified, or link-local address".into());
        }
    } else if let Some(v4) = crate::admin::validate::parse_ipv4(host) {
        if is_blocked_webhook_ip(std::net::IpAddr::V4(v4)) {
            return Err("URL host targets a blocked loopback, unspecified, or link-local address".into());
        }
    } else if crate::admin::validate::is_hostname(host) {
        if is_blocked_webhook_hostname(host) {
            return Err("URL host targets a blocked local or metadata hostname".into());
        }
    } else {
        return Err("URL host is not a valid host name or IP address".into());
    }
    if let Some(p) = port
        && !(!p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n)))
    {
        return Err("URL port must be 1-65535".into());
    }
    let path_ok = path.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b"-._~/%!$&'()*+,;=:@?".contains(&b)
    });
    if !path_ok {
        return Err("URL path contains characters that are not allowed".into());
    }
    Ok(format!("{}://{authority}{path}", scheme.to_ascii_lowercase()))
}

/// Extract `(host_without_brackets, port)` from an already-validated http(s) URL.
pub(crate) fn extract_url_host_port(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
    let authority = match rest.find(['/', '?']) {
        Some(i) => &rest[..i],
        None => rest,
    };
    let (host, port_opt) = split_host_port(authority).ok()?;
    let port = match port_opt {
        Some(p) => p.parse::<u16>().ok()?,
        None => default_port,
    };
    let bare_host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some((bare_host.to_string(), port))
}

/// Where a URL sends its data: lower-case `(scheme, host, port)` with the
/// scheme's default port filled in. `None` when `url` is not http(s).
pub fn url_origin(url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let (host, port) = split_host_port(rest.split(['/', '?', '#']).next()?).ok()?;
    let port = match port {
        Some(p) => p.parse().ok()?,
        None => default_port,
    };
    (!host.is_empty()).then(|| (scheme, host.to_ascii_lowercase(), port))
}

/// Whether data sent to `new` reaches another server than `old`. Unparsable
/// or missing on either side counts as another one.
pub fn origin_changed(old: &str, new: &str) -> bool {
    old != new && (url_origin(old).is_none() || url_origin(old) != url_origin(new))
}

fn split_host_port(authority: &str) -> Result<(&str, Option<&str>), String> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or("Unclosed IPv6 literal in URL")?;
        let host = &authority[..=end];
        let rest = &authority[end + 1..];
        return match rest.strip_prefix(':') {
            Some(p) => Ok((host, Some(p))),
            None if rest.is_empty() => Ok((host, None)),
            None => Err("Malformed URL authority".into()),
        };
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Ok((h, Some(p))),
        None => Ok((authority, None)),
    }
}

/// RFC 7230 token, limited to [A-Za-z0-9-] for sanity; reserved names refused.
pub fn validate_header_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 64 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') || n.starts_with('-') {
        return Err(format!("Invalid header name {n:?}"));
    }
    if RESERVED_HEADERS.contains(&n.to_ascii_lowercase().as_str()) {
        return Err(format!("Header {n} is set by CellCore and cannot be overridden"));
    }
    Ok(n.to_string())
}

/// Printable ASCII only: no CR/LF (header injection), quotes or backslashes
/// (curl config quoting).
pub fn validate_header_value(value: &str) -> Result<String, String> {
    if value.len() > MAX_HEADER_VALUE_LEN {
        return Err("Header value is too long".into());
    }
    if !value.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\') {
        return Err("Header values may only contain printable ASCII without quotes or backslashes".into());
    }
    Ok(value.trim().to_string())
}

pub fn validate_token(token: &str) -> Result<String, String> {
    let t = token.trim();
    if t.len() > MAX_TOKEN_LEN || !t.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\') {
        return Err("Token may only contain printable ASCII without spaces, quotes or backslashes".into());
    }
    Ok(t.to_string())
}

pub fn validate_hhmm(s: &str) -> Result<String, String> {
    crate::profiles::parse_hhmm(s)
        .map(|m| format!("{:02}:{:02}", m / 60, m % 60))
        .ok_or_else(|| format!("Invalid time {s:?}; use HH:MM"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_urls() {
        for (u, want) in [
            ("https://ntfy.sh/my-topic", "https://ntfy.sh/my-topic"),
            ("HTTPS://ntfy.sh/a_b", "https://ntfy.sh/a_b"),
            ("http://192.168.120.10:9093/api/v2/alerts", "http://192.168.120.10:9093/api/v2/alerts"),
            ("https://hooks.example.com/x?token=abc&b=1", "https://hooks.example.com/x?token=abc&b=1"),
            ("https://[fd00::1]:8443/hook", "https://[fd00::1]:8443/hook"),
            ("http://alertmanager.local", "http://alertmanager.local"),
            ("  https://ntfy.sh/t  ", "https://ntfy.sh/t"),
        ] {
            assert_eq!(validate_url(u).as_deref(), Ok(want), "{u}");
        }
    }

    #[test]
    fn rejects_dangerous_urls() {
        for u in [
            "",
            "ftp://x/y",
            "file:///etc/shadow",
            "gopher://h/",
            "https://",
            "https://user:pw@host/",
            "https://host/a b",
            "https://host/\"x",
            "https://host/a\\b",
            "https://host/a\nb",
            "https://host/a\r\nHost: evil",
            "https://host:0/",
            "https://host:70000/",
            "https://host:abc/",
            "https://-host/",
            "https://ho_st/",
            "https://[zz::1]/",
            "https://host/#frag",
            "https://host/`id`",
            "https://host/$(reboot)<",
            "//host/x",
            // SSRF targets: loopback, unspecified, link-local / cloud metadata, IPv4-mapped IPv6
            "http://127.0.0.1/hook",
            "https://127.0.0.53:8080/hook",
            "http://[::1]:8080/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://0.0.0.0/hook",
            "http://0.1.2.3/hook",
            "http://[::]/hook",
            "http://[::ffff:0.0.0.0]/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[fe80::1]/hook",
            "http://localhost/hook",
            "https://LOCALHOST:443/hook",
            "http://sub.localhost/hook",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata/hook",
            "http://instance-data/latest/",
            "http://255.255.255.255/hook",
            "http://224.0.0.1/hook",
            "http://[ff02::1]/hook",
        ] {
            assert!(validate_url(u).is_err(), "accepted {u:?}");
        }
        assert!(validate_url(&format!("https://h/{}", "a".repeat(600))).is_err());
    }

    #[test]
    fn header_validation() {
        assert_eq!(validate_header_name("Authorization").as_deref(), Ok("Authorization"));
        assert_eq!(validate_header_name("X-Api-Key").as_deref(), Ok("X-Api-Key"));
        for bad in ["", "Bad Name", "X:Y", "Host", "content-length", "Content-Type", "-x", "a\nb", &"x".repeat(65)] {
            assert!(validate_header_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_header_value("Bearer abc.def").is_ok());
        for bad in ["a\r\nX-Evil: 1", "quote\"", "back\\slash", "tab\tvalue", "é"] {
            assert!(validate_header_value(bad).is_err(), "{bad:?}");
        }
        assert!(validate_token("tk_abcDEF123").is_ok());
        assert!(validate_token("has space").is_err());
        assert!(validate_token("q\"").is_err());
    }

    #[test]
    fn public_view_never_contains_secrets() {
        let mut c = ObsConfig::default();
        c.notify.ntfy.token = "SECRET-TOKEN".into();
        c.notify.webhook.headers.push(Header { name: "Authorization".into(), value: "Bearer SECRET-H".into() });
        let text = c.public_view().to_string();
        assert!(!text.contains("SECRET"), "{text}");
        assert!(text.contains("\"tokenSet\":true"));
        assert!(text.contains("\"valueSet\":true"));
    }

    #[test]
    fn hhmm() {
        assert_eq!(validate_hhmm("7:05").as_deref(), Ok("07:05"));
        assert!(validate_hhmm("24:00").is_err());
    }
}
