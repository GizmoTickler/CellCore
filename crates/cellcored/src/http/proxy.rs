use std::{sync::Arc, time::Duration};

use axum::{
    Json,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, Uri, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;

use super::{
    HttpCtx,
    static_cache::proxy_path_allowed,
};

/// Proxied /ubus JSON-RPC bodies are read up to this (after QM auth).
pub(super) const UBUS_MAX_BODY: usize = 64 * 1024;
/// LuCI posts above this (sysupgrade images) are streamed with a longer deadline.
pub(super) const LUCI_MAX_BUFFERED_BODY: usize = 64 * 1024;
pub(super) const LUCI_MAX_STREAMED_BODY: u64 = 64 * 1024 * 1024;
/// /api/v1/auth/login only carries a password.
pub const LOGIN_MAX_BODY: usize = 4 * 1024;
pub(super) const PROXY_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const BODY_DEADLINE: Duration = Duration::from_secs(15);
pub(super) const BODY_DEADLINE_LARGE: Duration = Duration::from_secs(300);
pub(super) const LUCI_UPSTREAM: &str = "127.0.0.1:8080";

#[cfg(test)]
pub(super) static LUCI_UPSTREAM_OVERRIDE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub(super) fn luci_upstream() -> &'static str {
    #[cfg(test)]
    {
        if let Some(u) = LUCI_UPSTREAM_OVERRIDE.get() {
            return u.as_str();
        }
        static SEAM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        SEAM.get_or_init(|| std::env::var("QM_LUCI_UPSTREAM").unwrap_or_else(|_| LUCI_UPSTREAM.to_string()))
    }
    #[cfg(not(test))]
    {
        LUCI_UPSTREAM
    }
}

/// The CellCore session cookie only. An Authorization header on a proxied
/// request belongs to LuCI/ubus, so it is ignored here.
pub(super) fn qm_cookie_token(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|h| h.split(';'))
        .find_map(|kv| {
            let v = kv.trim().strip_prefix("qm_session=")?.trim();
            crate::auth::is_valid_token_syntax(v).then(|| v.to_string())
        })
}

pub(super) fn authority_of(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    Some(rest.split(['/', '?', '#']).next().unwrap_or(rest))
}

/// CSRF for the proxy: LuCI's own requests cannot carry X-QM-CSRF, so
/// state-changing requests must come from this origin (Origin, else
/// Referer, must name the Host or HTTP/2 `:authority`). The QM cookie is
/// also SameSite=Strict.
pub fn same_origin_for(headers: &axum::http::HeaderMap, uri_authority: Option<&str>) -> bool {
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or(uri_authority)
    else {
        return false;
    };
    let src = headers
        .get(header::ORIGIN)
        .or_else(|| headers.get(header::REFERER))
        .and_then(|v| v.to_str().ok());
    src.and_then(authority_of).is_some_and(|a| a.eq_ignore_ascii_case(host))
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn same_origin_request(headers: &axum::http::HeaderMap) -> bool {
    same_origin_for(headers, None)
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static LUCI_PROXY_ENABLED_TEST_OVERRIDE: bool;
}

/// Same-origin LuCI reverse proxying is disabled by default to preserve strict
/// origin isolation between LuCI and the CellCore API/CSRF surface. Operators
/// who explicitly need legacy LuCI may opt in with `CELLCORE_ENABLE_LUCI_PROXY=1`.
pub fn luci_proxy_enabled() -> bool {
    #[cfg(test)]
    if let Ok(v) = LUCI_PROXY_ENABLED_TEST_OVERRIDE.try_with(|b| *b) {
        return v;
    }
    std::env::var("CELLCORE_ENABLE_LUCI_PROXY")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Keep proxied LuCI pages away from `/api/v1/auth/status` (it returns the
/// CSRF token). Only relevant with `CELLCORE_ENABLE_LUCI_PROXY=1`:
///
/// * a Referer under the LuCI paths is refused (always);
/// * while the proxy is enabled, a browser request (`Sec-Fetch-Site` present)
///   must be `same-origin` and must carry a Referer, so stripping the Referer
///   no longer slips through.
///
/// This narrows the gap; it cannot close it. A script running in a proxied
/// LuCI page shares the origin and can forge a same-origin Referer, so the
/// proxy stays off by default and enabling it means trusting LuCI's pages.
pub(super) async fn auth_status_origin_guard(req: Request, next: Next) -> Response {
    let refuse = || {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "status": "error",
                "error": "LuCI origin may not access CellCore auth status"
            })),
        )
            .into_response()
    };
    let referer = req.headers().get(header::REFERER).and_then(|v| v.to_str().ok());
    if let Some(referer) = referer {
        let lower = referer.to_ascii_lowercase();
        if lower.contains("/cgi-bin/luci") || lower.contains("/luci-static/") {
            return refuse();
        }
    }
    if luci_proxy_enabled()
        && let Some(site) = req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && (site != "same-origin" || referer.is_none())
    {
        return refuse();
    }
    next.run(req).await
}

pub(super) async fn proxy_auth_middleware(State(ctx): State<HttpCtx>, req: Request, next: Next) -> Response {
    if !luci_proxy_enabled() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "status": "error",
                "error": "Same-origin LuCI proxy is disabled by default for origin isolation. Set CELLCORE_ENABLE_LUCI_PROXY=1 to enable."
            })),
        )
            .into_response();
    }
    let authed = match qm_cookie_token(req.headers()) {
        Some(tok) => ctx.app.auth.validate_token(&tok, true).await.is_some(),
        None => false,
    };
    if !authed {
        if req.method() == Method::GET && req.uri().path().starts_with("/cgi-bin/luci") {
            return (StatusCode::FOUND, [(header::LOCATION, HeaderValue::from_static("/#/login"))]).into_response();
        }
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "status": "error", "error": "CellCore login required" })),
        )
            .into_response();
    }
    let state_changing = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let uri_auth = req.uri().authority().map(|a| a.as_str().to_string());
    if state_changing && !same_origin_for(req.headers(), uri_auth.as_deref()) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "status": "error", "error": "Cross-origin request refused" })),
        )
            .into_response();
    }
    next.run(req).await
}

/// Re-serialise a /ubus JSON body so rpcd executes exactly the value we
/// parsed (duplicate keys collapsed, one canonical encoding). Strings with
/// NUL are refused: C consumers would truncate them.
pub fn canonical_ubus_body(body: &[u8]) -> Result<Vec<u8>, &'static str> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "Invalid JSON-RPC body")?;
    if !(v.is_object() || v.is_array()) {
        return Err("Invalid JSON-RPC body");
    }
    let out = serde_json::to_vec(&v).map_err(|_| "Invalid JSON-RPC body")?;
    if out.windows(6).any(|w| w == b"\\u0000") {
        return Err("NUL in JSON string");
    }
    Ok(out)
}

/// Wrap a request body so that reading it fails once `deadline` passes.
/// Nothing is buffered here; whoever reads the body (extractor, proxy) gets
/// an error instead of waiting on a slow client forever.
#[cfg(test)]
pub fn body_with_deadline(body: Body, deadline: tokio::time::Instant) -> Body {
    body_with_deadline_cell(body, BodyDeadline::new(deadline))
}

/// The body deadline of one request. It starts at the generic deadline and
/// can only be extended by a route layer that runs after authentication
/// (see [`upload_deadline_middleware`]).
#[derive(Clone)]
pub struct BodyDeadline {
    #[allow(dead_code)]
    started: tokio::time::Instant,
    at: Arc<std::sync::Mutex<tokio::time::Instant>>,
}

impl BodyDeadline {
    pub fn new(at: tokio::time::Instant) -> Self {
        Self { started: tokio::time::Instant::now(), at: Arc::new(std::sync::Mutex::new(at)) }
    }
    pub fn get(&self) -> tokio::time::Instant {
        *self.at.lock().unwrap_or_else(|p| p.into_inner())
    }
    /// Move the deadline to `started + total` if that is later (never shortens it).
    #[allow(dead_code)]
    pub fn extend_to(&self, total: Duration) {
        let want = self.started + total;
        let mut g = self.at.lock().unwrap_or_else(|p| p.into_inner());
        if want > *g {
            *g = want;
        }
    }
}

pub(super) fn body_with_deadline_cell(body: Body, deadline: BodyDeadline) -> Body {
    let stream = futures_util::stream::unfold(Some(body.into_data_stream()), move |state| {
        let deadline = deadline.clone();
        async move {
            let mut s = state?;
            // Re-read per chunk: an authenticated upload route may have extended it.
            match tokio::time::timeout_at(deadline.get(), s.next()).await {
                Ok(Some(item)) => Some((item.map_err(axum::BoxError::from), Some(s))),
                Ok(None) => None,
                Err(_) => Some((Err(axum::BoxError::from("request body deadline exceeded")), None)),
            }
        }
    });
    Body::from_stream(stream)
}

/// Slowest upload rate a large-upload route must tolerate (~1 Mbit/s).
#[allow(dead_code)]
pub const UPLOAD_MIN_RATE_BYTES_PER_SEC: u64 = 128 * 1024;

/// Body deadline for an upload of `bytes`: the generic deadline plus the time
/// the body takes at [`UPLOAD_MIN_RATE_BYTES_PER_SEC`], capped at the large-upload deadline.
#[allow(dead_code)]
pub fn upload_body_deadline(bytes: u64) -> Duration {
    let transfer = Duration::from_secs(bytes.div_ceil(UPLOAD_MIN_RATE_BYTES_PER_SEC));
    (BODY_DEADLINE + transfer).min(BODY_DEADLINE_LARGE)
}

/// Route layer for authenticated upload routes (admin backup inspect/restore):
/// extends this request's body deadline to fit its declared size, up to `max`
/// bytes. Mounted per route, inside the auth layer, so it never runs for an
/// unauthenticated request and no other route gets a longer deadline.
#[allow(dead_code)]
pub async fn upload_deadline_middleware(max: u64, req: Request, next: Next) -> Response {
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > max) {
        return (StatusCode::PAYLOAD_TOO_LARGE, "Request body too large").into_response();
    }
    if let Some(d) = req.extensions().get::<BodyDeadline>() {
        d.extend_to(upload_body_deadline(declared.unwrap_or(max)));
    }
    next.run(req).await
}

/// Every request body must arrive within a deadline (slow-body DoS). The
/// body is wrapped, not pre-buffered; size limits are enforced by whoever
/// reads it (small ones before authentication).
pub(super) async fn body_deadline_middleware(mut req: Request, next: Next) -> Response {
    let has_body = matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH | Method::DELETE);
    if !has_body {
        return next.run(req).await;
    }
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let large_upload = req.uri().path().starts_with("/cgi-bin/luci") && declared.is_some_and(|n| n as usize > LUCI_MAX_BUFFERED_BODY);
    if large_upload && declared.is_some_and(|n| n > LUCI_MAX_STREAMED_BODY) {
        return (StatusCode::PAYLOAD_TOO_LARGE, "Request body too large").into_response();
    }
    let deadline = BodyDeadline::new(tokio::time::Instant::now() + if large_upload { BODY_DEADLINE_LARGE } else { BODY_DEADLINE });
    req.extensions_mut().insert(deadline.clone());
    let (parts, body) = req.into_parts();
    // Only the body is bounded: handlers such as the AT console (180 s) or
    // the OTA feed check legitimately run longer than the body deadline.
    next.run(Request::from_parts(parts, body_with_deadline_cell(body, deadline))).await
}

pub(super) async fn luci_proxy_handler(State(ctx): State<HttpCtx>, mut req: Request) -> Response {
    let path = req.uri().path().to_string();
    if !proxy_path_allowed(&path) {
        return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::POST | Method::OPTIONS) {
        return (StatusCode::METHOD_NOT_ALLOWED, "Method not allowed").into_response();
    }
    let upstream = luci_upstream();
    let path_q = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/cgi-bin/luci".into());
    let target_uri: Uri = match format!("http://{upstream}{path_q}").parse() {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid URI").into_response(),
    };

    if req.method() == Method::POST && path.starts_with("/ubus") {
        let (mut parts, body) = req.into_parts();
        let bytes = match axum::body::to_bytes(body, UBUS_MAX_BODY).await {
            Ok(b) => b,
            Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "Request body too large or too slow").into_response(),
        };
        let canonical = match canonical_ubus_body(&bytes) {
            Ok(c) => c,
            Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
        };
        parts.headers.remove(header::TRANSFER_ENCODING);
        parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(canonical.len()));
        req = Request::from_parts(parts, Body::from(canonical));
    }

    // Our own credentials stay with us.
    let other_cookies: Vec<String> = req
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|h| h.split(';'))
        .map(str::trim)
        .filter(|kv| !kv.is_empty() && !kv.starts_with("qm_session="))
        .map(str::to_string)
        .collect();
    let headers = req.headers_mut();
    headers.remove(header::COOKIE);
    if !other_cookies.is_empty()
        && let Ok(v) = HeaderValue::from_str(&other_cookies.join("; "))
    {
        headers.insert(header::COOKIE, v);
    }
    headers.remove("x-qm-csrf");
    headers.insert(header::HOST, HeaderValue::from_static(LUCI_UPSTREAM));
    *req.version_mut() = axum::http::Version::HTTP_11;
    *req.uri_mut() = target_uri;

    match tokio::time::timeout(PROXY_UPSTREAM_TIMEOUT, ctx.proxy.request(req)).await {
        Ok(Ok(mut resp)) => {
            let prefix = format!("http://{upstream}");
            if let Some(loc) = resp.headers().get(header::LOCATION).and_then(|v| v.to_str().ok())
                && let Some(stripped) = loc.strip_prefix(prefix.as_str())
                && let Ok(hv) = HeaderValue::from_str(stripped)
            {
                resp.headers_mut().insert(header::LOCATION, hv);
            }
            resp.map(Body::new)
        }
        Ok(Err(e)) => (StatusCode::BAD_GATEWAY, format!("LuCI upstream unavailable: {e}")).into_response(),
        Err(_) => (StatusCode::GATEWAY_TIMEOUT, "LuCI upstream timed out").into_response(),
    }
}

