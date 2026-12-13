use std::{sync::Arc, time::Duration};

use axum::{
    Json,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;

/// `/api/v1/auth/login` only carries a password.
pub const LOGIN_MAX_BODY: usize = 4 * 1024;
pub(super) const BODY_DEADLINE: Duration = Duration::from_secs(15);
pub(super) const BODY_DEADLINE_LARGE: Duration = Duration::from_secs(300);

/// Extract the CellCore session token from the `qm_session` cookie.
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

/// Verify that `Origin` (else `Referer`) matches `Host` or HTTP/2 `:authority`.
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

/// Refuse `/api/v1/auth/status` requests carrying a legacy `/cgi-bin/luci` or
/// `/luci-static/` Referer.
pub(super) async fn auth_status_origin_guard(req: Request, next: Next) -> Response {
    if let Some(referer) = req.headers().get(header::REFERER).and_then(|v| v.to_str().ok()) {
        let lower = referer.to_ascii_lowercase();
        if lower.contains("/cgi-bin/luci") || lower.contains("/luci-static/") {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "status": "error",
                    "error": "Legacy LuCI origin may not access CellCore auth status"
                })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

/// Deterministic `410 Gone` handler for retired legacy `/cgi-bin/luci*`,
/// `/luci-static/*`, and `/ubus*` web paths so they never fall through to the SPA shell.
pub(super) async fn retired_luci_handler() -> Response {
    (
        StatusCode::GONE,
        Json(serde_json::json!({
            "status": "error",
            "error": "Legacy LuCI / ubus web interface has been permanently removed."
        })),
    )
        .into_response()
}

/// Wrap a request body so that reading it fails once `deadline` passes.
#[cfg(test)]
pub fn body_with_deadline(body: Body, deadline: tokio::time::Instant) -> Body {
    body_with_deadline_cell(body, BodyDeadline::new(deadline))
}

/// The body deadline of one request. Starts at the generic deadline and can only
/// be extended by a route layer mounted inside authentication.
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

/// Body deadline for an upload of `bytes`: generic deadline plus transfer time,
/// capped at [`BODY_DEADLINE_LARGE`].
#[allow(dead_code)]
pub fn upload_body_deadline(bytes: u64) -> Duration {
    let transfer = Duration::from_secs(bytes.div_ceil(UPLOAD_MIN_RATE_BYTES_PER_SEC));
    (BODY_DEADLINE + transfer).min(BODY_DEADLINE_LARGE)
}

/// Route layer for authenticated upload routes: extends this request's body
/// deadline to fit its declared size, up to `max` bytes.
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

/// Every request body must arrive within a deadline (slow-body DoS).
pub(super) async fn body_deadline_middleware(mut req: Request, next: Next) -> Response {
    let has_body = matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH | Method::DELETE);
    if !has_body {
        return next.run(req).await;
    }
    let deadline = BodyDeadline::new(tokio::time::Instant::now() + BODY_DEADLINE);
    req.extensions_mut().insert(deadline.clone());
    let (parts, body) = req.into_parts();
    next.run(Request::from_parts(parts, body_with_deadline_cell(body, deadline))).await
}
