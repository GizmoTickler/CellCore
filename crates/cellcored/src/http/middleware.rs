use std::net::SocketAddr;

use axum::{
    Json,
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use super::{
    HttpCtx,
    proxy::{luci_proxy_enabled, qm_cookie_token},
    static_cache::StaticHit,
};

/// `connect-src` for the app: this origin only. Besides `'self'` the exact
/// `wss://<host>` of the request is listed, because older WebKit builds do
/// not let `'self'` cover the WebSocket scheme. Never a scheme wildcard.
pub(super) fn app_csp(host: Option<&str>) -> HeaderValue {
    const HEAD: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://server.arcgisonline.com https://services.arcgisonline.com; font-src 'self' data:; connect-src 'self'";
    const TAIL: &str = "; object-src 'none'; base-uri 'self'; frame-ancestors 'self'";
    let host = host.filter(|h| {
        !h.is_empty()
            && h.len() <= 260
            && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    });
    match host.and_then(|h| HeaderValue::from_str(&format!("{HEAD} wss://{h}{TAIL}")).ok()) {
        Some(v) => v,
        None => HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://server.arcgisonline.com https://services.arcgisonline.com; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
        ),
    }
}

pub(super) async fn security_headers_middleware(State(ctx): State<HttpCtx>, req: Request, next: Next) -> Response {
    ctx.app
        .hb_http_ms
        .store(crate::state::mono_ms(), std::sync::atomic::Ordering::Release);
    let (is_luci, is_luci_static) = {
        let p = req.uri().path();
        (
            p.starts_with("/cgi-bin/luci") || p.starts_with("/luci-static/"),
            p.starts_with("/luci-static/"),
        )
    };
    let csp = if is_luci {
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        )
    } else {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| req.uri().authority().map(|a| a.as_str()));
        app_csp(host)
    };
    let hsts = ctx
        .app
        .https_redirect_cached
        .load(std::sync::atomic::Ordering::Acquire);
    let mut resp = next.run(req).await;
    let static_hit = resp.extensions().get::<StaticHit>().is_some();
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static(if is_luci { "DENY" } else { "SAMEORIGIN" }),
    );
    // With the opt-in LuCI proxy the auth-status guard needs to see where a
    // same-origin request came from, so same-origin requests carry a Referer.
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static(if is_luci || luci_proxy_enabled() { "same-origin" } else { "no-referrer" }),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), usb=(), payment=()"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(HeaderName::from_static("content-security-policy"), csp);
    if hsts {
        headers.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    // Only a real static hit chooses its own caching (immutable for hashed
    // assets, revalidate-by-ETag for the shell). Everything else, including
    // every error and every API response, is never stored.
    if !static_hit && !is_luci_static {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
    }
    resp
}

/// The session token from the `qm_session` cookie. The cookie is the only
/// place a session lives: `Authorization: Bearer` is for API tokens (`qmt_`)
/// alone, so a script can never hold or replay a session credential.
pub fn extract_session_token(headers: &axum::http::HeaderMap) -> Option<String> {
    qm_cookie_token(headers)
}

/// Who made an authenticated request; inserted into the request extensions
/// by `auth_middleware` (read by the audit layer and by handlers).
#[derive(Debug, Clone)]
pub struct AuthCtx {
    /// `None` = interactive session, `Some` = API token.
    pub token: Option<crate::tokens::TokenAuth>,
    pub peer: Option<std::net::IpAddr>,
}

impl AuthCtx {
    pub fn kind(&self) -> &'static str {
        if self.token.is_some() { "token" } else { "session" }
    }
}

/// The raw `Authorization: Bearer` value, if any.
pub(super) fn bearer_value(headers: &axum::http::HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    Some(v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")).unwrap_or(v).trim())
}

pub(super) fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "status": "error", "error": msg }))).into_response()
}

pub(super) fn peer_ip(req: &Request) -> Option<std::net::IpAddr> {
    req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
}

pub(super) fn is_mutating(m: &Method) -> bool {
    matches!(*m, Method::POST | Method::PUT | Method::DELETE | Method::PATCH)
}

pub(super) async fn auth_middleware(State(ctx): State<HttpCtx>, mut req: Request, next: Next) -> Response {
    let peer = peer_ip(&req);

    // API token: `Authorization: Bearer qmt_...`. Decided by the prefix alone,
    // so a token never falls back to (or is mistaken for) a session.
    if let Some(b) = bearer_value(req.headers())
        && b.starts_with(crate::tokens::TOKEN_PREFIX)
    {
        let ip = peer.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let route = req
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| req.uri().path().to_string());
        let auth = match ctx.app.tokens.authenticate(b, ip) {
            Ok(a) => a,
            Err(crate::tokens::TokenError::RateLimited) => {
                return json_err(StatusCode::TOO_MANY_REQUESTS, "Too many failed token attempts. Retry in 60s.");
            }
            Err(e) => {
                // Aggregated per peer, outside the entry ring: unauthenticated
                // traffic cannot flush real audit records.
                ctx.app.audit.auth_failure(&ip.to_string(), &route);
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    if e == crate::tokens::TokenError::Expired { "API token expired" } else { "Invalid API token" },
                );
            }
        };
        // Typed confirmations and the failover guard's force:true apply to
        // tokens exactly as to a browser (they are payload fields).
        if let Err(why) = crate::tokens::token_may_access(auth.kind, req.method(), &route, req.uri().query()) {
            return json_err(StatusCode::FORBIDDEN, why);
        }
        if crate::totp::is_step_up_required_path(req.method(), &route, None)
            && crate::totp::verify_step_up(req.headers(), None).is_err()
        {
            return json_err(StatusCode::FORBIDDEN, "totp_required");
        }
        // Not cookie-borne, so no CSRF header is required.
        req.extensions_mut().insert(AuthCtx { token: Some(auth), peer });
        return next.run(req).await;
    }

    let Some(token) = extract_session_token(req.headers()) else {
        return json_err(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    let Some(session) = ctx.app.auth.validate_token(&token, true).await else {
        return json_err(StatusCode::UNAUTHORIZED, "Session expired");
    };

    // A session is always cookie-borne, so every state-changing request
    // must prove it comes from our own page.
    if is_mutating(req.method()) {
        let csrf = req
            .headers()
            .get("x-qm-csrf")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !crate::auth::constant_time_eq(csrf, &session.csrf_token) {
            return json_err(StatusCode::FORBIDDEN, "CSRF check failed");
        }
    }

    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    if crate::totp::is_step_up_required_path(req.method(), &route, None)
        && crate::totp::verify_step_up(req.headers(), Some(&token)).is_err()
    {
        return json_err(StatusCode::FORBIDDEN, "totp_required");
    }

    req.extensions_mut().insert(AuthCtx { token: None, peer });
    next.run(req).await
}

/// Records every mutating request on the protected router (inside auth, so
/// the caller is known). The JSON body is read (bounded), summarised with
/// redaction and handed on unchanged.
pub(super) async fn audit_middleware(State(ctx): State<HttpCtx>, req: Request, next: Next) -> Response {
    if !is_mutating(req.method()) {
        // Token reads are audited as per-token counters (a monitoring token
        // polling every few seconds must not flood the entry ring).
        let tok = req.extensions().get::<AuthCtx>().and_then(|a| a.token.as_ref().map(|t| (t.name.clone(), a.peer)));
        let route = req.extensions().get::<axum::extract::MatchedPath>().map(|m| m.as_str().to_string());
        let resp = next.run(req).await;
        if let (Some((name, peer)), Some(route)) = (tok, route) {
            let peer = peer.map(|i| i.to_string()).unwrap_or_else(|| "-".into());
            ctx.app.audit.token_read(&name, &route, &peer, resp.status().as_u16());
        }
        return resp;
    }
    let method = req.method().as_str().to_string();
    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| "<unmatched>".into());
    let who = req.extensions().get::<AuthCtx>().cloned();
    let peer = who
        .as_ref()
        .and_then(|a| a.peer)
        .or_else(|| peer_ip(&req))
        .map(|i| i.to_string())
        .unwrap_or_else(|| "-".into());
    let query = req.uri().query().map(crate::audit::summarize_query).unwrap_or_default();
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let capture = ct.as_deref().is_some_and(|c| c.to_ascii_lowercase().contains("json"))
        && declared.is_some_and(|n| n as usize <= crate::audit::MAX_CAPTURE);
    let (parts, body) = req.into_parts();
    let (body_summary, body) = if capture {
        match axum::body::to_bytes(body, crate::audit::MAX_CAPTURE).await {
            Ok(b) => (crate::audit::summarize_body(ct.as_deref(), Some(&b), declared), Body::from(b)),
            Err(_) => return json_err(StatusCode::BAD_REQUEST, "Request body unreadable or too slow"),
        }
    } else {
        (crate::audit::summarize_body(ct.as_deref(), None, declared), body)
    };
    let resp = next.run(Request::from_parts(parts, body)).await;
    let note = resp.extensions().get::<crate::audit::AuditNote>().map(|n| n.0.clone());
    let mut summary = [query, body_summary, note.unwrap_or_default()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if summary.is_empty() {
        summary.push('-');
    }
    ctx.app.audit.record(crate::audit::NewEntry {
        kind: "http",
        method: &method,
        route: &route,
        status: resp.status().as_u16(),
        peer: &peer,
        auth: who.as_ref().map(|a| a.kind()).unwrap_or("session"),
        token_name: who.as_ref().and_then(|a| a.token.as_ref()).map(|t| t.name.as_str()),
        summary,
    });
    resp
}

