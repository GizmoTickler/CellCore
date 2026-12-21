use std::net::{IpAddr, SocketAddr};

use axum::{
    Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::{
    auth::{
        MAX_PASSWORD_LEN, PasswordCheck, SESSION_MAX_AGE_SECS, ThrottleScope, VerifyError,
        check_shadow_password, now_secs, update_shadow_password,
    },
    http::{HttpCtx, extract_session_token},
};

use super::{SETTINGS_JSON_PATH, err_resp};

pub async fn get_auth_status(State(ctx): State<HttpCtx>, headers: HeaderMap) -> Response {
    let Some(tok) = extract_session_token(&headers) else {
        return Json(serde_json::json!({ "authenticated": false, "state": "invalid" })).into_response();
    };
    if let Some(sess) = ctx.app.auth.validate_token(&tok, false).await {
        Json(serde_json::json!({
            "authenticated": true,
            "state": "valid",
            "csrfToken": sess.csrf_token,
            "version": ctx.app.version,
            // Only told to a signed-in session: an unconfigured gateway is
            // not advertised to anyone who can reach the login page.
            "setupRequired": setup_required(),
            "safeMode": crate::safemode::active(),
        }))
        .into_response()
    } else {
        Json(serde_json::json!({ "authenticated": false, "state": "invalid" })).into_response()
    }
}

#[derive(Deserialize)]
pub struct LoginReq {
    password: String,
}

pub async fn post_login(
    State(ctx): State<HttpCtx>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<LoginReq>,
) -> Response {
    let ip: IpAddr = peer.ip();
    match check_root_password(&ctx, ip, &body.password, "/api/v1/auth/login", false).await {
        Ok(()) => {}
        Err(resp) => return resp,
    }

    match ctx.app.auth.create_session().await {
        Ok(sess) => {
            ctx.app.audit.record(crate::audit::NewEntry {
                kind: "session",
                method: "POST",
                route: "/api/v1/auth/login",
                status: 200,
                peer: &ip.to_string(),
                auth: "session",
                token_name: None,
                summary: "login".into(),
            });
            // The cookie is the only browser credential: HttpOnly keeps the
            // session token away from scripts, so it is not echoed in the body.
            let cookie = format!(
                "qm_session={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}; Secure",
                sess.token, SESSION_MAX_AGE_SECS
            );
            let mut resp = Json(serde_json::json!({
                "status": "success",
                "csrfToken": sess.csrf_token,
                "version": ctx.app.version,
            }))
            .into_response();
            if let Ok(hv) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(header::SET_COOKIE, hv);
            }
            resp
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(super) fn throttled_resp(retry_after_secs: u64) -> Response {
    let mut resp = err_resp(
        StatusCode::TOO_MANY_REQUESTS,
        format!("Too many attempts. Retry in {retry_after_secs}s."),
    );
    resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(retry_after_secs));
    resp
}

pub(crate) const LOGIN_THROTTLED_PEER_TITLE: &str = "Password attempts locked out";
pub(crate) const LOGIN_THROTTLED_GLOBAL_TITLE: &str = "Password attempts are being throttled for all new addresses";

/// Throttled, length-capped, concurrency-bounded root password check shared
/// by login, IMEI edit and password change. The attempt is counted *before*
/// hashing; failures are recorded per peer in the audit log (aggregated, so
/// guessing cannot flush real entries) and a lockout raises one event.
///
/// `authenticated`: the route is behind the session/token check, so the
/// caller already holds a credential and the budget shared by unknown
/// addresses does not apply (the per-address limit still does).
#[allow(clippy::result_large_err)]
pub(super) async fn check_root_password(ctx: &HttpCtx, ip: IpAddr, password: &str, route: &str, authenticated: bool) -> Result<(), Response> {
    let peer = ip.to_string();
    if let Err(t) = ctx.app.auth.begin_attempt(ip, authenticated) {
        ctx.app.audit.auth_failure(&peer, route);
        if t.first {
            // The title is fixed per scope: notifications are deduplicated on
            // it, so the address and the wait go in the detail (and the log).
            let (title, scope) = match t.scope {
                ThrottleScope::Peer => (LOGIN_THROTTLED_PEER_TITLE, "peer"),
                ThrottleScope::Global => (LOGIN_THROTTLED_GLOBAL_TITLE, "global"),
            };
            ctx.app
                .push_daemon_log(format!("{title}: {peer} for {}s ({route})", t.retry_after_secs));
            crate::obs::emit(
                crate::obs::EventKind::LoginThrottled,
                crate::obs::Severity::Warning,
                title.to_string(),
                serde_json::json!({ "peer": peer, "route": route, "scope": scope, "retryAfterSecs": t.retry_after_secs }),
            );
        }
        return Err(throttled_resp(t.retry_after_secs));
    }
    match ctx
        .app
        .auth
        .verify_password_bounded(password, |pw| check_shadow_password(&pw, "root"))
        .await
    {
        Ok(check) if check.is_ok() => {
            ctx.app.auth.attempt_succeeded(ip, authenticated);
            if let PasswordCheck::OkUpgraded(old) = check {
                ctx.app.push_daemon_log(format!("root password hash upgraded from {} to sha512-crypt", old.as_str()));
                ctx.app.audit.event("system", "shadow-hash-upgrade", format!("from={}", old.as_str()));
            }
            Ok(())
        }
        Ok(check) => {
            ctx.app.audit.auth_failure(&peer, route);
            if check == PasswordCheck::Unsupported
                && !UNSUPPORTED_HASH_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                ctx.app.push_daemon_log(
                    "root password in /etc/shadow uses a hash scheme this daemon cannot verify (only $1$, $5$, $6$); \
                     set it again with `passwd` or `openssl passwd -6`"
                        .to_string(),
                );
            }
            Err(err_resp(StatusCode::UNAUTHORIZED, "Invalid administrator password"))
        }
        Err(VerifyError::TooLong) => {
            ctx.app.audit.auth_failure(&peer, route);
            Err(err_resp(StatusCode::UNAUTHORIZED, "Invalid administrator password"))
        }
        Err(VerifyError::Busy) => Err(err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "Password verification busy, retry shortly",
        )),
    }
}

pub(super) static UNSUPPORTED_HASH_LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub async fn post_logout(State(ctx): State<HttpCtx>, headers: HeaderMap) -> Response {
    // Recorded by the audit layer like every other mutating request.
    if let Some(tok) = extract_session_token(&headers) {
        ctx.app.auth.revoke_session(&tok).await;
    }
    let mut resp = Json(serde_json::json!({ "status": "success" })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("qm_session=deleted; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure"),
    );
    resp
}


/// The first-run marker: `{"state":"pending"|"complete","how":...,"at":...}`.
/// Written "pending" at the first start of a factory-fresh install,
/// "complete" when the guide is finished or dismissed, and "complete" at
/// start on a gateway that was already in use before the guide existed.
pub const SETUP_STATE_PATH: &str = "/etc/cellcore/setup.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupState {
    /// No marker yet (the daemon has not settled it at start).
    Unknown,
    Pending,
    Complete,
}

/// The marker as it is on flash. Start-up and the setup routes only: the
/// request path reads [`setup_required`].
pub fn setup_state() -> SetupState {
    match std::fs::read_to_string(crate::paths::p(SETUP_STATE_PATH)) {
        Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw).ok().and_then(|v| v["state"].as_str().map(str::to_string)) {
            Some(s) if s == "complete" => SetupState::Complete,
            // An unreadable marker is not proof that setup was done.
            _ => SetupState::Pending,
        },
        Err(_) => SetupState::Unknown,
    }
}

/// `setupRequired` as the daemon last settled or wrote it: 0 = not settled
/// yet (read the file), 1 = required, 2 = complete. The marker changes only
/// at start and through the two setup routes, so `/api/v1/auth/status` (the
/// route the UI polls) and the bootstrap never touch flash for it.
pub(super) static SETUP_CACHE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
pub(super) const SETUP_CACHE_REQUIRED: u8 = 1;
pub(super) const SETUP_CACHE_COMPLETE: u8 = 2;

pub(super) fn note_setup_required(required: bool) {
    // Unit tests run many sandboxes in one process; the marker of one must
    // not answer for another, so there the file stays the source.
    if cfg!(not(test)) {
        SETUP_CACHE.store(if required { SETUP_CACHE_REQUIRED } else { SETUP_CACHE_COMPLETE }, std::sync::atomic::Ordering::Release);
    }
}

pub(super) fn setup_required_from(cache: u8, read_marker: impl FnOnce() -> SetupState) -> bool {
    match cache {
        SETUP_CACHE_REQUIRED => true,
        SETUP_CACHE_COMPLETE => false,
        _ => read_marker() != SetupState::Complete,
    }
}

/// True until the first-run steps are completed.
pub fn setup_required() -> bool {
    setup_required_from(SETUP_CACHE.load(std::sync::atomic::Ordering::Acquire), setup_state)
}

/// Files a daemon that has run before leaves on flash (its own state, the
/// owner's settings, API tokens, ACME configuration). None of them exists at
/// the first start of a fresh install.
pub(super) const PRIOR_USE_EVIDENCE: &[&str] = &[
    crate::obs::OBS_STATE_PATH,
    SETTINGS_JSON_PATH,
    crate::tokens::TOKENS_PATH,
    crate::acme::ACME_CONFIG_PATH,
    "/etc/cellcore/data_usage.json",
];

pub(super) fn write_setup_marker(state: &str, how: &str) -> Result<(), String> {
    let body = serde_json::json!({ "state": state, "how": how, "at": now_secs(), "version": env!("CARGO_PKG_VERSION") });
    crate::state::atomic_write(std::path::Path::new(&crate::paths::p(SETUP_STATE_PATH)), body.to_string().as_bytes(), 0o600)
}

/// At daemon start, before anything else writes under /etc/cellcore: decide
/// once whether this gateway owes the first-run guide. A gateway that was
/// already in use (upgraded from a build without the guide) does not; a
/// fresh install does, and keeps owing it across restarts until the guide
/// is finished or dismissed. Returns whether setup is required.
pub fn settle_setup_marker_at_start() -> bool {
    let required = settle_setup_marker();
    note_setup_required(required);
    required
}

pub(super) fn settle_setup_marker() -> bool {
    match setup_state() {
        SetupState::Complete => false,
        SetupState::Pending => true,
        SetupState::Unknown => {
            let used = PRIOR_USE_EVIDENCE.iter().any(|f| std::path::Path::new(&crate::paths::p(f)).exists());
            let _ = if used { write_setup_marker("complete", "existing-install") } else { write_setup_marker("pending", "fresh-install") };
            !used
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SetupCompleteReq {
    /// The guide was dismissed ("Not now") instead of finished.
    skipped: bool,
}

/// POST /api/v1/system/setup/complete: the first-run guide is done.
pub async fn post_setup_complete(State(ctx): State<HttpCtx>, body: Option<Json<SetupCompleteReq>>) -> Response {
    let how = if body.is_some_and(|b| b.skipped) { "skipped" } else { "guide" };
    if setup_required() {
        if let Err(e) = crate::paths::spawn_blocking(move || write_setup_marker("complete", how)).await.unwrap_or_else(|e| Err(e.to_string())) {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Could not record that setup is complete: {e}"));
        }
        note_setup_required(false);
        ctx.app.push_daemon_log(format!("First-run setup marked complete ({how})"));
    }
    Json(serde_json::json!({ "status": "success", "setupRequired": false })).into_response()
}

/// DELETE /api/v1/system/setup/complete: show the first-run guide again.
pub async fn delete_setup_complete(State(ctx): State<HttpCtx>) -> Response {
    match crate::paths::spawn_blocking(|| write_setup_marker("pending", "re-armed")).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(()) => {
            note_setup_required(true);
            ctx.app.push_daemon_log("First-run setup guide re-armed");
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Could not re-arm the setup guide: {e}")),
    }
    Json(serde_json::json!({ "status": "success", "setupRequired": true })).into_response()
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChangeReq {
    pub(super) current_password: String,
    pub(super) new_password: String,
}

pub async fn post_change_password(
    State(ctx): State<HttpCtx>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PasswordChangeReq>,
) -> Response {
    if body.new_password.len() > MAX_PASSWORD_LEN {
        return err_resp(
            StatusCode::BAD_REQUEST,
            format!("New password must be at most {MAX_PASSWORD_LEN} characters"),
        );
    }
    if let Err(resp) = check_root_password(&ctx, peer.ip(), &body.current_password, "/api/v1/system/password", true).await {
        if resp.status() == StatusCode::UNAUTHORIZED {
            return err_resp(StatusCode::BAD_REQUEST, "Current password is incorrect");
        }
        return resp;
    }
    let cur = body.current_password.clone();
    let new_p = body.new_password.clone();
    let res = crate::paths::spawn_blocking(move || update_shadow_password("root", &cur, &new_p))
        .await
        .unwrap_or_else(|e| Err(format!("Task failed: {e}")));
    match res {
        Ok(()) => {
            let keep = extract_session_token(&headers);
            ctx.app.auth.revoke_except(keep.as_deref()).await;
            let crate::tokens::RevokedAll { count: revoked_tokens, persist_error } = ctx.app.tokens.revoke_all();
            if revoked_tokens > 0 {
                ctx.app.push_daemon_log(format!(
                    "Root password changed: revoked {revoked_tokens} API token(s) and other sessions"
                ));
            }
            let mut body = serde_json::json!({
                "status": "success",
                "revokedTokens": revoked_tokens,
                "tokenRevocationPersisted": persist_error.is_none(),
            });
            if let Some(e) = persist_error {
                ctx.app.push_daemon_log(format!(
                    "Root password changed, but failed to persist API token revocation: {e}"
                ));
                body["warning"] = serde_json::json!(
                    "The password was changed and every API token stopped working, but the token file could not be \
                     updated: a restart may make the old tokens valid again. Free up storage, then change the \
                     password again."
                );
            }
            Json(body).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

