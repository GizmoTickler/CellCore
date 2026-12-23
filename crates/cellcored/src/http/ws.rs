use std::time::Duration;

use axum::{
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{StatusCode, Uri, header},
    response::Response,
};
use futures_util::StreamExt;

use crate::state::AppState;

use super::{
    HttpCtx,
    middleware::{extract_session_token, json_err},
};

pub(super) const WS_MAX_MESSAGE_SIZE: usize = 64 * 1024;
pub(super) const WS_MAX_FRAME_SIZE: usize = 64 * 1024;

/// Parse an `Origin` header strictly as `<scheme>://<authority>` with no path,
/// query, fragment, userinfo, or whitespace.
fn parse_strict_origin(origin: &str) -> Option<(&str, &str)> {
    let trimmed = origin.trim();
    let (scheme, authority) = trimmed.split_once("://")?;
    if scheme.is_empty()
        || authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || authority.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return None;
    }
    Some((scheme, authority))
}

/// True when the request's `Origin` header matches both the expected transport
/// scheme (`https` when `expect_https`, `http` otherwise) AND the exact host
/// authority (`Host` header or HTTP/2 `:authority`). Missing or malformed
/// `Origin` headers always fail.
pub(super) fn origin_matches_scheme_and_host(
    headers: &axum::http::HeaderMap,
    uri_authority: Option<&str>,
    expect_https: bool,
) -> bool {
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or(uri_authority)
        .map(str::trim)
        .filter(|h| !h.is_empty())
    else {
        return false;
    };
    let Some((scheme, authority)) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_strict_origin)
    else {
        return false;
    };
    let want_scheme = if expect_https { "https" } else { "http" };
    scheme.eq_ignore_ascii_case(want_scheme) && authority.eq_ignore_ascii_case(host)
}

/// True when the request's `Origin` header names this very HTTPS origin (the
/// `Host`, or the HTTP/2 `:authority`). Unlike [`same_origin_for`] a missing
/// Origin fails: every browser sends one on a WebSocket upgrade.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn origin_is_this_host(headers: &axum::http::HeaderMap, uri_authority: Option<&str>) -> bool {
    origin_matches_scheme_and_host(headers, uri_authority, true)
}

pub(super) async fn ws_upgrade_handler(
    State(ctx): State<HttpCtx>,
    headers: axum::http::HeaderMap,
    uri: Uri,
    ws: WebSocketUpgrade,
) -> Response {
    // WebSockets are outside CORS and carry no CSRF header; SameSite=Strict
    // does not separate ports, schemes, or sibling hosts. Only our own exact
    // scheme + host origin may open the stream with the session cookie.
    let expect_https = !matches!(uri.scheme_str(), Some(s) if s.eq_ignore_ascii_case("http"));
    if !origin_matches_scheme_and_host(&headers, uri.authority().map(|a| a.as_str()), expect_https) {
        return json_err(StatusCode::FORBIDDEN, "Cross-origin WebSocket refused");
    }
    // auth_middleware has already validated this cookie; the URL is never a
    // credential carrier.
    let Some(token) = extract_session_token(&headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    ws.max_message_size(WS_MAX_MESSAGE_SIZE)
        .max_frame_size(WS_MAX_FRAME_SIZE)
        .on_upgrade(move |socket| handle_ws_socket(ctx.app, socket, token))
}

/// True while the WebSocket's session is still valid (not logged out,
/// revoked by a password change, or expired).
pub(super) async fn ws_session_alive(state: &AppState, token: &str) -> bool {
    state.auth.validate_token(token, false).await.is_some()
}

/// How often a long-lived connection re-checks its credential for expiry
/// (revocation is pushed and needs no polling).
const CREDENTIAL_RECHECK: Duration = Duration::from_secs(60);

/// Ties a response stream (SSE) to the credential that opened it, as
/// [`ws_pump`] does for a WebSocket: middleware checks a request only once.
pub struct StreamLease {
    state: AppState,
    holder: LeaseHolder,
    revoked: tokio::sync::watch::Receiver<u64>,
    recheck: tokio::time::Interval,
    /// A check is owed. Survives a cancelled [`Self::ended`], so a revocation
    /// seen just before other data arrived is not forgotten.
    check_due: bool,
}

enum LeaseHolder {
    Session(String),
    /// API token id.
    Token(String),
}

impl StreamLease {
    pub fn new(state: &AppState, who: Option<&super::AuthCtx>, headers: &axum::http::HeaderMap) -> Self {
        let (holder, revoked) = match who.and_then(|w| w.token.as_ref()) {
            Some(t) => (LeaseHolder::Token(t.id.clone()), state.tokens.subscribe_revocations()),
            None => (
                LeaseHolder::Session(extract_session_token(headers).unwrap_or_default()),
                state.auth.subscribe_revocations(),
            ),
        };
        let mut recheck = tokio::time::interval(CREDENTIAL_RECHECK);
        recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Due at once: the credential may have gone between the middleware's
        // check and this subscription.
        Self { state: state.clone(), holder, revoked, recheck, check_due: true }
    }

    async fn alive(&self) -> bool {
        match &self.holder {
            LeaseHolder::Session(tok) => ws_session_alive(&self.state, tok).await,
            LeaseHolder::Token(id) => self.state.tokens.is_active(id),
        }
    }

    /// Resolves once the credential is logged out, revoked or expired.
    /// Cancel-safe; meant for a `select!` arm.
    pub async fn ended(&mut self) {
        loop {
            if self.check_due {
                if !self.alive().await {
                    return;
                }
                self.check_due = false;
            }
            tokio::select! {
                _ = self.revoked.changed() => {}
                _ = self.recheck.tick() => {}
            }
            self.check_due = true;
        }
    }
}

pub(super) const WS_PING_INTERVAL: Duration = Duration::from_secs(30);
pub(super) const WS_PONG_TIMEOUT: Duration = Duration::from_secs(90);
/// One frame must be accepted by the peer's TCP window within this. A client
/// that stopped reading is dropped instead of pinning the task and its
/// connection slot.
pub(super) const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Close code: the session ended (the SPA re-checks auth at once).
pub(super) const WS_CLOSE_SESSION_ENDED: u16 = 4401;
/// Close code "try again later": the client fell behind the broadcast ring
/// and missed frames; it reconnects and re-hydrates from bootstrap.
pub(super) const WS_CLOSE_LAGGED: u16 = 1013;

/// Send with a deadline. False: the socket is dead or stalled.
pub(super) async fn ws_send<S>(socket: &mut S, msg: Message) -> bool
where
    S: futures_util::Sink<Message> + Unpin,
{
    use futures_util::SinkExt;
    matches!(tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(msg)).await, Ok(Ok(())))
}

pub(super) async fn ws_close<S>(socket: &mut S, code: u16, reason: &'static str)
where
    S: futures_util::Sink<Message> + Unpin,
{
    let frame = axum::extract::ws::CloseFrame { code, reason: reason.into() };
    let _ = ws_send(socket, Message::Close(Some(frame))).await;
}

pub(super) async fn handle_ws_socket(state: AppState, socket: WebSocket, token: String) {
    let rx = state.ws_tx.subscribe();
    ws_pump(state, socket, token, rx).await;
}

/// One connection's request for fast radio readings; given back when it says so or goes away.
struct AimViewer(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl AimViewer {
    fn new(state: &AppState) -> Self {
        state.aim_viewers.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        AimViewer(state.aim_viewers.clone())
    }
}

impl Drop for AimViewer {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// The per-connection loop, generic over the socket so tests can drive it
/// with an in-memory sink/stream.
pub(super) async fn ws_pump<S>(
    state: AppState,
    mut socket: S,
    token: String,
    mut rx: tokio::sync::broadcast::Receiver<axum::extract::ws::Utf8Bytes>,
) where
    S: futures_util::Sink<Message> + futures_util::Stream<Item = Result<Message, axum::Error>> + Unpin,
{
    let mut revoked = state.auth.subscribe_revocations();
    let mut expiry_check = tokio::time::interval(Duration::from_secs(60));
    expiry_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    expiry_check.tick().await;
    let mut ping_check = tokio::time::interval(WS_PING_INTERVAL);
    ping_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_check.tick().await;
    let mut last_pong = tokio::time::Instant::now();
    let mut aiming: Option<AimViewer> = None;

    // Immediate initial burst from cached state (RF snapshot, traffic,
    // vitals, last ping), and a wake-up of the RF loop so a fresh snapshot
    // follows at once instead of at the end of its idle sleep.
    for frame in crate::telemetry::ws_initial_frames(&state).await {
        if !ws_send(&mut socket, Message::Text(frame)).await {
            return;
        }
    }
    // A radio change still on trial: the keep-or-revert dialog reappears.
    if let Some(frame) = crate::revert::ws_initial_frame(&state)
        && !ws_send(&mut socket, Message::Text(frame)).await
    {
        return;
    }

    loop {
        tokio::select! {
            _ = revoked.changed() => {
                if !ws_session_alive(&state, &token).await {
                    ws_close(&mut socket, WS_CLOSE_SESSION_ENDED, "session ended").await;
                    break;
                }
            }
            _ = expiry_check.tick() => {
                if !ws_session_alive(&state, &token).await {
                    ws_close(&mut socket, WS_CLOSE_SESSION_ENDED, "session ended").await;
                    break;
                }
            }
            _ = ping_check.tick() => {
                if last_pong.elapsed() >= WS_PONG_TIMEOUT {
                    ws_close(&mut socket, 1001, "no pong").await;
                    break;
                }
                if !ws_send(&mut socket, Message::Ping(axum::body::Bytes::new())).await {
                    break;
                }
            }
            msg = rx.recv() => {
                match msg {
                    Ok(txt) => {
                        if !ws_send(&mut socket, Message::Text(txt)).await {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // State-change frames were lost; a client that keeps
                        // going would show stale state until its next reload.
                        ws_close(&mut socket, WS_CLOSE_LAGGED, "lagged").await;
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            inbound = socket.next() => {
                match inbound {
                    Some(Ok(Message::Text(txt))) => {
                        last_pong = tokio::time::Instant::now();
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt)
                            && v.get("action").and_then(|a| a.as_str()) == Some("set_fast_rf")
                        {
                            let en = v.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false);
                            aiming = en.then(|| aiming.take().unwrap_or_else(|| AimViewer::new(&state)));
                            let snap = {
                                let mut a = state.antenna_align.write().await;
                                if en {
                                    a.active = true;
                                    a.expires_at = crate::auth::now_secs() + 300;
                                } else if state.aim_viewers.load(std::sync::atomic::Ordering::Acquire) == 0 {
                                    a.active = false;
                                    a.keep_awake = false;
                                }
                                a.clone()
                            };
                            state.align_notify.notify_one();
                            state.broadcast_with(|| serde_json::json!({
                                "channel": "antenna_align",
                                "align": snap,
                            }));
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_pong = tokio::time::Instant::now();
                        if !ws_send(&mut socket, Message::Pong(payload)).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {
                        last_pong = tokio::time::Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    fn mk(host: &str, origin: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_str(host).unwrap());
        if let Some(o) = origin {
            h.insert(header::ORIGIN, HeaderValue::from_str(o).unwrap());
        }
        h
    }

    #[test]
    fn ws_origin_enforces_exact_scheme_and_host_authority() {
        // HTTPS connection accepts https:// with matching host/port
        assert!(origin_matches_scheme_and_host(&mk("192.168.224.1", Some("https://192.168.224.1")), None, true));
        assert!(origin_matches_scheme_and_host(&mk("Modem.LAN:8443", Some("HTTPS://modem.lan:8443")), None, true));
        // HTTPS connection rejects http:// downgrade on the same host!
        assert!(!origin_matches_scheme_and_host(&mk("192.168.224.1", Some("http://192.168.224.1")), None, true));
        // HTTP connection accepts http:// and rejects https://
        assert!(origin_matches_scheme_and_host(&mk("192.168.224.1", Some("http://192.168.224.1")), None, false));
        assert!(!origin_matches_scheme_and_host(&mk("192.168.224.1", Some("https://192.168.224.1")), None, false));
        // Non-HTTP(S) schemes, paths, userinfo, and port mismatches are rejected
        assert!(!origin_is_this_host(&mk("192.168.224.1", Some("wss://192.168.224.1")), None));
        assert!(!origin_is_this_host(&mk("192.168.224.1", Some("https://192.168.224.1/path")), None));
        assert!(!origin_is_this_host(&mk("192.168.224.1", Some("https://user@192.168.224.1")), None));
        assert!(!origin_is_this_host(&mk("192.168.224.1:443", Some("https://192.168.224.1")), None));
    }
}

