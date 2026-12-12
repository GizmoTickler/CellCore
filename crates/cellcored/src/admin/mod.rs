//! Pure-Rust system administration endpoints served under `/api/v1/admin/...`
//! behind the normal session + CSRF middleware.
//!
//! Ground rules for every module here:
//! - zero `/sbin/uci` or `ubus` executions;
//! - argv-only process spawning through [`exec::run`] (bounded time and output);
//! - every input validated before it reaches an argv slot or persisted config;
//! - mutations are serialized by one lock and recorded in the daemon log;
//! - actions that can cut the owner off need a typed confirmation (HTTP 428 until given).

pub mod access;
pub mod exec;
pub mod system;
pub mod validate;

mod diag;
mod netstat;
mod procs;

use std::sync::OnceLock;

use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::Value;
use tokio::sync::{Mutex, MutexGuard};

use crate::http::HttpCtx;

pub fn ok(v: Value) -> Response {
    Json(v).into_response()
}

pub fn fail(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "status": "error", "error": msg.into() })),
    )
        .into_response()
}

pub fn bad(msg: impl Into<String>) -> Response {
    fail(StatusCode::BAD_REQUEST, msg)
}

pub fn server(msg: impl Into<String>) -> Response {
    fail(StatusCode::INTERNAL_SERVER_ERROR, msg)
}

pub fn conflict(msg: impl Into<String>) -> Response {
    fail(StatusCode::CONFLICT, msg)
}

pub fn forbidden(msg: impl Into<String>) -> Response {
    fail(StatusCode::FORBIDDEN, msg)
}

/// Typed confirmation gate. The client must echo `expected` in its `confirm` field;
/// until it does the request is answered with 428 and the phrase to type.
#[allow(clippy::result_large_err)] // early-return Response, idiomatic for handlers
pub fn require_confirm(given: Option<&str>, expected: &str, why: &str) -> Result<(), Response> {
    if given.map(str::trim) == Some(expected) {
        return Ok(());
    }
    Err((
        StatusCode::PRECONDITION_REQUIRED,
        Json(serde_json::json!({
            "status": "error",
            "error": why,
            "confirm": expected,
        })),
    )
        .into_response())
}

static MUTATE: OnceLock<Mutex<()>> = OnceLock::new();

/// Serializes every admin mutation (system, SSH access, static routes).
pub async fn mutate_lock() -> MutexGuard<'static, ()> {
    MUTATE.get_or_init(|| Mutex::new(())).lock().await
}

pub fn audit(ctx: &HttpCtx, msg: impl AsRef<str>) {
    ctx.app.push_daemon_log(format!("admin: {}", msg.as_ref()));
    ctx.app.audit.event("system", "admin", msg.as_ref());
}

/// All `/api/v1/admin` routes; merged into the protected router in `http/router.rs`.
pub fn routes() -> Router<HttpCtx> {
    const P: &str = "/api/v1/admin";
    let r = |p: &str| format!("{P}{p}");
    Router::new()
        // System (hostname, timezone, NTP)
        .route(&r("/system"), get(system::get_system).post(system::post_system))
        .route(&r("/system/timezones"), get(system::get_timezones))
        // SSH access (authorized_keys + Dropbear/OpenSSH LAN-only config)
        .route(&r("/access"), get(access::get_access))
        .route(&r("/access/dropbear"), post(access::post_dropbear))
        .route(&r("/access/keys"), post(access::post_key).delete(access::delete_key))
        // Processes
        .route(&r("/processes"), get(procs::get_processes))
        .route(&r("/processes/signal"), post(procs::post_signal))
        // Network status (pure /proc + netlink + /etc/cellcore/network.json static routes)
        .route(&r("/network/interfaces"), get(netstat::get_interfaces))
        .route(&r("/network/interfaces/action"), post(netstat::post_interface_action))
        .route(&r("/network/routes"), get(netstat::get_routes))
        .route(&r("/network/static-routes"), get(netstat::get_static_routes))
        .route(
            &r("/network/static-route"),
            post(netstat::post_static_route).delete(netstat::delete_static_route),
        )
        .route(&r("/network/neighbours"), get(netstat::get_neighbours))
        .route(&r("/network/connections"), get(netstat::get_connections))
        // Diagnostics
        .route(&r("/diag/run"), post(diag::post_run))
        .route(&r("/diag/jobs/{id}"), get(diag::get_job).delete(diag::delete_job))
}
