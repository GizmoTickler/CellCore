use std::sync::Arc;

use axum::{
    Router,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};

use crate::handlers;

use super::{
    HttpCtx,
    middleware::{audit_middleware, auth_middleware, security_headers_middleware},
    proxy::{
        LOGIN_MAX_BODY, auth_status_origin_guard, body_deadline_middleware, retired_luci_handler,
        upload_deadline_middleware,
    },
    static_cache::{StaticCache, static_handler},
    ws::ws_upgrade_handler,
};

/// Somewhat above `firmware_ab::MAX_UPLOAD_ZIP_BYTES`, so the handler answers
/// an oversized package itself.
const FIRMWARE_UPLOAD_MAX_BODY: u64 = 260 * 1024 * 1024;

pub(super) async fn acme_http01_handler(axum::extract::Path(token): axum::extract::Path<String>) -> Response {
    match crate::acme::lookup_http01_token(&token).await {
        Some(key_auth) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            key_auth,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Extract and validate the host component (without port) from an HTTP `Host`
/// header or URI authority for HTTPS redirect construction. Handles bracketed
/// IPv6 literals (`[fd00::1]:80` -> `[fd00::1]`) and rejects `@`, path,
/// whitespace, control, or malformed-port injections by falling back safely.
pub(crate) fn sanitize_redirect_host(raw: Option<&str>, fallback_host: &str) -> String {
    let fallback = || {
        if fallback_host.contains(':') && !fallback_host.starts_with('[') {
            format!("[{fallback_host}]")
        } else {
            fallback_host.to_string()
        }
    };
    let Some(host) = raw else {
        return fallback();
    };
    if host.is_empty()
        || host.len() > 260
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        return fallback();
    }
    if host.starts_with('[') {
        let Some(close) = host.find(']') else {
            return fallback();
        };
        let inner = &host[1..close];
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return fallback();
        }
        let rest = &host[close + 1..];
        if !rest.is_empty() {
            let Some(port_s) = rest.strip_prefix(':') else {
                return fallback();
            };
            if port_s.is_empty()
                || !port_s.bytes().all(|b| b.is_ascii_digit())
                || port_s.parse::<u16>().is_err()
            {
                return fallback();
            }
        }
        return host[..=close].to_string();
    }
    let (h, port_opt) = match host.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host, None),
    };
    if let Some(p) = port_opt
        && (p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err())
    {
        return fallback();
    }
    if h.is_empty()
        || h.len() > 253
        || h.starts_with(['.', '-'])
        || h.ends_with(['.', '-'])
        || h.contains("..")
        || !h
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return fallback();
    }
    h.to_string()
}

/// Everything the cleartext port serves.
pub(super) fn cleartext_router(fallback_host: Arc<String>, redirect: Arc<std::sync::atomic::AtomicBool>) -> Router {
    Router::new()
        .route("/.well-known/acme-challenge/{token}", get(acme_http01_handler))
        .fallback(move |req: Request| {
            let fb = Arc::clone(&fallback_host);
            let redirect = Arc::clone(&redirect);
            async move {
                if redirect.load(std::sync::atomic::Ordering::Acquire) {
                    http_redirect_handler(req, &fb).await
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                        "CellCore is served over HTTPS only.\n",
                    )
                        .into_response()
                }
            }
        })
}

pub(super) async fn http_redirect_handler(req: Request, fallback_host: &str) -> Response {
    let raw_host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()));
    let safe_host = sanitize_redirect_host(raw_host, fallback_host);
    let path_q = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .filter(|p| p.starts_with('/') && !p.bytes().any(|b| b.is_ascii_control()))
        .unwrap_or("/");
    let target = format!("https://{safe_host}{path_q}");
    let safe_fb = sanitize_redirect_host(None, fallback_host);
    let fallback_url = HeaderValue::from_str(&format!("https://{safe_fb}/"))
        .unwrap_or_else(|_| HeaderValue::from_static("https://localhost/"));
    (
        StatusCode::PERMANENT_REDIRECT,
        [(header::LOCATION, HeaderValue::from_str(&target).unwrap_or(fallback_url))],
        "",
    )
        .into_response()
}

pub(crate) fn build_router(ctx: HttpCtx) -> Router {
    let statics = Arc::new(StaticCache::new(ctx.app.www_dir.clone()));

    let protected = Router::new()
        .route("/api/v1/auth/totp/status", get(crate::totp::get_totp_status))
        .route("/api/v1/auth/totp/setup", post(crate::totp::post_totp_setup))
        .route("/api/v1/auth/totp/verify", post(crate::totp::post_totp_verify))
        .route("/api/v1/auth/totp/disable", post(crate::totp::post_totp_disable))
        .route("/api/v1/auth/totp/recovery-codes", post(crate::totp::post_totp_recovery_codes))
        .route("/api/v1/bootstrap", get(handlers::get_bootstrap))
        .route("/api/v1/overview/pulse", get(handlers::get_overview_pulse))
        .route("/api/v1/ws", get(ws_upgrade_handler))
        .route("/api/v1/modem/refresh", post(handlers::post_modem_refresh))
        .route("/api/v1/modem/at", post(handlers::post_modem_at))
        .route("/api/v1/modem/secrets", get(handlers::get_modem_secrets))
        .route("/api/v1/modem/imei", post(handlers::post_modem_imei))
        .route("/api/v1/cellular/capabilities", get(handlers::get_capabilities))
        .route("/api/v1/cellular/profiles", get(handlers::get_profiles).post(handlers::post_profile).delete(handlers::delete_profile))
        .route("/api/v1/cellular/profiles/pause", post(handlers::post_profile_pause))
        .route("/api/v1/cellular/mbn", post(handlers::post_mbn))
        .route("/api/v1/cellular/bands", get(handlers::get_bands).post(handlers::post_bands))
        .route("/api/v1/cellular/mode", get(handlers::get_mode).post(handlers::post_mode))
        .route("/api/v1/cellular/cell-lock", get(handlers::get_cell_lock).post(handlers::post_cell_lock).delete(handlers::delete_cell_lock))
        .route("/api/v1/cellular/revert", get(handlers::get_radio_revert))
        .route("/api/v1/cellular/revert/confirm", post(handlers::post_radio_revert_confirm))
        .route("/api/v1/cellular/revert/cancel", post(handlers::post_radio_revert_cancel))
        .route("/api/v1/cellular/scan", get(handlers::get_cell_scan).post(handlers::post_cell_scan).delete(handlers::delete_cell_scan))
        .route("/api/v1/cellular/align", get(handlers::get_antenna_align).post(handlers::post_antenna_align))
        .route("/api/v1/cellular/tower-finder", get(crate::tower_finder::get_tower_finder).put(crate::tower_finder::put_tower_finder))
        .route("/api/v1/cellular/tower-finder/lookup", post(crate::tower_finder::post_tower_lookup))
        .route("/api/v1/cellular/tuning", get(crate::radio_tuning::get_tuning).post(crate::radio_tuning::post_tuning))
        .route("/api/v1/cellular/dsp", get(crate::qmi::dsp::get_dsp_telemetry))
        .route("/api/v1/network/lan", get(handlers::get_network_lan).post(handlers::post_network_lan))
        .route("/api/v1/network/data-usage", get(handlers::get_data_usage).post(handlers::post_data_usage).delete(handlers::delete_data_usage))
        .route("/api/v1/diagnostics/health", get(handlers::get_health))
        .route("/api/v1/diagnostics/snapshot", get(handlers::get_diagnostics_snapshot))
        .route("/api/v1/diagnostics/linkwatch", get(handlers::get_quecwatch).post(handlers::post_quecwatch))
        .route("/api/v1/diagnostics/quecwatch", get(handlers::get_quecwatch).post(handlers::post_quecwatch))
        .route("/api/v1/diagnostics/latency", get(handlers::get_latency).post(handlers::post_latency))
        .route("/api/v1/speedtest/servers", get(handlers::get_speedtest_servers))
        .route("/api/v1/speedtest/start", post(handlers::post_speedtest_start))
        .route("/api/v1/speedtest/stop", post(handlers::post_speedtest_stop))
        .route("/api/v1/speedtest/history", get(handlers::get_speedtest_history).delete(handlers::delete_speedtest_history))
        .route("/api/v1/sms", get(handlers::get_sms_inbox).post(handlers::post_sms_send).delete(handlers::delete_sms))
        .route("/api/v1/system/internals", get(handlers::get_system_internals))
        .route(
            "/api/v1/system/usb-gadget",
            get(crate::dataplane::usb_gadget::get_usb_gadget)
                .put(crate::dataplane::usb_gadget::put_usb_gadget)
                .post(handlers::post_usb_gadget),
        )
        .route("/api/v1/system/reconcile", post(handlers::post_reconcile))
        .route("/api/v1/system/logs", get(handlers::get_logs))
        .route("/api/v1/system/maintenance", get(handlers::get_maintenance).post(handlers::post_maintenance))
        .route("/api/v1/system/reboot", post(handlers::post_reboot))
        .route("/api/v1/system/safe-mode", get(handlers::get_safe_mode))
        .route("/api/v1/system/safe-mode/exit", post(handlers::post_safe_mode_exit))
        .route("/api/v1/system/setup/complete", post(handlers::post_setup_complete).delete(handlers::delete_setup_complete))
        .route("/api/v1/system/ota", get(handlers::get_ota).post(handlers::post_ota))
        .route(
            "/api/v1/system/ota/bundle",
            post(handlers::post_ota_bundle).layer(axum::extract::DefaultBodyLimit::max(crate::ota::BUNDLE_UPLOAD_MAX)),
        )
        .route("/api/v1/system/firmware-ab", get(crate::firmware_ab::get_firmware_ab))
        .route(
            "/api/v1/system/firmware-ab/staged",
            get(crate::firmware_ab::get_firmware_ab_staged).delete(crate::firmware_ab::delete_firmware_ab_staged),
        )
        .route(
            "/api/v1/system/firmware-ab/upload",
            post(crate::firmware_ab::post_firmware_ab_upload)
                .layer(axum::extract::DefaultBodyLimit::max(FIRMWARE_UPLOAD_MAX_BODY as usize))
                // Inside auth, so only an authenticated upload gets the longer deadline.
                .layer(middleware::from_fn(|req: Request, next: middleware::Next| {
                    upload_deadline_middleware(FIRMWARE_UPLOAD_MAX_BODY, req, next)
                })),
        )
        .route("/api/v1/system/firmware-ab/inspect", post(crate::firmware_ab::post_firmware_ab_inspect))
        .route("/api/v1/system/firmware-ab/flash", post(crate::firmware_ab::post_firmware_ab_flash))
        .route("/api/v1/system/firmware-ab/switch", post(crate::firmware_ab::post_firmware_ab_switch))
        .route("/api/v1/system/firmware-ab/confirm", post(crate::firmware_ab::post_firmware_ab_confirm))
        .route("/api/v1/system/settings", get(handlers::get_settings).post(handlers::post_settings))
        .route("/api/v1/system/acme", get(crate::acme::get_acme).put(crate::acme::put_acme).delete(crate::acme::delete_acme))
        .route("/api/v1/system/acme/issue", post(crate::acme::post_acme_issue))
        .route("/api/v1/security/audit", get(crate::hardening::get_security_audit))
        .route("/api/v1/security/harden", post(crate::hardening::post_security_harden))
        .route("/api/v1/system/password", post(handlers::post_change_password))
        .route("/api/v1/auth/logout", post(handlers::post_logout))
        .merge(crate::admin::routes())
        .merge(crate::secroutes::routes())
        .merge(crate::esim::routes())
        .merge(crate::qmi::loc::routes())
        .merge(crate::qmi::ussd::routes())
        .merge(crate::vpn::routes())
        .merge(crate::dataplane::routes())
        .merge(crate::dataplane::ul_shaper::routes())
        .merge(crate::dataplane::clat::routes())
        .merge(crate::dataplane::multipdn::routes())
        .merge(crate::dataplane::firewall_nft::routes())
        .merge(crate::dataplane::dhcp_lan::routes())
        .merge(crate::obs::routes())
        .merge(crate::obs::metrics_routes())
        // order (outer -> inner): auth -> audit -> failover guard -> handler.
        // The guard is inside auth: disruptive calls need force:true while
        // carrying failover traffic; the audit layer records its refusals too.
        .route_layer(middleware::from_fn(crate::obs::failover::guard_middleware))
        .route_layer(middleware::from_fn_with_state(ctx.clone(), audit_middleware))
        .route_layer(middleware::from_fn_with_state(ctx.clone(), auth_middleware));

    let public = Router::new()
        .route("/.well-known/acme-challenge/{token}", get(acme_http01_handler))
        .route(
            "/api/v1/auth/status",
            get(handlers::get_auth_status).layer(middleware::from_fn(auth_status_origin_guard)),
        )
        .route(
            "/api/v1/auth/login",
            post(handlers::post_login).layer(axum::extract::DefaultBodyLimit::max(LOGIN_MAX_BODY)),
        )
        .route("/api/v1/public/preview", get(handlers::get_public_preview));

    let retired_legacy_routes = Router::new()
        .route("/cgi-bin/luci", axum::routing::any(retired_luci_handler))
        .route("/cgi-bin/luci/", axum::routing::any(retired_luci_handler))
        .route("/cgi-bin/luci/{*rest}", axum::routing::any(retired_luci_handler))
        .route("/luci-static/{*rest}", axum::routing::any(retired_luci_handler))
        .route("/ubus", axum::routing::any(retired_luci_handler))
        .route("/ubus/", axum::routing::any(retired_luci_handler))
        .route("/ubus/{*rest}", axum::routing::any(retired_luci_handler));

    Router::new()
        .merge(public)
        .merge(protected)
        .merge(retired_legacy_routes)
        .fallback(move |req: Request| {
            let statics = Arc::clone(&statics);
            async move { static_handler(statics, req).await }
        })
        .layer(
            tower_http::compression::CompressionLayer::new()
                .compress_when(ApiCompressionPredicate::default()),
        )
        .layer(middleware::from_fn(body_deadline_middleware))
        .layer(middleware::from_fn_with_state(ctx.clone(), security_headers_middleware))
        .with_state(ctx)
}

#[derive(Clone, Default)]
pub(super) struct ApiCompressionPredicate {
    inner: tower_http::compression::predicate::DefaultPredicate,
}

impl tower_http::compression::predicate::Predicate for ApiCompressionPredicate {
    fn should_compress<B>(&self, response: &axum::http::Response<B>) -> bool
    where
        B: axum::body::HttpBody,
    {
        if !self.inner.should_compress(response) {
            return false;
        }
        // Avoid paying gzip CPU cost on Cortex-A55 for small LAN payloads (< 4 KiB).
        if !tower_http::compression::predicate::SizeAbove::new(4096).should_compress(response) {
            return false;
        }
        if let Some(ct) = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
        {
            let mime = ct.split(';').next().unwrap_or("").trim();
            if mime.eq_ignore_ascii_case("application/gzip")
                || mime.eq_ignore_ascii_case("application/x-gzip")
                || mime.eq_ignore_ascii_case("application/zip")
                || mime.eq_ignore_ascii_case("application/zstd")
                || mime.eq_ignore_ascii_case("application/octet-stream")
                || mime.eq_ignore_ascii_case("font/woff2")
                || mime.eq_ignore_ascii_case("text/event-stream")
            {
                return false;
            }
        }
        true
    }
}

