//! Security/admin endpoints: audit log, API tokens, AT classification and the
//! CellCore config backup. Merged into the protected router in `http.rs`.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get},
};
use serde::Deserialize;

use crate::{audit::AuditFilter, http::HttpCtx, tokens::TokenKind};

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "status": "error", "error": msg.into() }))).into_response()
}

async fn get_audit(State(ctx): State<HttpCtx>, Query(f): Query<AuditFilter>) -> Response {
    let entries = ctx.app.audit.query(&f);
    let (failures, overflow) = ctx.app.audit.auth_failures();
    Json(serde_json::json!({
        "entries": entries,
        "retained": ctx.app.audit.len(),
        "authFailures": failures,
        "tokenReads": ctx.app.audit.token_reads(),
        "authFailuresOther": overflow,
    }))
    .into_response()
}

async fn get_tokens(State(ctx): State<HttpCtx>) -> Response {
    Json(serde_json::json!({ "tokens": ctx.app.tokens.list() })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateTokenReq {
    name: String,
    kind: TokenKind,
    #[serde(default, alias = "expiresDays")]
    expires_in_days: Option<u32>,
}

async fn post_token(State(ctx): State<HttpCtx>, Json(req): Json<CreateTokenReq>) -> Response {
    match ctx.app.tokens.create(&req.name, req.kind, req.expires_in_days) {
        Ok((info, token)) => {
            ctx.app.push_daemon_log(format!("API token created: {} ({})", info.name, info.kind.as_str()));
            Json(serde_json::json!({ "status": "success", "token": token, "info": info })).into_response()
        }
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

async fn delete_token(State(ctx): State<HttpCtx>, Path(id): Path<String>) -> Response {
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return err(StatusCode::BAD_REQUEST, "Invalid token id");
    }
    match ctx.app.tokens.revoke(&id) {
        Ok(Some(name)) => {
            ctx.app.push_daemon_log(format!("API token revoked: {name}"));
            Json(serde_json::json!({ "status": "success" })).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "No such token"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct ClassifyQuery {
    command: String,
}

async fn get_at_classify(Query(q): Query<ClassifyQuery>) -> Response {
    match crate::atguard::classify(&q.command) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/audit", get(get_audit))
        .route("/api/v1/security/tokens", get(get_tokens).post(post_token))
        .route("/api/v1/security/tokens/{id}", delete(delete_token))
        .route("/api/v1/modem/at/classify", get(get_at_classify))
        .merge(crate::appbackup::routes())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{Method, Request, StatusCode, header},
    };

    use crate::{
        auth::AuthStore,
        http::{HttpCtx, build_router},
        state::AppState,
        tokens::TokenKind,
    };

    struct T {
        router: axum::Router,
        app: AppState,
        auth: AuthStore,
    }

    fn setup(tag: &str) -> T {
        let dir = std::env::temp_dir().join(format!("qm-sec-{tag}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let auth = AuthStore::new(dir.join("sessions"));
        let app = AppState::for_tests(dir, auth.clone());
        let ctx = HttpCtx {
            app: app.clone(),
            enforce_uhttpd_loopback: true,
        };
        T { router: build_router(ctx), app, auth }
    }

    async fn send(t: &T, method: Method, uri: &str, headers: &[(&str, &str)], body: &str, peer: [u8; 4]) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder().method(method).uri(uri).header(header::HOST, "192.168.224.1");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        if !body.is_empty() {
            b = b.header(header::CONTENT_TYPE, "application/json").header(header::CONTENT_LENGTH, body.len());
        }
        let mut req = b.body(Body::from(body.to_string())).unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::from((peer, 40000))));
        let resp = tower::ServiceExt::oneshot(t.router.clone(), req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    const PEER: [u8; 4] = [192, 168, 224, 50];

    #[tokio::test]
    async fn token_lifecycle_scopes_and_csrf() {
        let t = setup("life");
        let sess = t.auth.create_session().await.unwrap();
        let cookie = format!("qm_session={}", sess.token);

        // session (cookie) creates a token; CSRF is required for the cookie
        let body = r#"{"name":"ci","kind":"rw","expiresInDays":30}"#;
        let (s, _) = send(&t, Method::POST, "/api/v1/security/tokens", &[("cookie", &cookie)], body, PEER).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "cookie session without CSRF");
        let (s, v) = send(&t, Method::POST, "/api/v1/security/tokens", &[("cookie", &cookie), ("x-qm-csrf", &sess.csrf_token)], body, PEER).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let tok = v["token"].as_str().unwrap().to_string();
        let id = v["info"]["id"].as_str().unwrap().to_string();
        assert!(tok.starts_with("qmt_"));
        // the list never shows the secret or the hash
        let (_, l) = send(&t, Method::GET, "/api/v1/security/tokens", &[("cookie", &cookie)], "", PEER).await;
        let ls = l.to_string();
        assert!(!ls.contains(&tok[21..]) && !ls.contains(&crate::tokens::hash_token(&tok)), "{ls}");

        let bearer = format!("Bearer {tok}");
        // rw: GET and POST work without any CSRF header
        let (s, _) = send(&t, Method::GET, "/api/v1/bootstrap", &[("authorization", &bearer)], "", PEER).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send(&t, Method::POST, "/api/v1/modem/refresh", &[("authorization", &bearer)], "", PEER).await;
        assert_eq!(s, StatusCode::OK);
        // rw reaches the AT console (no modem in tests -> 502); dangerous lines
        // (they can take the modem off the air or rewrite its identity) need a login session
        let (s, _) = send(&t, Method::POST, "/api/v1/modem/at", &[("authorization", &bearer)], r#"{"command":"AT+CSQ"}"#, PEER).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
        let (s, v) = send(&t, Method::POST, "/api/v1/modem/at", &[("authorization", &bearer)], r#"{"command":"AT+CFUN=0"}"#, PEER).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        let (s, _) = send(&t, Method::POST, "/api/v1/modem/at", &[("authorization", &bearer)], r#"{"command":"AT+CFUN=0","confirm":true}"#, PEER).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "confirm does not turn a token into a session");
        // the session-only flows are refused even for rw
        for (m, p) in [
            (Method::POST, "/api/v1/system/password"),
            (Method::POST, "/api/v1/modem/imei"),
            (Method::GET, "/api/v1/admin/access"),
            (Method::POST, "/api/v1/admin/access/keys"),
            (Method::POST, "/api/v1/system/ota"),
            (Method::POST, "/api/v1/vpn/tailscale/settings"),
            (Method::GET, "/api/v1/security/tokens"),
            (Method::POST, "/api/v1/security/tokens"),
        ] {
            let (s, _) = send(&t, m.clone(), p, &[("authorization", &bearer)], "{}", PEER).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{m} {p}");
        }
        let del = format!("/api/v1/security/tokens/{id}");
        let (s, _) = send(&t, Method::DELETE, &del, &[("authorization", &bearer)], "", PEER).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "a token cannot revoke tokens");

        // audit: the token request is recorded with its name, the session one as session
        let (_, a) = send(&t, Method::GET, "/api/v1/audit?auth=token", &[("cookie", &cookie)], "", PEER).await;
        let entries = a["entries"].as_array().unwrap();
        assert!(entries.iter().any(|e| e["route"] == "/api/v1/modem/refresh" && e["tokenName"] == "ci" && e["status"] == 200));
        assert!(entries.iter().any(|e| e["route"] == "/api/v1/modem/at"
            && e["tokenName"] == "ci"
            && e["summary"].as_str().unwrap().contains("at_class=dangerous at_cmds=+CFUN=0")));
        // token reads are counted per token
        let reads = a["tokenReads"].as_array().unwrap();
        assert!(reads.iter().any(|r| r["tokenName"] == "ci" && r["count"].as_u64().unwrap() >= 1), "{reads:?}");
        assert!(entries.iter().all(|e| e["auth"] == "token"));
        let (_, a) = send(&t, Method::GET, "/api/v1/audit?route=security/tokens&method=POST", &[("cookie", &cookie)], "", PEER).await;
        let e0 = &a["entries"].as_array().unwrap()[0];
        assert_eq!(e0["auth"], "session");
        assert_eq!(e0["peer"], "192.168.224.50");
        assert!(e0["summary"].as_str().unwrap().contains("name=\"ci\""));

        // revoke via session -> the token stops working
        let (s, _) = send(&t, Method::DELETE, &del, &[("cookie", &cookie), ("x-qm-csrf", &sess.csrf_token)], "", PEER).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send(&t, Method::GET, "/api/v1/bootstrap", &[("authorization", &bearer)], "", PEER).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join(format!("qm-sec-life-{}", std::process::id())));
    }

    /// Strip ONLY the trailing top-level `#[cfg(test)] mod <name>` module, never
    /// splitting on inline `#[cfg(test)]` helper items earlier in the file.
    fn strip_top_level_test_module(src: &str) -> &str {
        for needle in ["\n#[cfg(test)]\nmod ", "\r\n#[cfg(test)]\r\nmod "] {
            if let Some(pos) = src.find(needle) {
                return &src[..pos];
            }
        }
        if src.starts_with("#[cfg(test)]\nmod ") || src.starts_with("#[cfg(test)]\r\nmod ") {
            return "";
        }
        src
    }

    fn scan_routes_from(sources: &[(&str, &str)]) -> Vec<(Method, String)> {
        let mut out = Vec::new();
        for (prefix, src) in sources {
            let code = strip_top_level_test_module(src);
            for chunk in code.split(".route(").skip(1) {
                let Some(q0) = chunk.find('"') else { continue };
                let rest = &chunk[q0 + 1..];
                let Some(q1) = rest.find('"') else { continue };
                let raw = &rest[..q1];
                let path = if raw.starts_with("/api/") {
                    raw.to_string()
                } else if let Some(r) = raw.strip_prefix("{P}") {
                    format!("{prefix}{r}")
                } else if raw.starts_with('/') && chunk[..q0].contains("r(") {
                    format!("{prefix}{raw}")
                } else {
                    continue; // LuCI proxy, static
                };
                let body = chunk.split(".route(").next().unwrap_or(chunk);
                let body = body.split("\n        .").next().unwrap_or(body);
                let body = body.split("\n}").next().unwrap_or(body);
                for (needle, m) in [
                    ("get(", Method::GET),
                    ("post(", Method::POST),
                    ("put(", Method::PUT),
                    ("delete(", Method::DELETE),
                    ("patch(", Method::PATCH),
                ] {
                    let hit = body.match_indices(needle).any(|(i, _)| {
                        i == 0 || !body.as_bytes()[i - 1].is_ascii_alphanumeric() && body.as_bytes()[i - 1] != b'_'
                    });
                    if hit {
                        out.push((m, path.clone()));
                    }
                }
            }
        }
        out
    }

    /// Every (method, route template) the real routers declare, read from the
    /// sources so a route added anywhere is covered automatically.
    fn declared_routes() -> Vec<(Method, String)> {
        let sources = [
            ("", include_str!("http/router.rs")),
            ("/api/v1/admin", include_str!("admin/mod.rs")),
            ("", include_str!("secroutes.rs")),
            ("", include_str!("obs/api.rs")),
            ("/api/v1/system/config-backup", include_str!("appbackup.rs")),
            ("", include_str!("vpn/mod.rs")),
            ("", include_str!("vpn/wireguard.rs")),
            ("", include_str!("esim/mod.rs")),
            ("", include_str!("qmi/loc.rs")),
            ("", include_str!("qmi/ussd.rs")),
            ("", include_str!("dataplane/config.rs")),
            ("", include_str!("dataplane/ul_shaper.rs")),
            ("", include_str!("dataplane/clat.rs")),
            ("", include_str!("dataplane/multipdn.rs")),
            ("", include_str!("dataplane/firewall_nft.rs")),
            ("", include_str!("dataplane/dhcp_lan.rs")),
        ];
        scan_routes_from(&sources)
    }

    #[test]
    fn v7_02_route_scanner_splits_only_at_top_level_test_module() {
        let src = r#"
#[cfg(test)]
fn helper() {}

pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/example", get(get_example).post(post_example))
}

#[cfg(test)]
mod tests {
    fn ignored() {
        let _ = ".route(\"/api/v1/fake\", get(fake))";
    }
}
"#;
        let found = scan_routes_from(&[("", src)]);
        assert_eq!(
            found,
            vec![
                (Method::GET, "/api/v1/example".to_string()),
                (Method::POST, "/api/v1/example".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn every_declared_route_follows_the_token_type_rules() {
        use crate::tokens::{READ_ALLOW, READ_DENY, REPORTER_ONLY_MUTATE, RW_MUTATE, SESSION_ONLY, SESSION_ONLY_MUTATE, is_session_only, token_may_access};
        let routes = declared_routes();
        assert!(routes.len() > 80, "route scan found only {}", routes.len());
        for must in ["/api/v1/metrics", "/api/v1/assurance/router", "/api/v1/assurance/observations", "/api/v1/notify", "/api/v1/failover/config", "/api/v1/cellular/capabilities", "/api/v1/dataplane/firewall", "/api/v1/dataplane/lan", "/api/v1/admin/access", "/api/v1/modem/at", "/api/v1/system/config-backup/apply", "/api/v1/security/tokens/{id}", "/api/v1/system/password", "/api/v1/vpn/warp", "/api/v1/vpn/warp/teams", "/api/v1/vpn/warp/policy", "/api/v1/vpn/tailscale/settings", "/api/v1/vpn/packages"] {
            assert!(routes.iter().any(|(_, p)| p == must), "scan missed {must}");
        }
        let is_get = |p: &str| routes.iter().any(|(m, rp)| *m == Method::GET && rp == p);
        let is_mut = |p: &str| routes.iter().any(|(m, rp)| *m != Method::GET && rp == p);
        // the policy tables name real routes only (a typo would silently deny or, worse, mislead)
        for p in READ_ALLOW.iter().chain(READ_DENY) {
            assert!(is_get(p), "{p} is listed for read tokens but is not a real GET route");
        }
        for p in RW_MUTATE.iter().chain(SESSION_ONLY_MUTATE).chain(REPORTER_ONLY_MUTATE) {
            assert!(is_mut(p), "{p} is listed as a mutation but no such route exists");
        }
        for p in SESSION_ONLY {
            assert!(routes.iter().any(|(_, rp)| rp == p || rp.starts_with(&format!("{p}/"))), "session-only {p} matches no route");
        }
        let public = ["/api/v1/auth/status", "/api/v1/auth/login", "/api/v1/public/preview"];
        let protected: Vec<&(Method, String)> = routes.iter().filter(|(_, p)| !public.contains(&p.as_str())).collect();

        // every declared route is classified exactly once, and the decision follows the class
        let mut unclassified = Vec::new();
        for (m, p) in &protected {
            let s = p.as_str();
            let get = *m == Method::GET;
            let hard = is_session_only(p) || s == "/api/v1/ws";
            let classes = if get {
                [hard, READ_ALLOW.contains(&s), READ_DENY.contains(&s)].iter().filter(|x| **x).count()
            } else {
                [hard, RW_MUTATE.contains(&s), SESSION_ONLY_MUTATE.contains(&s), REPORTER_ONLY_MUTATE.contains(&s)].iter().filter(|x| **x).count()
            };
            if classes != 1 {
                unclassified.push(format!("{m} {p} ({classes} classes)"));
            }
            let rw = token_may_access(TokenKind::Rw, m, p, None).is_ok();
            let read = token_may_access(TokenKind::Read, m, p, None).is_ok();
            let reporter = token_may_access(TokenKind::Reporter, m, p, None).is_ok();
            assert_eq!(rw, !hard && (get || RW_MUTATE.contains(&s)), "rw {m} {p}");
            assert_eq!(read, get && !hard && READ_ALLOW.contains(&s), "read {m} {p}");
            assert_eq!(reporter, !hard && ((get && s == "/api/v1/assurance/router") || (*m == Method::POST && REPORTER_ONLY_MUTATE.contains(&s))), "reporter {m} {p}");
        }
        assert!(unclassified.is_empty(), "routes without exactly one token class:\n{}", unclassified.join("\n"));
        // a route nobody listed is refused for all token types (GETs require explicit allowlist for Read & Reporter)
        for k in [TokenKind::Read, TokenKind::Rw, TokenKind::Reporter] {
            assert!(token_may_access(k, &Method::POST, "/api/v1/some/new/route", None).is_err());
        }
        for k in [TokenKind::Read, TokenKind::Reporter] {
            assert!(token_may_access(k, &Method::GET, "/api/v1/some/new/route", None).is_err());
        }

        // and through the real router where it has no side effects: every
        // mutation with a read token, every denylisted GET with a read token,
        // the session-only & reporter-only routes with an rw token, and
        // everything except the two router endpoints with a reporter token are
        // refused before any handler
        let t = setup("enum");
        let (_, rd) = t.app.tokens.create("reader", TokenKind::Read, None).unwrap();
        let (_, rw) = t.app.tokens.create("writer", TokenKind::Rw, None).unwrap();
        let (_, rep) = t.app.tokens.create("reporter", TokenKind::Reporter, None).unwrap();
        let (hr, hw, hrep) = (format!("Bearer {rd}"), format!("Bearer {rw}"), format!("Bearer {rep}"));
        let mut checked = 0;
        for (m, p) in &protected {
            let uri = p.replace("{id}", "0123456789abcdef");
            if *m != Method::GET || !READ_ALLOW.contains(&p.as_str()) {
                let (s, v) = send(&t, m.clone(), &uri, &[("authorization", &hr)], "{}", PEER).await;
                assert_eq!(s, StatusCode::FORBIDDEN, "read token reached {m} {p}: {v}");
                checked += 1;
            }
            if is_session_only(p) || p == "/api/v1/ws" || (*m != Method::GET && !RW_MUTATE.contains(&p.as_str())) {
                let (s, v) = send(&t, m.clone(), &uri, &[("authorization", &hw)], "{}", PEER).await;
                assert_eq!(s, StatusCode::FORBIDDEN, "rw token reached {m} {p}: {v}");
                checked += 1;
            }
            let reporter_allowed = (*m == Method::GET && p == "/api/v1/assurance/router")
                || (*m == Method::POST && REPORTER_ONLY_MUTATE.contains(&p.as_str()));
            if !reporter_allowed {
                let (s, v) = send(&t, m.clone(), &uri, &[("authorization", &hrep)], "{}", PEER).await;
                assert_eq!(s, StatusCode::FORBIDDEN, "reporter token reached {m} {p}: {v}");
                checked += 1;
            }
        }
        assert!(checked > 50, "{checked}");
        assert_eq!(t.app.audit.len(), 0, "refused token requests never reach a handler");
        // Verify Read and Rw explicitly receive 403 on POST /api/v1/assurance/observations
        assert_eq!(send(&t, Method::POST, "/api/v1/assurance/observations", &[("authorization", &hr)], "{}", PEER).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&t, Method::POST, "/api/v1/assurance/observations", &[("authorization", &hw)], "{}", PEER).await.0, StatusCode::FORBIDDEN);
        // export with identifiers: read refused, decided on the query too
        let (s, _) = send(&t, Method::GET, "/api/v1/system/config-backup/export?identifiers=1", &[("authorization", &hr)], "", PEER).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn read_tokens_read_and_rw_tokens_operate() {
        let t = setup("types");
        let (_, read) = t.app.tokens.create("r", TokenKind::Read, None).unwrap();
        let (_, rw) = t.app.tokens.create("w", TokenKind::Rw, None).unwrap();
        let h = |t: &str| format!("Bearer {t}");
        let at = r#"{"command":"AT+CSQ"}"#;
        assert_eq!(send(&t, Method::POST, "/api/v1/modem/at", &[("authorization", &h(&read))], at, PEER).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&t, Method::POST, "/api/v1/modem/at", &[("authorization", &h(&rw))], at, PEER).await.0, StatusCode::BAD_GATEWAY);
        for p in [
            "/api/v1/bootstrap",
            "/api/v1/metrics",
            "/api/v1/failover",
            "/api/v1/cellular/capabilities",
            "/api/v1/cellular/tower-finder",
            "/api/v1/vpn/cloudflared",
            "/api/v1/modem/at/classify?command=AT%2BCSQ",
        ] {
            assert_eq!(send(&t, Method::GET, p, &[("authorization", &h(&read))], "", PEER).await.0, StatusCode::OK, "{p}");
        }
        for denied in [
            "/api/v1/audit",
            "/api/v1/modem/secrets",
            "/api/v1/events",
            "/api/v1/notify",
            "/api/v1/dataplane/lan",
            "/api/v1/dataplane/firewall",
            "/api/v1/admin/access",
            "/api/v1/system/ota",
        ] {
            assert_eq!(
                send(&t, Method::GET, denied, &[("authorization", &h(&read))], "", PEER).await.0,
                StatusCode::FORBIDDEN,
                "read token must be denied {denied}"
            );
        }
        assert_eq!(send(&t, Method::GET, "/api/v1/audit", &[("authorization", &h(&rw))], "", PEER).await.0, StatusCode::OK);
        assert_eq!(send(&t, Method::GET, "/api/v1/modem/secrets", &[("authorization", &h(&rw))], "", PEER).await.0, StatusCode::OK);
        assert_eq!(send(&t, Method::GET, "/api/v1/events", &[("authorization", &h(&rw))], "", PEER).await.0, StatusCode::OK);
        assert_eq!(send(&t, Method::GET, "/api/v1/notify", &[("authorization", &h(&rw))], "", PEER).await.0, StatusCode::OK);
        assert_eq!(send(&t, Method::GET, "/api/v1/dataplane/lan", &[("authorization", &h(&rw))], "", PEER).await.0, StatusCode::OK);
        assert_eq!(send(&t, Method::GET, "/api/v1/dataplane/firewall", &[("authorization", &h(&rw))], "", PEER).await.0, StatusCode::OK);

        // Creating an rw token without expiresInDays via HTTP defaults to 90 days.
        let sess = t.auth.create_session().await.unwrap();
        let cookie = format!("qm_session={}", sess.token);
        let (s, v) = send(
            &t,
            Method::POST,
            "/api/v1/security/tokens",
            &[("cookie", &cookie), ("x-qm-csrf", &sess.csrf_token)],
            r#"{"name":"rw-default","kind":"rw"}"#,
            PEER,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let created_at = v["info"]["createdAt"].as_u64().unwrap();
        let expires_at = v["info"]["expiresAt"].as_u64().expect("rw token must default to 90d expiry");
        assert_eq!(expires_at - created_at, u64::from(crate::tokens::DEFAULT_RW_EXPIRY_DAYS) * 86_400);
    }

    #[tokio::test]
    async fn read_tokens_see_no_imei_home_location_or_tailscale_login_link() {
        use crate::paths::{TEST_ENV, TestSandbox};
        let sbx = TestSandbox::new("read-redaction");
        sbx.write_exec("/etc/init.d/tailscale", "#!/bin/sh\necho running\n");
        sbx.write_exec(
            "/bin/tailscale",
            r#"#!/bin/sh
echo '{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/s3cret","Peer":{}}'
"#,
        );
        TEST_ENV
            .scope(sbx.env(), async {
                let t = setup("redact");
                t.app.secrets.write().await.imei = "490154203237518".into();
                let (_, rd) = t.app.tokens.create("r", TokenKind::Read, None).unwrap();
                let (_, rw) = t.app.tokens.create("w", TokenKind::Rw, None).unwrap();
                let (rd, rw) = (format!("Bearer {rd}"), format!("Bearer {rw}"));

                let (_, v) = send(&t, Method::GET, "/api/v1/cellular/capabilities", &[("authorization", &rd)], "", PEER).await;
                assert_eq!(v["imei"], "•••••••••••7518");
                let (_, v) = send(&t, Method::GET, "/api/v1/cellular/capabilities", &[("authorization", &rw)], "", PEER).await;
                assert_eq!(v["imei"], "490154203237518");

                let (_, v) = send(&t, Method::GET, "/api/v1/network/lan", &[("authorization", &rd)], "", PEER).await;
                assert_eq!(v["tailscale"]["running"], true, "{v}");
                assert!(v["tailscale"]["loginUrl"].is_null() && !v.to_string().contains("s3cret"), "{v}");
                let (_, v) = send(&t, Method::GET, "/api/v1/network/lan", &[("authorization", &rw)], "", PEER).await;
                assert_eq!(v["tailscale"]["loginUrl"], "https://login.tailscale.com/a/s3cret");
            })
            .await;
    }

    #[tokio::test]
    async fn phy_capacity_stream_ends_with_its_credential() {
        use futures_util::StreamExt;
        use std::time::Duration;
        let t = setup("sse-lease");
        let sess = t.auth.create_session().await.unwrap();
        let other = t.auth.create_session().await.unwrap();
        let (info, tok) = t.app.tokens.create("r", TokenKind::Read, None).unwrap();
        let open = async |name: &'static str, value: String| {
            let mut req = Request::builder()
                .uri("/api/v1/dataplane/phy-capacity/stream")
                .header(name, value)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(SocketAddr::from((PEER, 40000))));
            let resp = tower::ServiceExt::oneshot(t.router.clone(), req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut s = resp.into_body().into_data_stream();
            let first = s.next().await.unwrap().unwrap();
            assert!(first.starts_with(b"event: phy_capacity"), "{first:?}");
            s
        };
        let drained = |mut s: axum::body::BodyDataStream| async move {
            tokio::time::timeout(Duration::from_secs(3), async { while s.next().await.is_some() {} }).await.is_ok()
        };
        let by_session = open("cookie", format!("qm_session={}", sess.token)).await;
        let by_token = open("authorization", format!("Bearer {tok}")).await;
        // Another session logging out ends neither.
        t.auth.revoke_session(&other.token).await;
        let mut by_session = by_session;
        assert!(
            !matches!(tokio::time::timeout(Duration::from_millis(300), by_session.next()).await, Ok(None)),
            "an unrelated logout ended the stream"
        );
        t.auth.revoke_session(&sess.token).await;
        assert!(drained(by_session).await, "stream outlived logout");
        t.app.tokens.revoke(&info.id).unwrap();
        assert!(drained(by_token).await, "stream outlived token revocation");
    }

    #[tokio::test]
    async fn sessions_and_tokens_are_not_confusable() {
        let t = setup("confuse");
        let sess = t.auth.create_session().await.unwrap();
        let (_, tok) = t.app.tokens.create("x", TokenKind::Rw, None).unwrap();
        // an API token in the session cookie is not a session
        let c = format!("qm_session={tok}");
        assert_eq!(send(&t, Method::GET, "/api/v1/bootstrap", &[("cookie", &c)], "", PEER).await.0, StatusCode::UNAUTHORIZED);
        // a session token dressed as an API token is not a token
        let fake = format!("Bearer qmt_{}", &sess.token[..16]);
        assert_eq!(send(&t, Method::GET, "/api/v1/bootstrap", &[("authorization", &fake)], "", PEER).await.0, StatusCode::UNAUTHORIZED);
        // a bad API token does not fall back to a valid session cookie
        let bad = format!("Bearer qmt_{}_{}", "0".repeat(16), "0".repeat(64));
        let sc = format!("qm_session={}", sess.token);
        assert_eq!(send(&t, Method::GET, "/api/v1/bootstrap", &[("authorization", &bad), ("cookie", &sc)], "", PEER).await.0, StatusCode::UNAUTHORIZED);
        // a session lives in the HttpOnly cookie only: the same value in the
        // Authorization header or the query string is not a credential
        let sb = format!("Bearer {}", sess.token);
        assert_eq!(send(&t, Method::GET, "/api/v1/bootstrap", &[("authorization", &sb)], "", PEER).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&t, Method::GET, &format!("/api/v1/bootstrap?token={}", sess.token), &[], "", PEER).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&t, Method::GET, "/api/v1/bootstrap", &[("cookie", &sc)], "", PEER).await.0, StatusCode::OK);
        let at = r#"{"command":"AT+CSQ"}"#;
        assert_eq!(send(&t, Method::POST, "/api/v1/modem/at", &[("authorization", &sb)], at, PEER).await.0, StatusCode::UNAUTHORIZED);
        // every mutation from a session needs the CSRF header, and the right one
        assert_eq!(send(&t, Method::POST, "/api/v1/modem/at", &[("cookie", &sc), ("x-qm-csrf", "0000")], at, PEER).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&t, Method::POST, "/api/v1/modem/at", &[("cookie", &sc)], at, PEER).await.0, StatusCode::FORBIDDEN);
        // garbage in Authorization does not exempt a cookie session from CSRF
        assert_eq!(send(&t, Method::POST, "/api/v1/modem/at", &[("cookie", &sc), ("authorization", "Bearer nope")], at, PEER).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&t, Method::POST, "/api/v1/modem/at", &[("cookie", &sc), ("x-qm-csrf", &sess.csrf_token)], at, PEER).await.0, StatusCode::BAD_GATEWAY);
        // a valid token is accepted
        assert_eq!(send(&t, Method::GET, "/api/v1/bootstrap", &[("authorization", &format!("Bearer {tok}"))], "", PEER).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn failed_token_auth_is_rate_limited_and_audited() {
        let t = setup("rl");
        let (_, tok) = t.app.tokens.create("x", TokenKind::Read, None).unwrap();
        let bad = format!("Bearer qmt_{}_{}", "1".repeat(16), "2".repeat(64));
        let attacker = [192, 168, 224, 77];
        let mut statuses = Vec::new();
        for _ in 0..12 {
            statuses.push(send(&t, Method::GET, "/api/v1/bootstrap", &[("authorization", &bad)], "", attacker).await.0);
        }
        assert!(statuses[..10].iter().all(|s| *s == StatusCode::UNAUTHORIZED), "{statuses:?}");
        assert_eq!(statuses[11], StatusCode::TOO_MANY_REQUESTS);
        let good = format!("Bearer {tok}");
        assert_eq!(send(&t, Method::GET, "/api/v1/bootstrap", &[("authorization", &good)], "", attacker).await.0, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(send(&t, Method::GET, "/api/v1/bootstrap", &[("authorization", &good)], "", PEER).await.0, StatusCode::OK);
        let (failed, _) = t.app.audit.auth_failures();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].peer, "192.168.224.77");
        assert!(failed[0].count >= 10);
        assert_eq!(t.app.audit.len(), 0, "auth failures never enter the entry ring");
        assert!(!format!("{failed:?}").contains("2222222222"), "presented token never logged");
    }

    #[tokio::test]
    async fn audit_redacts_secret_bodies_end_to_end() {
        let t = setup("redact");
        let sess = t.auth.create_session().await.unwrap();
        let sc = format!("qm_session={}", sess.token);
        let hdr = [("cookie", sc.as_str()), ("x-qm-csrf", sess.csrf_token.as_str())];
        let body = r#"{"currentPassword":"Sup3rSecret!","newPassword":"An0therSecret!"}"#;
        let _ = send(&t, Method::POST, "/api/v1/system/password", &hdr, body, PEER).await;
        let imei = r#"{"imei":"356938035643809","password":"Sup3rSecret!","applyNow":false}"#;
        let _ = send(&t, Method::POST, "/api/v1/modem/imei", &hdr, imei, PEER).await;
        let smtp = r#"{"smtpSender":"a@example.com","smtpPassword":"gmail-app-pass","smtpRecipient":"b@example.com"}"#;
        // a malformed body (unknown shape) still gets logged redacted; no fs side effect when the handler rejects it
        let _ = send(&t, Method::POST, "/api/v1/modem/at", &hdr, &format!("{{\"command\":\"AT+EGMR=1,7,\\\"356938035643809\\\"\",\"x\":{smtp}}}"), PEER).await;
        // dangerous AT from a session: 428 without confirm; the log keeps names/class, not arguments
        let (s, v) = send(&t, Method::POST, "/api/v1/modem/at", &hdr, r#"{"command":"AT+CPIN=\"4321\";+CFUN=0"}"#, PEER).await;
        assert_eq!(s, StatusCode::PRECONDITION_REQUIRED, "{v}");
        assert_eq!(v["classification"]["class"], "dangerous");
        let all = serde_json::to_string(&t.app.audit.query(&Default::default())).unwrap();
        assert!(all.contains("at_cmds=+CPIN=<redacted>;+CFUN=0"), "{all}");
        assert!(!all.contains("4321"), "{all}");
        for secret in ["Sup3rSecret", "An0therSecret", "356938035643809", "gmail-app-pass", &sess.token[..], &sess.csrf_token[..]] {
            assert!(!all.contains(secret), "{secret} leaked: {all}");
        }
        assert!(all.contains("/api/v1/system/password") && all.contains("/api/v1/modem/imei"));
    }

    #[tokio::test]
    async fn route_auth_policy_gate() {
        use crate::{
            auth::now_secs,
            paths::{TEST_ENV, TestSandbox},
            totp::{
                TOTP_HEADER, TOTP_STATE_PATH, TotpAlgorithm, TotpConfig, base32_encode, format_totp,
                is_step_up_required_path, totp_code_at,
            },
        };

        let sbx = TestSandbox::new("route-auth-policy-gate");
        TEST_ENV
            .scope(sbx.env(), async {
                let state_dir = sbx.root.join("state");
                std::fs::create_dir_all(&state_dir).unwrap();
                let auth = AuthStore::new(state_dir.join("sessions"));
                let app = AppState::for_tests(state_dir, auth.clone());
                let ctx = HttpCtx {
                    app: app.clone(),
                    enforce_uhttpd_loopback: true,
                };
                let t = T {
                    router: build_router(ctx),
                    app,
                    auth,
                };

                let routes: Vec<(Method, String)> = declared_routes()
                    .into_iter()
                    .filter(|(_, p)| p.starts_with("/api/v1/"))
                    .collect();
                assert!(routes.len() > 80, "expected > 80 /api/v1/* routes, found {}", routes.len());

                let public = [
                    "/api/v1/auth/status",
                    "/api/v1/auth/login",
                    "/api/v1/public/preview",
                ];
                let protected: Vec<&(Method, String)> = routes
                    .iter()
                    .filter(|(_, p)| !public.contains(&p.as_str()))
                    .collect();
                assert!(protected.len() > 75, "expected > 75 protected routes, found {}", protected.len());

                // 1. Unauthenticated rejection: every protected /api/v1/* route must return 401
                //    when called with no session cookie and no Bearer token.
                for (m, p) in &protected {
                    let uri = p.replace("{id}", "0123456789abcdef").replace("{iccid}", "8901260000000000000");
                    let body = if *m == Method::GET { "" } else { "{}" };
                    let (status, v) = send(&t, m.clone(), &uri, &[], body, PEER).await;
                    assert_eq!(
                        status,
                        StatusCode::UNAUTHORIZED,
                        "unauthenticated {m} {p} must return 401, got {status}: {v}"
                    );
                }

                // 2. TokenKind::Read write-rejection: every non-GET protected /api/v1/* route
                //    must return 403 when called with a valid Read Bearer token.
                let (_, read_tok) = t.app.tokens.create("gate-reader", TokenKind::Read, None).unwrap();
                let read_auth = format!("Bearer {read_tok}");
                let mut write_routes = 0usize;
                for (m, p) in &protected {
                    if *m == Method::GET {
                        continue;
                    }
                    write_routes += 1;
                    let uri = p.replace("{id}", "0123456789abcdef").replace("{iccid}", "8901260000000000000");
                    let (status, v) =
                        send(&t, m.clone(), &uri, &[("authorization", &read_auth)], "{}", PEER).await;
                    assert_eq!(
                        status,
                        StatusCode::FORBIDDEN,
                        "TokenKind::Read reached mutating {m} {p}: {status} {v}"
                    );
                }
                assert!(write_routes > 40, "expected > 40 mutating routes, found {write_routes}");

                // 3. CSRF enforcement on session mutations: middleware checks constant-time
                //    `x-qm-csrf` matching `session.csrf_token` on every mutating method.
                let sess = t.auth.create_session().await.unwrap();
                let cookie = format!("qm_session={}", sess.token);
                for (m, p) in &protected {
                    if *m == Method::GET {
                        continue;
                    }
                    let uri = p.replace("{id}", "0123456789abcdef").replace("{iccid}", "8901260000000000000");
                    // Missing x-qm-csrf must be rejected with 403 before any handler runs.
                    let (status, v) =
                        send(&t, m.clone(), &uri, &[("cookie", &cookie)], "{}", PEER).await;
                    assert_eq!(
                        status,
                        StatusCode::FORBIDDEN,
                        "session {m} {p} without x-qm-csrf must return 403, got {status}: {v}"
                    );
                    assert_eq!(v["error"], "CSRF check failed", "{m} {p}: {v}");
                }
                // Mismatched x-qm-csrf (even with cross-site Origin/Sec-Fetch-Site) must also fail.
                for (m, p) in [
                    (Method::POST, "/api/v1/security/tokens"),
                    (Method::DELETE, "/api/v1/security/tokens/0123456789abcdef"),
                    (Method::POST, "/api/v1/modem/refresh"),
                    (Method::PUT, "/api/v1/dataplane/lan"),
                ] {
                    let (status, v) = send(
                        &t,
                        m.clone(),
                        p,
                        &[
                            ("cookie", &cookie),
                            ("x-qm-csrf", "wrong-csrf-token"),
                            ("origin", "https://evil.example"),
                            ("sec-fetch-site", "cross-site"),
                        ],
                        "{}",
                        PEER,
                    )
                    .await;
                    assert_eq!(
                        status,
                        StatusCode::FORBIDDEN,
                        "session {m} {p} with mismatched x-qm-csrf must return 403, got {status}: {v}"
                    );
                    assert_eq!(v["error"], "CSRF check failed", "{m} {p}: {v}");
                }

                // 4. TOTP step-up enforcement: arm TOTP in the sandbox with a known secret and
                //    verify every destructive step-up route rejects missing X-CellCore-Totp with
                //    exact JSON `{"status":"error","error":"totp_required"}` and passes the TOTP
                //    gate when a valid X-CellCore-Totp code is presented.
                let secret = b"12345678901234567890";
                let arm_totp = || {
                    let cfg = TotpConfig {
                        enabled: true,
                        pending: false,
                        secret_b32: base32_encode(secret),
                        algorithm: TotpAlgorithm::Sha1,
                        digits: 6,
                        period_secs: 30,
                        last_used_step: None,
                        recovery_code_hashes: Vec::new(),
                        enrolled_at: Some(now_secs()),
                    };
                    sbx.write(TOTP_STATE_PATH, serde_json::to_vec_pretty(&cfg).unwrap());
                };
                arm_totp();

                let expected_totp_err = serde_json::json!({
                    "status": "error",
                    "error": "totp_required",
                });
                // Bodies the handlers refuse, so passing the gate changes nothing.
                let step_up_routes = [
                    ("/api/v1/modem/imei", "{}"),
                    ("/api/v1/modem/at", "{}"),
                    ("/api/v1/system/firmware-ab/flash", "{}"),
                    ("/api/v1/system/firmware-ab/switch", r#"{"slot":"invalid"}"#),
                    ("/api/v1/admin/access/keys", "{}"),
                    ("/api/v1/admin/access/dropbear", "[]"),
                    ("/api/v1/system/ota", r#"{"action":"invalid"}"#),
                    ("/api/v1/security/tokens", "{}"),
                    ("/api/v1/vpn/tailscale/login", "[]"),
                    ("/api/v1/vpn/tailscale/settings", "[]"),
                    ("/api/v1/vpn/cloudflared/config", "[]"),
                ];
                assert_eq!(
                    step_up_routes.map(|(p, _)| p).iter().collect::<std::collections::BTreeSet<_>>(),
                    crate::totp::STEP_UP_POST_PATHS.iter().collect(),
                    "every step-up route is exercised here"
                );
                let mut live_step_up_checked = 0usize;
                for (path, body) in step_up_routes {
                    assert!(
                        is_step_up_required_path(&Method::POST, path, None),
                        "TOTP step-up policy must cover POST {path}"
                    );
                    assert!(
                        routes.iter().any(|(m, p)| *m == Method::POST && p == path),
                        "step-up policy names {path}, which is not a real POST route"
                    );

                    // Fresh un-elevated session + valid CSRF + NO X-CellCore-Totp -> 403 totp_required.
                    let step_sess = t.auth.create_session().await.unwrap();
                    let step_cookie = format!("qm_session={}", step_sess.token);
                    let (status, v) = send(
                        &t,
                        Method::POST,
                        path,
                        &[("cookie", &step_cookie), ("x-qm-csrf", &step_sess.csrf_token)],
                        body,
                        PEER,
                    )
                    .await;
                    assert_eq!(
                        status,
                        StatusCode::FORBIDDEN,
                        "armed TOTP must reject POST {path} without {TOTP_HEADER}: {v}"
                    );
                    assert_eq!(
                        v, expected_totp_err,
                        "POST {path} without {TOTP_HEADER} returned wrong body: {v}"
                    );

                    // Reset last_used_step so each route independently exercises header verification
                    // (without relying on cached session elevation or hitting replay rejection).
                    arm_totp();
                    let code = format_totp(
                        totp_code_at(secret, now_secs(), 30, 6, TotpAlgorithm::Sha1),
                        6,
                    );
                    let (status, v) = send(
                        &t,
                        Method::POST,
                        path,
                        &[
                            ("cookie", &step_cookie),
                            ("x-qm-csrf", &step_sess.csrf_token),
                            (TOTP_HEADER, &code),
                        ],
                        body,
                        PEER,
                    )
                    .await;
                    assert!(
                        !(status == StatusCode::FORBIDDEN && v["error"] == "totp_required"),
                        "POST {path} with valid {TOTP_HEADER} must pass TOTP gate, got {status}: {v}"
                    );
                    assert_ne!(
                        status,
                        StatusCode::UNAUTHORIZED,
                        "POST {path} with valid session + {TOTP_HEADER} must not 401: {v}"
                    );
                    live_step_up_checked += 1;
                }
                assert_eq!(live_step_up_checked, step_up_routes.len());

                // The export needs step-up only when it carries raw secrets.
                const EXPORT: &str = "/api/v1/system/config-backup/export";
                let exp_sess = t.auth.create_session().await.unwrap();
                let exp_cookie = format!("qm_session={}", exp_sess.token);
                let h = [("cookie", exp_cookie.as_str())];
                assert_eq!(send(&t, Method::GET, EXPORT, &h, "", PEER).await.0, StatusCode::OK);
                let secrets = format!("{EXPORT}?%73ecrets=1");
                let (status, v) = send(&t, Method::GET, &secrets, &h, "", PEER).await;
                assert_eq!((status, v), (StatusCode::FORBIDDEN, expected_totp_err.clone()));

                // Wrong codes over HTTP end in 429 with a machine-readable wait,
                // on every path that takes a code.
                arm_totp();
                // New recovery codes: a code is asked for even in a session, and they replace the old ones.
                let codes_uri = "/api/v1/auth/totp/recovery-codes";
                let sess = [h[0], ("x-qm-csrf", exp_sess.csrf_token.as_str())];
                assert_eq!(send(&t, Method::POST, codes_uri, &sess, r#"{"code":"000000"}"#, PEER).await.0, StatusCode::FORBIDDEN);
                let code = format_totp(totp_code_at(secret, now_secs(), 30, 6, TotpAlgorithm::Sha1), 6);
                let (status, v) = send(&t, Method::POST, codes_uri, &sess, &serde_json::json!({ "code": code }).to_string(), PEER).await;
                assert_eq!(status, StatusCode::OK, "{v}");
                let first = v["recoveryCodes"][0].as_str().unwrap().to_string();
                assert_eq!(v["recoveryCodes"].as_array().unwrap().len(), 8);
                let one = serde_json::json!({ "code": first }).to_string();
                assert_eq!(send(&t, Method::POST, "/api/v1/auth/totp/verify", &sess, &one, PEER).await.0, StatusCode::OK);
                assert_eq!(send(&t, Method::POST, "/api/v1/auth/totp/verify", &sess, &one, PEER).await.0, StatusCode::FORBIDDEN, "used once");
                // A right code clears the wrong ones counted so far.
                let two = serde_json::json!({ "code": v["recoveryCodes"][1] }).to_string();
                assert_eq!(send(&t, Method::POST, "/api/v1/auth/totp/verify", &sess, &two, PEER).await.0, StatusCode::OK);
                crate::totp::clear_all_elevated();
                arm_totp();
                for _ in 0..5 {
                    let (status, v) =
                        send(&t, Method::GET, &secrets, &[h[0], (TOTP_HEADER, "WRONG-CODE")], "", PEER).await;
                    assert_eq!((status, v), (StatusCode::FORBIDDEN, expected_totp_err.clone()));
                }
                let code = format_totp(totp_code_at(secret, now_secs(), 30, 6, TotpAlgorithm::Sha1), 6);
                let body = serde_json::json!({ "code": code }).to_string();
                let csrf = ("x-qm-csrf", exp_sess.csrf_token.as_str());
                for (m, uri, hdrs, body) in [
                    (Method::GET, secrets.as_str(), vec![h[0], (TOTP_HEADER, code.as_str())], ""),
                    (Method::POST, "/api/v1/auth/totp/verify", vec![h[0], csrf], body.as_str()),
                    (Method::POST, "/api/v1/auth/totp/disable", vec![h[0], csrf], body.as_str()),
                    (Method::POST, "/api/v1/auth/totp/recovery-codes", vec![h[0], csrf], body.as_str()),
                ] {
                    let (status, v) = send(&t, m, uri, &hdrs, body, PEER).await;
                    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{uri}: {v}");
                    assert_eq!(v["code"], "totp_locked", "{uri}");
                    assert!((1..=30).contains(&v["retryAfterSecs"].as_u64().unwrap()), "{uri}: {v}");
                }
                // Nothing else is locked: the session still works.
                assert_eq!(send(&t, Method::GET, EXPORT, &h, "", PEER).await.0, StatusCode::OK);
            })
            .await;
    }
}
