use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn proxy_rejects_traversal_and_foreign_paths() {
    for ok in ["/ubus", "/ubus/", "/cgi-bin/luci", "/cgi-bin/luci/admin/status", "/luci-static/bootstrap/cascade.css"] {
        assert!(proxy_path_allowed(ok), "{ok}");
    }
    for bad in [
        "/luci-static/../cgi-bin/cgi-exec",
        "/luci-static/%2e%2e/cgi-bin/cgi-exec",
        "/luci-static/%2E%2e/cgi-bin/x",
        "/cgi-bin/luci/../cgi-backup",
        "/cgi-bin/luci/%2e%2e%2fcgi-download",
        "/cgi-bin/luci/./admin",
        "/cgi-bin/luci//admin",
        "/luci-static/a%5c..%5cb",
        "/luci-static/bad%zz",
        "/luci-static/%00",
        "/cgi-bin/cgi-exec",
        "/ubusx",
    ] {
        assert!(!proxy_path_allowed(bad), "{bad}");
    }
}

#[test]
fn static_never_serves_cgi_sources() {
    assert!(static_path_allowed("/assets/index-abc.js"));
    assert!(static_path_allowed("/"));
    assert!(!static_path_allowed("/cgi-bin/quecmanager/at_cmd.sh"));
    assert!(!static_path_allowed("/CGI-BIN/luci"));
    assert!(!static_path_allowed("/cgi%2dbin/quecmanager/x.sh"));
    assert!(!static_path_allowed("/assets/%2e%2e/cgi-bin/x"));
}

#[test]
fn per_ip_cap_and_reserved_slots() {
    let limits = ConnLimits { max_conns: 10, max_per_ip: 6, reserved: 4, light_client: 2, ..ConnLimits::default() };
    let t = Arc::new(ConnTracker::new(limits));
    let attacker: std::net::IpAddr = "192.168.224.50".parse().unwrap();
    let owner: std::net::IpAddr = "192.168.224.10".parse().unwrap();
    let mut held: Vec<ConnGuard> = (0..6).filter_map(|_| t.admit_peer(attacker)).collect();
    assert_eq!(held.len(), 6, "attacker reaches only the reserve boundary / per-IP cap");
    assert!(t.admit_peer(attacker).is_none(), "per-IP cap");
    let second: std::net::IpAddr = "192.168.224.51".parse().unwrap();
    held.extend((0..6).filter_map(|_| t.admit_peer(second)));
    // second heavy client is held out of the reserved slots
    assert_eq!(held.len(), 6 + 2);
    // the owner still gets in on a reserved slot
    let o1 = t.admit_peer(owner).expect("owner admitted");
    let o2 = t.admit_peer(owner).expect("owner admitted");
    assert!(t.admit_peer(owner).is_none(), "global cap");
    drop((o1, o2));
    held.clear();
    assert!(t.admit_peer(attacker).is_some(), "slots released on drop");
}

#[test]
fn tls_pair_switches_to_acme_and_tracks_key_changes() {
    let dir = std::env::temp_dir().join(format!("qm-tls-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let (ac, ak, sc, sk, fc, fk) = (
        p("fullchain.pem"),
        p("privkey.pem"),
        p("cellcore.pem"),
        p("cellcore.key"),
        p("uhttpd.crt"),
        p("uhttpd.key"),
    );
    let src = TlsSources {
        acme_cert: &ac,
        acme_key: &ak,
        self_cert: &sc,
        self_key: &sk,
        fallback_cert: &fc,
        fallback_key: &fk,
    };
    fs::write(&fc, "c").unwrap();
    fs::write(&fk, "k").unwrap();
    let (c0, k0) = resolve_tls_pair(&src);
    assert_eq!(c0, PathBuf::from(&fc));
    let fp0 = tls_fingerprint(&c0, &k0);
    // ACME cert alone (key not yet written) must not produce a mismatched pair
    fs::write(&ac, "acme").unwrap();
    assert_eq!(resolve_tls_pair(&src).0, PathBuf::from(&fc));
    fs::write(&ak, "acmekey").unwrap();
    let (c1, k1) = resolve_tls_pair(&src);
    assert_eq!((c1.clone(), k1.clone()), (PathBuf::from(&ac), PathBuf::from(&ak)));
    let fp1 = tls_fingerprint(&c1, &k1);
    assert_ne!(fp0, fp1);
    // key-only rotation changes the fingerprint
    fs::write(&ak, "acmekey-rotated-longer").unwrap();
    assert_ne!(fp1, tls_fingerprint(&c1, &k1));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ensure_tls_pair_generates_valid_ecdsa_self_signed_cert() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("cc-tls-gen-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let (ac, ak, sc, sk, fc, fk) = (
        p("acme/fullchain.pem"),
        p("acme/privkey.pem"),
        p("tls/cert.pem"),
        p("tls/key.pem"),
        p("uhttpd.crt"),
        p("uhttpd.key"),
    );
    let src = TlsSources {
        acme_cert: &ac,
        acme_key: &ak,
        self_cert: &sc,
        self_key: &sk,
        fallback_cert: &fc,
        fallback_key: &fk,
    };
    let (cert, key) = ensure_tls_pair(&src, Some("192.168.225.1")).expect("generate self-signed cert");
    assert_eq!(cert, PathBuf::from(&sc));
    assert_eq!(key, PathBuf::from(&sk));
    assert!(load_tls_config(&cert, &key).is_ok(), "generated cert must load in rustls");
    assert_eq!(cert_key_kind_pem_file(&cert), CertKeyKind::EcP384, "bootstrap cert must be P-384");
    let text = std::process::Command::new("openssl")
        .args(["x509", "-noout", "-text", "-in"])
        .arg(&cert)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&text.stdout).contains("ecdsa-with-SHA384"),
        "bootstrap cert must be signed with SHA-384"
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn certificate_key_kind_is_read_from_the_spki() {
    let dir = std::env::temp_dir().join(format!("cc-tls-kind-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let make = |name: &str, args: &[&str]| -> PathBuf {
        let cert = dir.join(format!("{name}.crt"));
        let ok = std::process::Command::new("openssl")
            .args(["req", "-x509", "-nodes", "-days", "2", "-subj", "/CN=t", "-newkey"])
            .args(args)
            .arg("-keyout")
            .arg(dir.join(format!("{name}.key")))
            .arg("-out")
            .arg(&cert)
            .output()
            .unwrap();
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
        cert
    };
    assert_eq!(cert_key_kind_pem_file(&make("rsa", &["rsa:2048"])), CertKeyKind::Rsa(2048));
    assert_eq!(CertKeyKind::Rsa(2048).label(), "RSA-2048");
    assert_eq!(
        cert_key_kind_pem_file(&make("p256", &["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"])),
        CertKeyKind::EcP256
    );
    assert_eq!(
        cert_key_kind_pem_file(&make("p384", &["ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"])),
        CertKeyKind::EcP384
    );
    assert_eq!(cert_key_kind_pem_file(&make("ed", &["ed25519"])), CertKeyKind::Ed25519);
    assert_eq!(cert_key_kind_pem_file(&dir.join("missing.crt")), CertKeyKind::Unknown);
    assert_eq!(cert_key_kind_der(&[0x30, 0x03, 0x02, 0x01, 0x00]), CertKeyKind::Unknown);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn key_exchange_prefers_x25519_and_p384_certificates_can_sign() {
    let provider = rustls::crypto::ring::default_provider();
    assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::X25519);
    assert!(
        provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .any(|(s, _)| *s == rustls::SignatureScheme::ECDSA_NISTP384_SHA384)
    );
}

async fn spawn_test_server(limits: ConnLimits) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new()
        .route("/ping", get(|| async { "pong" }))
        .route("/echo", post(|body: String| async move { body }))
        .layer(axum::middleware::from_fn(body_deadline_middleware));
    let slots = Arc::new(ConnTracker::new(limits));
    tokio::spawn(accept_loop(listener, slots, move |stream, peer, permit| {
        let r = router.clone();
        async move {
            let _p = permit;
            serve_connection_with(stream, r, peer, limits, false).await;
        }
    }));
    addr
}

async fn closed_within(s: &mut tokio::net::TcpStream, within: Duration) -> bool {
    let mut b = [0u8; 64];
    matches!(tokio::time::timeout(within, s.read(&mut b)).await, Ok(Ok(0)) | Ok(Err(_)))
}

#[tokio::test]
async fn idle_connections_are_closed_and_capped() {
    let limits = ConnLimits {
        max_conns: 2,
        max_per_ip: 2,
        reserved: 0,
        handshake: Duration::from_millis(300),
        header_read: Duration::from_millis(300),
        ..ConnLimits::default()
    };
    let addr = spawn_test_server(limits).await;
    let mut a = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut b = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // over the cap: closed immediately
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    assert!(closed_within(&mut c, Duration::from_millis(200)).await, "connection over cap not closed");
    // idle connections that never send headers are closed by the timeout
    assert!(closed_within(&mut a, Duration::from_secs(3)).await, "idle connection held open");
    assert!(closed_within(&mut b, Duration::from_secs(3)).await, "idle connection held open");
    // slots are released: a real request now works
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut d = tokio::net::TcpStream::connect(addr).await.unwrap();
    d.write_all(b"GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut resp = String::new();
    tokio::time::timeout(Duration::from_secs(3), d.read_to_string(&mut resp)).await.unwrap().unwrap();
    assert!(resp.starts_with("HTTP/1.1 200") && resp.ends_with("pong"), "{resp}");
}

#[tokio::test]
async fn slow_request_body_is_cut_off() {
    let addr = spawn_test_server(ConnLimits::default()).await;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc").await.unwrap();
    // trickle nothing more: the streamed body hits its deadline, the
    // handler fails and the connection slot is released
    let mut resp = String::new();
    let t0 = std::time::Instant::now();
    let _ = tokio::time::timeout(Duration::from_secs(25), s.read_to_string(&mut resp)).await;
    assert!(t0.elapsed() < Duration::from_secs(20), "slow body held the connection {:?}", t0.elapsed());
    assert!(!resp.starts_with("HTTP/1.1 200"), "{resp:?}");
}

#[test]
fn upload_deadline_scales_with_size_and_is_capped() {
    assert_eq!(upload_body_deadline(0), BODY_DEADLINE);
    // 32 MiB at the minimum rate: 256 s on top of the generic deadline
    assert_eq!(upload_body_deadline(32 * 1024 * 1024), Duration::from_secs(15 + 256));
    assert_eq!(upload_body_deadline(u64::MAX / 2), BODY_DEADLINE_LARGE);
    // the 4.1.1 failure: 32 MiB in 15 s needed >= 18 Mbit/s
    assert!(upload_body_deadline(32 * 1024 * 1024) > Duration::from_secs(250));
}

#[tokio::test]
async fn deadline_body_passes_data_and_errors_after_deadline() {
    let ok = body_with_deadline(Body::from("hello"), tokio::time::Instant::now() + Duration::from_secs(5));
    assert_eq!(axum::body::to_bytes(ok, 100).await.unwrap(), "hello");
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(1);
    let slow = Body::from_stream(futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|v| (v, rx)) }));
    let wrapped = body_with_deadline(slow, tokio::time::Instant::now() + Duration::from_millis(100));
    tx.send(Ok("a".into())).await.unwrap();
    let t0 = std::time::Instant::now();
    assert!(axum::body::to_bytes(wrapped, 100).await.is_err());
    assert!(t0.elapsed() < Duration::from_secs(1));
    drop(tx);
}

// ---------- LuCI/ubus proxy behind QM auth (mock upstream) ----------

struct MockUpstream {
    hits: Arc<std::sync::Mutex<Vec<(String, String, String)>>>,
}

async fn mock_upstream() -> MockUpstream {
    let hits: Arc<std::sync::Mutex<Vec<(String, String, String)>>> = Default::default();
    let h = Arc::clone(&hits);
    let app = Router::new().fallback(move |req: Request| {
        let h = Arc::clone(&h);
        async move {
            let path = req.uri().path().to_string();
            let cookie = req.headers().get(header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let body = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
            h.lock().unwrap().push((path, String::from_utf8_lossy(&body).into_owned(), cookie));
            "upstream-ok"
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _ = LUCI_UPSTREAM_OVERRIDE.set(addr.to_string());
    assert_eq!(LUCI_UPSTREAM_OVERRIDE.get(), Some(&addr.to_string()), "one mock upstream per test binary");
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    MockUpstream { hits }
}

fn test_router() -> (Router, crate::auth::AuthStore) {
    let dir = std::env::temp_dir().join(format!("qm-proxy-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let auth = crate::auth::AuthStore::new(dir.join("sessions"));
    let app = AppState::for_tests(dir, auth.clone());
    let ctx = HttpCtx {
        app,
        proxy: Client::builder(TokioExecutor::new()).build_http(),
        enforce_uhttpd_loopback: true,
    };
    (build_router(ctx), auth)
}

async fn send(router: &Router, method: Method, uri: &str, headers: &[(&str, &str)], body: &str) -> Response {
    let mut b = axum::http::Request::builder().method(method).uri(uri).header(header::HOST, "192.168.224.1");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b.body(Body::from(body.to_string())).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 168, 224, 50], 40000))));
    tower::ServiceExt::oneshot(router.clone(), req).await.unwrap()
}

#[tokio::test]
async fn over_long_static_paths_are_4xx_not_500() {
    let (router, _auth) = test_router();
    for uri in [
        format!("/{}", "a/".repeat(5000)),
        format!("/{}", "a/".repeat(600)),
        format!("/{}", "b".repeat(300)),
        format!("/assets/{}.js", "c".repeat(1000)),
    ] {
        let st = send(&router, Method::GET, &uri, &[], "").await.status();
        assert!(
            st == StatusCode::NOT_FOUND || st == StatusCode::URI_TOO_LONG,
            "GET of a {}-byte path: {st}",
            uri.len()
        );
    }
}

#[tokio::test]
async fn luci_proxy_disabled_by_default() {
    let (router, auth) = test_router();
    let sess = auth.create_session().await.unwrap();
    let qm = format!("qm_session={}", sess.token);
    for (m, uri) in [
        (Method::GET, "/cgi-bin/luci"),
        (Method::GET, "/cgi-bin/luci/"),
        (Method::GET, "/luci-static/bootstrap/cascade.css"),
        (Method::POST, "/ubus"),
    ] {
        // Unauthenticated
        let r = send(&router, m.clone(), uri, &[], "").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "unauth {m} {uri}");
        // Even authenticated
        let r = send(&router, m.clone(), uri, &[("cookie", qm.as_str())], "").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "auth {m} {uri}");
    }
}

#[tokio::test]
async fn auth_status_rejects_luci_referer_and_allows_spa() {
    let (router, auth) = test_router();
    let sess = auth.create_session().await.unwrap();
    let qm = format!("qm_session={}", sess.token);

    // Normal CellCore SPA request succeeds and returns csrfToken
    let ok_resp = send(
        &router,
        Method::GET,
        "/api/v1/auth/status",
        &[("cookie", qm.as_str()), ("referer", "https://192.168.224.1/")],
        "",
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(ok_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(ok_body["authenticated"], true);
    assert!(ok_body["csrfToken"].as_str().is_some());

    // Referer from LuCI is refused with 403
    for bad_ref in [
        "https://192.168.224.1/cgi-bin/luci",
        "https://192.168.224.1/cgi-bin/luci/admin/status",
        "https://192.168.224.1/CGI-BIN/LUCI/",
        "https://192.168.224.1/luci-static/bootstrap/x.html",
    ] {
        let r = send(
            &router,
            Method::GET,
            "/api/v1/auth/status",
            &[("cookie", qm.as_str()), ("referer", bad_ref)],
            "",
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "referer={bad_ref}");
    }
}

#[tokio::test]
async fn h2_idle_connection_is_closed_after_idle_timeout() {
    let limits = ConnLimits {
        max_conns: 2,
        max_per_ip: 2,
        reserved: 0,
        h2_keep_alive_interval: Duration::from_secs(10),
        h2_keep_alive_timeout: Duration::from_secs(5),
        h2_idle_timeout: Duration::from_millis(200),
        ..ConnLimits::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new().route("/ping", get(|| async { "pong" }));
    let slots = Arc::new(ConnTracker::new(limits));
    let slots_srv = Arc::clone(&slots);
    tokio::spawn(accept_loop(listener, slots_srv, move |stream, peer, permit| {
        let r = router.clone();
        async move {
            let _p = permit;
            serve_connection_with(stream, r, peer, limits, true).await;
        }
    }));

    // Connect and send the HTTP/2 client connection preface + empty SETTINGS frame,
    // then sit idle without sending any requests.
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
    s.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap(); // empty SETTINGS frame

    // Drain server frames until EOF; the idle watchdog must close the H2 connection.
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = [0u8; 256];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(closed, "idle HTTP/2 connection was not closed after h2_idle_timeout");
}

#[tokio::test]
async fn luci_and_ubus_require_a_cellcore_session() {
    LUCI_PROXY_ENABLED_TEST_OVERRIDE
        .scope(true, async {
            let up = mock_upstream().await;
            let (router, auth) = test_router();
            let login = r#"{"jsonrpc":"2.0","id":1,"method":"call","params":["00000000000000000000000000000000","session","login",{"username":"root","password":"x"}]}"#;
            let batch = format!("[{login},{login}]");
            let dup = r#"{"method":"call","params":["0123456789abcdef0123456789abcdef","uci","get",{}],"params":["00000000000000000000000000000000","session","login",{}]}"#;
            let nul = r#"{"method":"call","params":["00000000000000000000000000000000","session","login",{"username":"root\u0000x","password":"x"}]}"#;
            const FAKE_LUCI: &[(&str, &str)] = &[("cookie", "sysauth_https=0123456789abcdef0123456789abcdef")];
            type Case<'a> = (Method, &'a str, &'a [(&'a str, &'a str)], String);
            let cases: Vec<Case> = vec![
                (Method::POST, "/ubus", &[], login.to_string()),
                (Method::POST, "/ubus", &[], batch.clone()),
                (Method::POST, "/ubus", &[], dup.to_string()),
                (Method::POST, "/ubus", &[], nul.to_string()),
                (Method::POST, "/ubus/call/session/login", &[], r#"{"username":"root","password":"x"}"#.into()),
                (Method::GET, "/ubus/list", &[], String::new()),
                (Method::GET, "/cgi-bin/luci/?luci_username=root&luci_password=x", &[], String::new()),
                (Method::POST, "/cgi-bin/luci/", FAKE_LUCI, "luci_username=root&luci_password=x".into()),
                (Method::PUT, "/cgi-bin/luci/", &[], "luci_password=x".into()),
                (Method::GET, "/luci-static/bootstrap/cascade.css", &[], String::new()),
                (Method::POST, "/ubus", &[("authorization", "Bearer 0123456789abcdef0123456789abcdef")], login.to_string()),
                (Method::POST, "/ubus", &[("cookie", "qm_session=0123456789abcdef0123456789abcdef")], login.to_string()),
            ];
            for (m, uri, h, body) in cases {
                let r = send(&router, m.clone(), uri, h, &body).await;
                let s = r.status();
                assert!(
                    s == StatusCode::UNAUTHORIZED || (m == Method::GET && uri.starts_with("/cgi-bin/luci") && s == StatusCode::FOUND),
                    "{m} {uri} -> {s}"
                );
            }
            assert!(up.hits.lock().unwrap().is_empty(), "unauthenticated request reached uhttpd/rpcd");

            // after CellCore login
            let sess = auth.create_session().await.unwrap();
            let qm = format!("qm_session={}; sysauth_https=abcdef", sess.token);
            let same_origin: &[(&str, &str)] = &[("cookie", qm.as_str()), ("origin", "https://192.168.224.1")];
            let r = send(&router, Method::GET, "/luci-static/bootstrap/cascade.css", &[("cookie", qm.as_str())], "").await;
            assert_eq!(r.status(), StatusCode::OK, "LuCI static assets load after QM login");
            let r = send(&router, Method::GET, "/cgi-bin/luci/", &[("cookie", qm.as_str())], "").await;
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(
                r.headers().get("x-frame-options").and_then(|v| v.to_str().ok()),
                Some("DENY"),
                "proxied LuCI responses must enforce X-Frame-Options: DENY"
            );
            let csp = r
                .headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                csp.contains("frame-ancestors 'none'") && csp.contains("script-src 'self'"),
                "proxied LuCI responses must enforce strict CSP, got: {csp}"
            );
            let r = send(&router, Method::POST, "/ubus", same_origin, dup).await;
            assert_eq!(r.status(), StatusCode::OK);
            // NUL is refused even when authenticated; malformed JSON too
            assert_eq!(send(&router, Method::POST, "/ubus", same_origin, nul).await.status(), StatusCode::BAD_REQUEST);
            assert_eq!(send(&router, Method::POST, "/ubus", same_origin, "{\"a\":").await.status(), StatusCode::BAD_REQUEST);
            // cross-origin state change with a valid cookie: refused
            let cross: &[(&str, &str)] = &[("cookie", qm.as_str()), ("origin", "https://evil.example")];
            assert_eq!(send(&router, Method::POST, "/ubus", cross, login).await.status(), StatusCode::FORBIDDEN);
            let no_origin: &[(&str, &str)] = &[("cookie", qm.as_str())];
            assert_eq!(send(&router, Method::POST, "/ubus", no_origin, login).await.status(), StatusCode::FORBIDDEN);

            let hits = up.hits.lock().unwrap().clone();
            assert_eq!(hits.len(), 3, "{hits:?}");
            // canonical body: rpcd sees the single value we parsed
            let (path, body, cookie) = &hits[2];
            assert_eq!(path, "/ubus");
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(v["params"][1], "session");
            assert_eq!(body.matches("\"params\"").count(), 1);
            // the CellCore session cookie is not forwarded, LuCI's is
            assert!(!cookie.contains("qm_session") && cookie.contains("sysauth_https=abcdef"), "{cookie}");
        })
        .await;
}

#[test]
fn same_origin_check() {
    let h = |pairs: &[(&str, &str)]| {
        let mut m = axum::http::HeaderMap::new();
        for (k, v) in pairs {
            m.insert(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        m
    };
    assert!(same_origin_request(&h(&[("host", "192.168.224.1"), ("origin", "https://192.168.224.1")])));
    assert!(same_origin_request(&h(&[("host", "192.168.224.1"), ("referer", "https://192.168.224.1/cgi-bin/luci/admin")])));
    assert!(!same_origin_request(&h(&[("host", "192.168.224.1"), ("origin", "https://192.168.224.1.evil.example")])));
    assert!(!same_origin_request(&h(&[("host", "192.168.224.1"), ("origin", "null")])));
    assert!(!same_origin_request(&h(&[("host", "192.168.224.1")])));
    // HTTP/2 requests send :authority instead of Host header
    assert!(same_origin_for(&h(&[("origin", "https://192.168.228.1")]), Some("192.168.228.1")));
    assert!(!same_origin_for(&h(&[("origin", "https://evil.example")]), Some("192.168.228.1")));
}

#[test]
fn expired_1970_self_signed_cert_is_regenerated_once_wall_clock_syncs() {
    let dir = std::env::temp_dir().join(format!("qm-tls-1970-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let acme_c = dir.join("acme/fullchain.pem").display().to_string();
    let acme_k = dir.join("acme/privkey.pem").display().to_string();
    let self_c_path = dir.join("tls/cert.pem");
    let self_k_path = dir.join("tls/key.pem");
    let self_c = self_c_path.display().to_string();
    let self_k = self_k_path.display().to_string();
    let fb_c = dir.join("uhttpd.crt").display().to_string();
    let fb_k = dir.join("uhttpd.key").display().to_string();
    let sources = TlsSources {
        acme_cert: &acme_c,
        acme_key: &acme_k,
        self_cert: &self_c,
        self_key: &self_k,
        fallback_cert: &fb_c,
        fallback_key: &fb_k,
    };
    fs::create_dir_all(self_c_path.parent().unwrap()).unwrap();
    // Write an invalid/expired PEM simulating a 1970 pre-NTP certificate that fails -checkend 0.
    fs::write(&self_k_path, b"-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----\n").unwrap();
    fs::write(&self_c_path, b"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n").unwrap();

    // Pre-NTP wall clock (< 2025-01-01): must NOT regenerate yet.
    assert_eq!(
        check_and_heal_self_signed_cert(&sources, 100, Some("192.168.225.1")),
        Ok(false)
    );

    // Post-NTP wall clock: detects checkend failure and regenerates a valid 10-year cert.
    assert_eq!(
        check_and_heal_self_signed_cert(
            &sources,
            crate::state::MIN_VALID_WALL_CLOCK_SECS + 60,
            Some("192.168.225.1")
        ),
        Ok(true)
    );
    let ok = std::process::Command::new("openssl")
        .args(["x509", "-checkend", "86400", "-noout", "-in", &self_c])
        .status()
        .is_ok_and(|s| s.success());
    assert!(ok, "regenerated self-signed cert must be valid");
    // Subsequent check sees valid cert and returns Ok(false) (no churn).
    assert_eq!(
        check_and_heal_self_signed_cert(
            &sources,
            crate::state::MIN_VALID_WALL_CLOCK_SECS + 120,
            Some("192.168.225.1")
        ),
        Ok(false)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn compression_layer_serves_gzip_when_accepted() {
    let (router, auth) = test_router();
    let sess = auth.create_session().await.unwrap();
    let cookie = format!("qm_session={}", sess.token);
    let resp = send(
        &router,
        Method::GET,
        "/api/v1/metrics",
        &[("cookie", cookie.as_str()), ("accept-encoding", "gzip")],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip"),
        "CompressionLayer must gzip compressible API responses"
    );
}

#[test]
fn mismatched_acme_key_and_cert_falls_back_to_self_signed() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("cc-tls-mismatch-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("acme")).unwrap();
    fs::create_dir_all(dir.join("tls")).unwrap();
    let ac = dir.join("acme/fullchain.pem");
    let ak = dir.join("acme/privkey.pem");
    let sc = dir.join("tls/cert.pem");
    let sk = dir.join("tls/key.pem");
    // Generate two unrelated keypairs and cross-wire ACME cert + other key.
    generate_self_signed_cert(&ac, &dir.join("acme/orig.key"), None).unwrap();
    generate_self_signed_cert(&dir.join("acme/other.crt"), &ak, None).unwrap();
    assert!(load_tls_config(&ac, &ak).is_err(), "mismatched cert/key must fail rustls validation");

    let ac_s = ac.display().to_string();
    let ak_s = ak.display().to_string();
    let sc_s = sc.display().to_string();
    let sk_s = sk.display().to_string();
    let src = TlsSources {
        acme_cert: &ac_s,
        acme_key: &ak_s,
        self_cert: &sc_s,
        self_key: &sk_s,
        fallback_cert: "",
        fallback_key: "",
    };
    let (chosen_c, chosen_k) = ensure_tls_pair(&src, Some("192.168.225.1")).unwrap();
    assert_eq!(chosen_c, sc);
    assert_eq!(chosen_k, sk);
    assert!(load_tls_config(&chosen_c, &chosen_k).is_ok());
    // Verify in-process DER notAfter parser reads our freshly generated 10-year cert.
    let exp = parse_pem_leaf_not_after_unix(&fs::read(&chosen_c).unwrap()).unwrap();
    assert!(exp > crate::auth::now_secs() as i64 + 86_400 * 3000, "exp={exp}");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_redirect_handles_ipv6_and_rejects_host_injection() {
    assert_eq!(sanitize_redirect_host(Some("192.168.228.1:80"), "192.168.228.1"), "192.168.228.1");
    assert_eq!(sanitize_redirect_host(Some("modem.local:8080"), "192.168.228.1"), "modem.local");
    assert_eq!(sanitize_redirect_host(Some("[fd00::1]:80"), "192.168.228.1"), "[fd00::1]");
    assert_eq!(sanitize_redirect_host(Some("[fd00::1]"), "192.168.228.1"), "[fd00::1]");
    assert_eq!(sanitize_redirect_host(Some("[::1]:8080"), "192.168.228.1"), "[::1]");
    for bad in [
        "evil.example@192.168.228.1",
        "192.168.228.1/evil",
        "192.168.228.1\\evil",
        "192.168.228.1 evil",
        "192.168.228.1:99999",
        "192.168.228.1:abc",
        "[not-ipv6]:80",
        "[fd00::1]:99999",
        "fd00::1",
        "",
    ] {
        assert_eq!(
            sanitize_redirect_host(Some(bad), "192.168.228.1"),
            "192.168.228.1",
            "malicious/invalid Host {bad:?} must fall back"
        );
    }

    let req_v6 = Request::builder()
        .uri("/dashboard?tab=rf")
        .header(header::HOST, "[fd00::1]:80")
        .body(Body::empty())
        .unwrap();
    let resp_v6 = http_redirect_handler(req_v6, "192.168.228.1").await;
    assert_eq!(resp_v6.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp_v6.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://[fd00::1]/dashboard?tab=rf")
    );

    let req_inj = Request::builder()
        .uri("/login")
        .header(header::HOST, "evil.example@192.168.228.1")
        .body(Body::empty())
        .unwrap();
    let resp_inj = http_redirect_handler(req_inj, "192.168.228.1").await;
    assert_eq!(resp_inj.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp_inj.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://192.168.228.1/login")
    );
}

#[test]
fn compression_predicate_skips_small_and_binary_responses() {
    use tower_http::compression::predicate::Predicate;
    let pred = ApiCompressionPredicate::default();

    let small_json = axum::http::Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, "256")
        .body(Body::from(vec![b'a'; 256]))
        .unwrap();
    assert!(!pred.should_compress(&small_json), "responses < 4096 B must not be compressed");

    let mid_json = axum::http::Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, "2048")
        .body(Body::from(vec![b'a'; 2048]))
        .unwrap();
    assert!(!pred.should_compress(&mid_json), "responses < 4096 B must not be compressed");

    let large_json = axum::http::Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, "4096")
        .body(Body::from(vec![b'a'; 4096]))
        .unwrap();
    assert!(pred.should_compress(&large_json), "JSON >= 4096 B should be compressed");

    let binary_gz = axum::http::Response::builder()
        .header(header::CONTENT_TYPE, "application/gzip")
        .header(header::CONTENT_LENGTH, "8192")
        .body(Body::from(vec![0u8; 8192]))
        .unwrap();
    assert!(!pred.should_compress(&binary_gz), "already-compressed binary must not be re-compressed");
}

#[tokio::test]
async fn overview_pulse_returns_cached_schema_with_read_token() {
    use axum::body::to_bytes;
    use tower::ServiceExt;

    let dir = std::env::temp_dir().join(format!("qm-pulse-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ctx = HttpCtx::for_tests(&dir);
    {
        let mut s = ctx.app.settings.write().await;
        s.quecwatch_enabled = true;
        s.cell_lock_nr5g = "123,632000,30,77".into();
    }
    {
        let mut qw = ctx.app.quecwatch.write().await;
        qw.status = "healthy".into();
        qw.retry = 2;
    }
    ctx.app
        .cell_lock_bypassed
        .store(true, std::sync::atomic::Ordering::Release);
    ctx.app.cell_lock_bypass_reason.store(
        crate::state::CellLockBypassReason::Deadman.to_u8(),
        std::sync::atomic::Ordering::Release,
    );
    {
        let mut dsp = ctx.app.dsp_telemetry.write().await;
        dsp.any_throttling = true;
        dsp.sar_rf_state = Some(3);
    }
    {
        let mut i = ctx.app.internals.write().await;
        i.cloudflared_present = true;
        i.cloudflared_running = true;
        i.cloudflared_ha_connections = 4;
    }
    let (_info, tok) = ctx
        .app
        .tokens
        .create("pulse-reader", crate::tokens::TokenKind::Read, Some(7))
        .unwrap();
    let app = build_router(ctx);
    let req = Request::builder()
        .uri("/api/v1/overview/pulse")
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["linkWatch"]["enabled"], true);
    assert_eq!(v["linkWatch"]["state"], "healthy");
    assert_eq!(v["linkWatch"]["retry"], 2);
    assert_eq!(v["cellLock"]["active"], true);
    assert_eq!(v["cellLock"]["bypassed"], true);
    assert_eq!(v["cellLock"]["bypassReason"], "deadman");
    assert_eq!(v["cellLock"]["pci"], 123);
    assert_eq!(v["cellLock"]["earfcn"], 632000);
    assert_eq!(v["dsp"]["tmdThrottling"], true);
    assert_eq!(v["dsp"]["sarState"], 3);
    assert!(v["warp"]["mode"].is_string());
    assert!(v["warp"]["usable"].is_boolean());
    assert!(v["tailscale"]["enabled"].is_boolean());
    assert!(v["tailscale"]["running"].is_boolean());
    assert!(v["tailscale"]["loggedIn"].is_boolean());
    assert_eq!(v["cloudflared"]["enabled"], true);
    assert_eq!(v["cloudflared"]["running"], true);
    assert_eq!(v["cloudflared"]["haConnections"], 4);
    let _ = fs::remove_dir_all(&dir);
}

impl super::HttpCtx {
    pub fn for_tests(dir: &Path) -> Self {
        let auth = crate::auth::AuthStore::new(dir.join("sessions"));
        let app = AppState::for_tests(dir.to_path_buf(), auth);
        Self {
            app,
            proxy: Client::builder(TokioExecutor::new()).build_http(),
            enforce_uhttpd_loopback: true,
        }
    }
}
