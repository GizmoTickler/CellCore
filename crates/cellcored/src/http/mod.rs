mod conn;
mod middleware;
mod proxy;
mod router;
mod static_cache;
mod tls;
mod ws;

use std::{
    net::SocketAddr,
    os::fd::FromRawFd,
    sync::Arc,
    time::Duration,
};

use axum::body::Body;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use tokio::{net::TcpListener, sync::RwLock};

use crate::state::AppState;

#[allow(unused_imports)]
pub use conn::{
    ConnGuard, ConnLimits, ConnTracker, HandshakePermit, HelloPermit, accept_loop, accept_tls,
    client_key,
};
#[allow(unused_imports)]
pub use middleware::{AuthCtx, extract_session_token};
#[allow(unused_imports)]
pub use proxy::{
    BodyDeadline, LOGIN_MAX_BODY, UPLOAD_MIN_RATE_BYTES_PER_SEC, canonical_ubus_body,
    luci_proxy_enabled, same_origin_for, same_origin_request, upload_body_deadline,
    upload_deadline_middleware,
};
#[cfg(test)]
pub use proxy::body_with_deadline;
#[allow(unused_imports)]
pub use static_cache::{proxy_path_allowed, safe_path_segments, static_path_allowed};
#[allow(unused_imports)]
pub use tls::{
    CertKeyKind, TlsFingerprint, TlsSources, cert_key_kind_der, cert_key_kind_pem_file,
    check_and_heal_self_signed_cert, ensure_tls_pair, generate_self_signed_cert,
    parse_pem_leaf_not_after_unix, resolve_tls_pair, tls_fingerprint,
};

#[allow(unused_imports)]
pub(crate) use router::{build_router, sanitize_redirect_host};
#[allow(unused_imports)]
pub(crate) use static_cache::StaticCache;

use conn::serve_connection_with;
use router::cleartext_router;
use tls::{TLS_SOURCES, ensure_self_signed_fallback, load_tls_config};

#[cfg(test)]
use std::{
    fs,
    path::{Path, PathBuf},
};
#[cfg(test)]
use axum::{
    Router,
    extract::{ConnectInfo, Request, ws::Message},
    http::{HeaderValue, Method, StatusCode, header},
    response::Response,
    routing::{get, post},
};
#[cfg(test)]
use conn::{CONN_RATE_PEERS, ConnRate};
#[cfg(test)]
use proxy::LUCI_PROXY_ENABLED_TEST_OVERRIDE;
#[cfg(test)]
use rustls::pki_types::CertificateDer;
#[cfg(test)]
use proxy::{
    BODY_DEADLINE, BODY_DEADLINE_LARGE, LUCI_UPSTREAM_OVERRIDE, body_deadline_middleware,
};
#[cfg(test)]
use router::{ApiCompressionPredicate, http_redirect_handler};
#[cfg(test)]
use static_cache::{
    STATIC_CACHE_MAX_BYTES, STATIC_FILE_MAX_IN_RAM, STATIC_GZIP_AT_LOAD_MAX,
    STATIC_INLINE_IDENTITY_MAX, STATIC_STREAM_CHUNK, accepts_encoding, etag_matches,
    static_etag, static_handler,
};
#[cfg(test)]
use ws::{
    WS_PING_INTERVAL, WS_PONG_TIMEOUT, WS_SEND_TIMEOUT, origin_is_this_host, ws_pump,
};

pub type ProxyClient = Client<HttpConnector, Body>;

#[derive(Clone)]
pub struct HttpCtx {
    pub app: AppState,
    pub proxy: ProxyClient,
    pub enforce_uhttpd_loopback: bool,
}

pub async fn serve_http_and_https(
    state: AppState,
    https_addrs: Vec<SocketAddr>,
    http_addrs: Vec<SocketAddr>,
    enforce_uhttpd_loopback: bool,
) -> Result<(), String> {
    let proxy: ProxyClient = Client::builder(TokioExecutor::new()).build_http();
    let ctx = HttpCtx {
        app: state.clone(),
        proxy,
        enforce_uhttpd_loopback,
    };

    let lan_ip_str = https_addrs
        .iter()
        .find(|a| !a.ip().is_loopback() && !a.ip().is_unspecified())
        .map(|a| a.ip().to_string());
    let (cert_path, key_path) = ensure_tls_pair(&TLS_SOURCES, lan_ip_str.as_deref())?;
    let tls_cfg = Arc::new(RwLock::new(Arc::new(load_tls_config(&cert_path, &key_path)?)));

    // Hot-reload TLS on ACME renewal: re-resolve the pair every tick (so an
    // ACME cert issued after boot is picked up) and reload when the chosen
    // pair or either file's mtime/size changes (key-only rotations too).
    // Also heals a pre-NTP 1970 self-signed certificate once wall clock syncs.
    let tls_watch = Arc::clone(&tls_cfg);
    let hb_http_watch = Arc::clone(&state.hb_http_ms);
    let lan_ip_watch = lan_ip_str.clone();
    tokio::spawn(async move {
        let mut last = tls_fingerprint(&cert_path, &key_path);
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            hb_http_watch.store(crate::state::mono_ms(), std::sync::atomic::Ordering::Release);
            let lan_clone = lan_ip_watch.clone();
            let prev = last.clone();
            let reloaded = crate::paths::spawn_blocking(move || {
                let _ = check_and_heal_self_signed_cert(
                    &TLS_SOURCES,
                    crate::auth::now_secs(),
                    lan_clone.as_deref(),
                );
                let (cp, kp) = resolve_tls_pair(&TLS_SOURCES);
                let cur = tls_fingerprint(&cp, &kp);
                if cur == prev {
                    return None;
                }
                match load_tls_config(&cp, &kp) {
                    Ok(new_cfg) => Some((new_cfg, cur)),
                    Err(e) => {
                        eprintln!(
                            "cellcored: TLS pair ({}, {}) invalid/mismatched ({e}); falling back to self-signed",
                            cp.display(),
                            kp.display()
                        );
                        if let Ok((fb_c, fb_k)) =
                            ensure_self_signed_fallback(&TLS_SOURCES, lan_clone.as_deref())
                            && let Ok(fb_cfg) = load_tls_config(&fb_c, &fb_k)
                        {
                            Some((fb_cfg, cur))
                        } else {
                            None
                        }
                    }
                }
            })
            .await;
            if let Ok(Some((new_cfg, cur))) = reloaded {
                *tls_watch.write().await = Arc::new(new_cfg);
                last = cur;
            }
        }
    });

    // Periodically prune expired auth sessions
    let auth_prune = state.auth.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(120)).await;
            auth_prune.prune_expired().await;
        }
    });

    let router = build_router(ctx.clone());
    drop(ctx);

    let limits = ConnLimits::default();
    let known_auth = state.auth.clone();
    let slots = Arc::new(ConnTracker::new(limits).with_known_peers(move |ip| known_auth.is_known_peer(ip)));
    let fallback_host = Arc::new(
        https_addrs
            .iter()
            .find(|a| !a.ip().is_loopback() && !a.ip().is_unspecified())
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "localhost".to_string()),
    );

    for addr in https_addrs {
        let listener = bind_tcp_freebind(addr)?;
        let r = router.clone();
        let tls_ref = Arc::clone(&tls_cfg);
        let slots = Arc::clone(&slots);
        let hs_slots = Arc::clone(&slots);
        tokio::spawn(accept_loop(listener, slots, move |stream, peer, permit| {
            let srv = r.clone();
            let tls_ref = Arc::clone(&tls_ref);
            let hs_slots = Arc::clone(&hs_slots);
            async move {
                let permit = permit;
                // Handshake crypto is the only CPU an unauthenticated client
                // can make the daemon spend: bound how many run at once, and
                // keep clients that stall before their ClientHello out of it.
                let config = async { Arc::clone(&*tls_ref.read().await) };
                let accepted = accept_tls(stream, permit.key(), permit.known(), &hs_slots, config).await;
                if let Some(tls_stream) = accepted {
                    let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                    serve_connection_with(tls_stream, srv, peer, limits, is_h2).await;
                }
            }
        }));
    }

    // Cleartext port: the ACME HTTP-01 challenge and a redirect to HTTPS,
    // nothing else. The API (login included) is never served without TLS,
    // whatever the `httpsRedirect` setting or a restored config says; with
    // the setting off the port answers 404 instead of redirecting.
    let redirect_router = cleartext_router(Arc::clone(&fallback_host), Arc::clone(&state.https_redirect_cached));

    for addr in http_addrs {
        let listener = bind_tcp_freebind(addr)?;
        let r_redir = redirect_router.clone();
        let slots = Arc::clone(&slots);
        tokio::spawn(accept_loop(listener, slots, move |stream, peer, permit| {
            let r_redir = r_redir.clone();
            async move {
                let _permit = permit;
                serve_connection_with(stream, r_redir, peer, limits, false).await;
            }
        }));
    }

    Ok(())
}


fn bind_tcp_freebind(addr: SocketAddr) -> Result<TcpListener, String> {
    let std_listener = match addr {
        SocketAddr::V4(v4) => {
            let fd = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                return Err(format!("socket v4 {addr}: {}", std::io::Error::last_os_error()));
            }
            let one: libc::c_int = 1;
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    &one as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                libc::setsockopt(
                    fd,
                    libc::SOL_IP,
                    libc::IP_FREEBIND,
                    &one as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            let rc = unsafe {
                libc::bind(
                    fd,
                    &sin as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd); }
                return Err(format!("bind {addr}: {err}"));
            }
            if unsafe { libc::listen(fd, 128) } != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd); }
                return Err(format!("listen {addr}: {err}"));
            }
            unsafe { std::net::TcpListener::from_raw_fd(fd) }
        }
        SocketAddr::V6(_) => std::net::TcpListener::bind(addr)
            .map_err(|e| format!("bind v6 {addr}: {e}"))?,
    };
    let _ = std_listener.set_nonblocking(true);
    TcpListener::from_std(std_listener).map_err(|e| format!("tokio listener {addr}: {e}"))
}


#[cfg(test)]
#[path = "../http_tests.rs"]
mod contract_tests;

#[cfg(test)]
mod tests;
