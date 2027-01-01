//! Contract tests for the HTTP front door: static serving and caching, the
//! cleartext port, session/CSRF/WebSocket rules, login throttling and
//! auditing, connection admission, and what read tokens and anonymous
//! callers may see.

use super::*;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PEER: [u8; 4] = [192, 168, 224, 50];

fn fresh_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!("qm-http-{tag}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("assets")).unwrap();
    dir
}

const SHELL: &str = "<!doctype html><html><head><title>CellCore</title><script type=\"module\" src=\"/assets/index-AAAA1111.js\"></script></head><body><div id=\"root\"></div><!-- padding so the shell is worth compressing: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx --></body></html>";
const JS: &str = "export const answer = 42;\n";

/// A web root as the release ships it: the shell, one hashed asset with a
/// precompressed brotli twin, a tiny unhashed file, and a CGI directory
/// that must never be served.
fn web_root(tag: &str) -> PathBuf {
    let dir = fresh_dir(tag);
    fs::write(dir.join("index.html"), SHELL).unwrap();
    fs::write(dir.join("assets/index-AAAA1111.js"), JS).unwrap();
    fs::write(dir.join("assets/index-AAAA1111.js.br"), b"\x8b\x0c\x80fake-brotli-bytes\x03").unwrap();
    fs::write(dir.join("favicon.svg"), "<svg xmlns=\"http://www.w3.org/2000/svg\"/>").unwrap();
    fs::create_dir_all(dir.join("cgi-bin")).unwrap();
    fs::write(dir.join("cgi-bin/secret.sh"), "#!/bin/sh\n").unwrap();
    dir
}

async fn send(router: &Router, method: Method, uri: &str, headers: &[(&str, &str)], body: &str) -> Response {
    send_from(router, PEER, method, uri, headers, body).await
}

async fn send_from(router: &Router, peer: [u8; 4], method: Method, uri: &str, headers: &[(&str, &str)], body: &str) -> Response {
    let mut b = axum::http::Request::builder().method(method).uri(uri).header(header::HOST, "192.168.224.1");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    if !body.is_empty() {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    let mut req = b.body(Body::from(body.to_string())).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from((peer, 40000))));
    tower::ServiceExt::oneshot(router.clone(), req).await.unwrap()
}

fn hdr<'a>(r: &'a Response, name: &str) -> &'a str {
    r.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

async fn text(r: Response) -> String {
    String::from_utf8_lossy(&axum::body::to_bytes(r.into_body(), 1 << 22).await.unwrap()).into_owned()
}

async fn json(r: Response) -> serde_json::Value {
    serde_json::from_str(&text(r).await).unwrap_or(serde_json::Value::Null)
}

// ---------- static serving ----------

#[tokio::test]
async fn shell_is_revalidated_and_spa_routes_answer_200() {
    let dir = web_root("shell");
    let router = build_router(HttpCtx::for_tests(&dir));

    let r = send(&router, Method::GET, "/", &[], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(hdr(&r, "cache-control"), "no-cache", "the shell is cached but revalidated, never no-store");
    assert_eq!(hdr(&r, "content-type"), "text/html; charset=utf-8");
    assert!(hdr(&r, "content-encoding").is_empty());
    let etag = hdr(&r, "etag").to_string();
    assert!(etag.starts_with('"') && etag.len() > 10, "{etag}");
    assert_eq!(text(r).await, SHELL);

    // a deep link is the same shell with 200, not a 404 page
    for uri in ["/login", "/overview", "/cellular", "/admin", "/index.html"] {
        let r = send(&router, Method::GET, uri, &[], "").await;
        assert_eq!(r.status(), StatusCode::OK, "{uri}");
        assert_eq!(hdr(&r, "etag"), etag, "{uri}");
    }

    // revalidation costs no body
    let r = send(&router, Method::GET, "/", &[("if-none-match", &etag)], "").await;
    assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(hdr(&r, "etag"), etag);
    assert!(text(r).await.is_empty());
    let r = send(&router, Method::GET, "/", &[("if-none-match", "\"something-else\"")], "").await;
    assert_eq!(r.status(), StatusCode::OK);

    // compressed once at load, with its own validator
    let r = send(&router, Method::GET, "/", &[("accept-encoding", "gzip, deflate")], "").await;
    assert_eq!(hdr(&r, "content-encoding"), "gzip");
    assert_eq!(hdr(&r, "vary"), "accept-encoding");
    let gz_etag = hdr(&r, "etag").to_string();
    assert_ne!(gz_etag, etag, "a strong ETag names one representation");
    let gz = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    let mut plain = String::new();
    std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&gz[..]), &mut plain).unwrap();
    assert_eq!(plain, SHELL);
    let r = send(&router, Method::GET, "/", &[("accept-encoding", "gzip"), ("if-none-match", &gz_etag)], "").await;
    assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
    // "gzip;q=0" is a refusal
    let r = send(&router, Method::GET, "/", &[("accept-encoding", "gzip;q=0")], "").await;
    assert!(hdr(&r, "content-encoding").is_empty());

    // HEAD: headers only
    let r = send(&router, Method::HEAD, "/", &[], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(hdr(&r, "content-length"), SHELL.len().to_string());
    assert!(text(r).await.is_empty());

    // the page's security headers ride along
    let r = send(&router, Method::GET, "/", &[], "").await;
    let csp = hdr(&r, "content-security-policy");
    assert!(csp.contains("connect-src 'self' wss://192.168.224.1"), "{csp}");
    assert!(!csp.contains("wss:;") && !csp.contains("wss: ") && !csp.contains("ws:"), "no scheme-wide WebSocket source: {csp}");
    assert_eq!(hdr(&r, "x-content-type-options"), "nosniff");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn hashed_assets_are_immutable_and_a_missing_one_is_a_real_404() {
    let dir = web_root("assets");
    let router = build_router(HttpCtx::for_tests(&dir));

    let r = send(&router, Method::GET, "/assets/index-AAAA1111.js", &[], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(hdr(&r, "cache-control"), "public, max-age=31536000, immutable");
    assert!(hdr(&r, "content-type").contains("javascript"), "{}", hdr(&r, "content-type"));
    assert_eq!(hdr(&r, "vary"), "accept-encoding");
    assert_eq!(text(r).await, JS);

    // the precompressed twin is served as-is, never recompressed
    let r = send(&router, Method::GET, "/assets/index-AAAA1111.js", &[("accept-encoding", "gzip, br")], "").await;
    assert_eq!(hdr(&r, "content-encoding"), "br");
    assert_eq!(hdr(&r, "cache-control"), "public, max-age=31536000, immutable");
    let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    assert_eq!(&body[..], b"\x8b\x0c\x80fake-brotli-bytes\x03");
    // ...and is not a URL of its own
    let r = send(&router, Method::GET, "/assets/index-AAAA1111.js.br", &[], "").await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // A chunk from a previous build: 404, not the HTML shell, and not cacheable.
    // (A 200 text/html here is what a browser would execute as a module and
    // keep for a year.)
    for uri in ["/assets/index-OLD00000.js", "/assets/", "/assets/nope/x.css", "/missing.png", "/login/extra"] {
        let r = send(&router, Method::GET, uri, &[], "").await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{uri}");
        assert!(hdr(&r, "cache-control").starts_with("no-store"), "{uri}");
        assert!(!hdr(&r, "content-type").contains("html"), "{uri}");
        assert!(hdr(&r, "etag").is_empty(), "{uri}");
        assert!(!text(r).await.contains("<html"), "{uri}");
    }

    // unhashed files are revalidated
    let r = send(&router, Method::GET, "/favicon.svg", &[], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(hdr(&r, "cache-control"), "no-cache");

    // never the CGI tree, never a write
    assert_ne!(send(&router, Method::GET, "/cgi-bin/secret.sh", &[], "").await.status(), StatusCode::OK);
    assert_eq!(send(&router, Method::POST, "/assets/index-AAAA1111.js", &[], "").await.status(), StatusCode::METHOD_NOT_ALLOWED);

    // an unknown API path answers as the API does
    let r = send(&router, Method::GET, "/api/v1/no/such/thing", &[], "").await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(hdr(&r, "content-type").contains("json"));
    assert!(hdr(&r, "cache-control").starts_with("no-store"));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_new_build_replaces_the_cached_one() {
    let dir = web_root("rebuild");
    let cache = Arc::new(StaticCache::new(dir.clone()));
    let before = cache.current();
    assert!(before.files.contains_key("assets/index-AAAA1111.js"));
    assert!(!before.files.contains_key("cgi-bin/secret.sh"));
    assert!(!before.files.contains_key("assets/index-AAAA1111.js.br"), "twins are variants, not files");
    let old_etag = before.index().unwrap().identity.etag.clone();

    // nothing changed: the same set stays in place
    cache.recheck(Duration::ZERO).await;
    assert!(Arc::ptr_eq(&before, &cache.current()));

    // an upgrade swaps the hashed chunk and the shell
    fs::remove_file(dir.join("assets/index-AAAA1111.js")).unwrap();
    fs::remove_file(dir.join("assets/index-AAAA1111.js.br")).unwrap();
    fs::write(dir.join("assets/index-BBBB2222.js"), "export const answer = 43;\n").unwrap();
    fs::write(dir.join("index.html"), SHELL.replace("AAAA1111", "BBBB2222")).unwrap();
    cache.recheck(Duration::ZERO).await;
    let after = cache.current();
    assert!(after.files.contains_key("assets/index-BBBB2222.js"));
    assert!(!after.files.contains_key("assets/index-AAAA1111.js"));
    assert_ne!(after.index().unwrap().identity.etag, old_etag, "a changed shell gets a new validator");
    // a tab that loaded the old shell still holds a consistent old set
    assert!(before.files.contains_key("assets/index-AAAA1111.js"));

    // the packaged layout names the shell login.html
    fs::write(dir.join("login.html"), SHELL).unwrap();
    fs::remove_file(dir.join("index.html")).unwrap();
    cache.recheck(Duration::ZERO).await;
    assert!(cache.current().index().is_some());
    let _ = fs::remove_dir_all(&dir);
}

/// The web root is shared with the rest of the system. A large file that
/// turns up there is never read into memory, and a link out of the root (or
/// into the CGI tree) is not served at all.
#[tokio::test]
async fn large_files_are_streamed_and_links_out_of_the_root_are_ignored() {
    let dir = web_root("bigfile");
    let outside = fresh_dir("bigfile-outside");
    fs::write(outside.join("shadow"), "root:$6$secret\n").unwrap();
    std::os::unix::fs::symlink(outside.join("shadow"), dir.join("leak.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("assets/outside")).unwrap();
    std::os::unix::fs::symlink(dir.join("cgi-bin/secret.sh"), dir.join("cgi.txt")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", dir.join("zero.bin")).unwrap();
    // a link that stays inside the root is an ordinary file
    std::os::unix::fs::symlink(dir.join("favicon.svg"), dir.join("icon.svg")).unwrap();
    // sparse: 1 GiB apparent size, no blocks. Reading it whole would be obvious.
    let big_len: u64 = 1 << 30;
    fs::File::create(dir.join("speedtest.bin")).unwrap().set_len(big_len).unwrap();
    // above the per-file cap but small enough to fetch in a test
    let mid_len = STATIC_FILE_MAX_IN_RAM + 12345;
    let mid: Vec<u8> = (0..mid_len).map(|i| (i % 251) as u8).collect();
    fs::write(dir.join("assets/blob-CCCC3333.bin"), &mid).unwrap();

    let cache = Arc::new(StaticCache::new(dir.clone()));
    let set = cache.current();
    for gone in ["leak.txt", "assets/outside/shadow", "cgi.txt", "zero.bin"] {
        assert!(!set.files.contains_key(gone), "{gone} must not be listed");
    }
    assert!(set.files.get("icon.svg").is_some_and(|f| f.identity.body.is_some()));
    let big = &set.files["speedtest.bin"].identity;
    assert!(big.body.is_none(), "never held in memory");
    assert_eq!(big.len, big_len);
    assert!(big.etag.to_str().unwrap().starts_with("\"m"), "validator from metadata, not from the bytes");
    let held: u64 = set
        .files
        .values()
        .flat_map(|f| [Some(&f.identity), f.br.as_ref(), f.gzip.as_ref()])
        .flatten()
        .filter_map(|v| v.body.as_ref().map(|b| b.len() as u64))
        .sum();
    assert!(held <= STATIC_CACHE_MAX_BYTES as u64);

    let get = |uri: &'static str, method: Method| {
        let cache = Arc::clone(&cache);
        async move {
            let req = axum::http::Request::builder().method(method).uri(uri).body(Body::empty()).unwrap();
            static_handler(cache, req).await
        }
    };
    assert_eq!(get("/leak.txt", Method::GET).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(get("/assets/outside/shadow", Method::GET).await.status(), StatusCode::NOT_FOUND);

    // HEAD and a conditional GET of the huge file touch no data at all
    let r = get("/speedtest.bin", Method::HEAD).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(hdr(&r, "content-length"), big_len.to_string());
    let etag = hdr(&r, "etag").to_string();
    let req = axum::http::Request::builder()
        .uri("/speedtest.bin")
        .header(header::IF_NONE_MATCH, &etag)
        .body(Body::empty())
        .unwrap();
    assert_eq!(static_handler(Arc::clone(&cache), req).await.status(), StatusCode::NOT_MODIFIED);
    // a GET hands back a stream: the first frame is one bounded chunk
    let r = get("/speedtest.bin", Method::GET).await;
    assert_eq!(r.status(), StatusCode::OK);
    let mut body = r.into_body().into_data_stream();
    let first = futures_util::StreamExt::next(&mut body).await.unwrap().unwrap();
    assert!(!first.is_empty() && first.len() as u64 <= STATIC_STREAM_CHUNK);
    drop(body);

    // the streamed file arrives complete and unchanged
    let r = get("/assets/blob-CCCC3333.bin", Method::GET).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(hdr(&r, "content-length"), mid_len.to_string());
    let got = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
    assert!(got[..] == mid[..]);

    // replaced since the scan: not sent under the old validator and length
    fs::write(dir.join("assets/blob-CCCC3333.bin"), &mid[..mid.len() - 1]).unwrap();
    assert_eq!(get("/assets/blob-CCCC3333.bin", Method::GET).await.status(), StatusCode::NOT_FOUND);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}

/// The UI bundle is held once, not three times: a file with a brotli twin
/// keeps only the twin in memory, a gzip twin is kept only where there is no
/// brotli one, and whatever is not held is streamed, byte for byte the same.
#[tokio::test]
async fn one_representation_per_file_is_held_and_the_rest_streams_unchanged() {
    let dir = web_root("onecopy");
    let big: String = (0..40_000u32).map(|i| format!("export const v{i} = {i};\n")).collect();
    assert!(big.len() as u64 > STATIC_INLINE_IDENTITY_MAX);
    fs::write(dir.join("assets/vendor-DDDD4444.js"), &big).unwrap();
    fs::write(dir.join("assets/vendor-DDDD4444.js.br"), b"br-twin-of-vendor").unwrap();
    fs::write(dir.join("assets/vendor-DDDD4444.js.gz"), b"gz-twin-of-vendor").unwrap();
    // a text file shipped without twins: gzipped once at load
    let page_src: String = (0..8_000u32).map(|i| format!("export const p{i} = {i};\n")).collect();
    assert!((STATIC_INLINE_IDENTITY_MAX..=STATIC_GZIP_AT_LOAD_MAX).contains(&(page_src.len() as u64)));
    fs::write(dir.join("assets/page-EEEE5555.js"), &page_src).unwrap();
    // more brotli twins than the budget holds
    let blob = vec![0x5au8; 700 * 1024];
    for i in 0..4 {
        fs::write(dir.join(format!("assets/chunk{i}-FFFF666{i}.js")), "export {};\n").unwrap();
        fs::write(dir.join(format!("assets/chunk{i}-FFFF666{i}.js.br")), &blob).unwrap();
    }

    let cache = Arc::new(StaticCache::new(dir.clone()));
    let set = cache.current();
    let vendor = &set.files["assets/vendor-DDDD4444.js"];
    assert!(vendor.br.as_ref().is_some_and(|v| v.body.is_some()), "the brotli twin is what browsers ask for");
    assert!(vendor.identity.body.is_none(), "the uncompressed copy is streamed");
    assert!(vendor.gzip.as_ref().is_some_and(|v| v.body.is_none()), "the gzip twin too");
    let page = &set.files["assets/page-EEEE5555.js"];
    assert!(page.gzip.as_ref().is_some_and(|v| v.body.is_some()));
    assert!(page.identity.body.is_none(), "dropped once its gzip form exists");
    assert!(set.files["favicon.svg"].identity.body.is_some(), "a tiny file with no twin stays inline");
    let held: u64 = set
        .files
        .values()
        .flat_map(|f| [Some(&f.identity), f.br.as_ref(), f.gzip.as_ref()])
        .flatten()
        .filter_map(|v| v.body.as_ref().map(|b| b.len() as u64))
        .sum();
    assert!(held <= STATIC_CACHE_MAX_BYTES as u64, "{held}");
    let chunks_in_ram = (0..4).filter(|i| set.files[&format!("assets/chunk{i}-FFFF666{i}.js")].br.as_ref().is_some_and(|v| v.body.is_some())).count();
    assert!((1..4).contains(&chunks_in_ram), "the budget holds some of them, not all: {chunks_in_ram}");

    let get = |uri: String, enc: &'static str| {
        let cache = Arc::clone(&cache);
        async move {
            let mut b = axum::http::Request::builder().uri(uri);
            if !enc.is_empty() {
                b = b.header(header::ACCEPT_ENCODING, enc);
            }
            let r = static_handler(cache, b.body(Body::empty()).unwrap()).await;
            let (status, ce, len) = (r.status(), hdr(&r, "content-encoding").to_string(), hdr(&r, "content-length").to_string());
            (status, ce, len, axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap())
        }
    };
    // every representation of the same file, whether held or streamed
    let (s, ce, len, body) = get("/assets/vendor-DDDD4444.js".into(), "").await;
    assert_eq!((s, ce.as_str(), len), (StatusCode::OK, "", big.len().to_string()));
    assert!(body[..] == *big.as_bytes());
    let (s, ce, _, body) = get("/assets/vendor-DDDD4444.js".into(), "br, gzip").await;
    assert_eq!((s, ce.as_str(), &body[..]), (StatusCode::OK, "br", &b"br-twin-of-vendor"[..]));
    let (s, ce, _, body) = get("/assets/vendor-DDDD4444.js".into(), "gzip").await;
    assert_eq!((s, ce.as_str(), &body[..]), (StatusCode::OK, "gzip", &b"gz-twin-of-vendor"[..]));
    let (s, ce, _, body) = get("/assets/page-EEEE5555.js".into(), "").await;
    assert_eq!((s, ce.as_str()), (StatusCode::OK, ""));
    assert!(body[..] == *page_src.as_bytes());
    let (s, ce, _, body) = get("/assets/page-EEEE5555.js".into(), "gzip").await;
    assert_eq!((s, ce.as_str()), (StatusCode::OK, "gzip"));
    let mut plain = String::new();
    std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&body[..]), &mut plain).unwrap();
    assert!(plain == page_src);
    for i in 0..4 {
        let (s, ce, len, body) = get(format!("/assets/chunk{i}-FFFF666{i}.js"), "br").await;
        assert_eq!((s, ce.as_str(), len), (StatusCode::OK, "br", blob.len().to_string()), "chunk {i}");
        assert!(body[..] == blob[..], "chunk {i}");
    }
    let _ = fs::remove_dir_all(&dir);
}

/// A page load right after an in-place upgrade gets the new shell, so the
/// chunks it names exist; and a burst of requests costs one directory walk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_shell_follows_an_upgrade_and_bursts_share_one_check() {
    use std::sync::atomic::Ordering;
    let dir = web_root("shell-upgrade");
    let cache = Arc::new(StaticCache::new(dir.clone()));
    let get = |uri: &'static str| {
        let cache = Arc::clone(&cache);
        async move {
            let req = axum::http::Request::builder().uri(uri).body(Body::empty()).unwrap();
            static_handler(cache, req).await
        }
    };
    assert!(text(get("/").await).await.contains("AAAA1111"));

    fs::remove_file(dir.join("assets/index-AAAA1111.js")).unwrap();
    fs::remove_file(dir.join("assets/index-AAAA1111.js.br")).unwrap();
    fs::write(dir.join("assets/index-BBBB2222.js"), "export const answer = 43;\n").unwrap();
    fs::write(dir.join("index.html"), SHELL.replace("AAAA1111", "BBBB2222")).unwrap();
    cache.forget_last_check();
    let shell = text(get("/").await).await;
    assert!(shell.contains("BBBB2222") && !shell.contains("AAAA1111"), "first load after the upgrade is the new shell");
    assert_eq!(get("/assets/index-BBBB2222.js").await.status(), StatusCode::OK);
    assert_eq!(get("/assets/index-AAAA1111.js").await.status(), StatusCode::NOT_FOUND);

    // 64 concurrent misses on a stale cache: one listing between them
    cache.forget_last_check();
    let before = cache.listings.load(Ordering::Relaxed);
    let mut burst = tokio::task::JoinSet::new();
    for _ in 0..64 {
        let cache = Arc::clone(&cache);
        burst.spawn(async move {
            let req = axum::http::Request::builder().uri("/assets/nope-DDDD4444.js").body(Body::empty()).unwrap();
            static_handler(cache, req).await.status()
        });
    }
    while let Some(status) = burst.join_next().await {
        assert_eq!(status.unwrap(), StatusCode::NOT_FOUND);
    }
    assert_eq!(cache.listings.load(Ordering::Relaxed) - before, 1);

    // the same for a burst of asset hits, which only schedule a background check
    cache.forget_last_check();
    let before = cache.listings.load(Ordering::Relaxed);
    for _ in 0..32 {
        assert_eq!(get("/assets/index-BBBB2222.js").await.status(), StatusCode::OK);
    }
    for _ in 0..200 {
        if !cache.bg_check.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(cache.listings.load(Ordering::Relaxed) - before, 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn encoding_and_validator_negotiation() {
    let h = |k: header::HeaderName, v: &'static str| {
        let mut m = axum::http::HeaderMap::new();
        m.insert(k, HeaderValue::from_static(v));
        m
    };
    assert!(accepts_encoding(&h(header::ACCEPT_ENCODING, "gzip, deflate, br"), "br"));
    assert!(accepts_encoding(&h(header::ACCEPT_ENCODING, "BR;q=0.8"), "br"));
    assert!(!accepts_encoding(&h(header::ACCEPT_ENCODING, "br;q=0, gzip"), "br"));
    assert!(!accepts_encoding(&h(header::ACCEPT_ENCODING, "brotli"), "br"));
    assert!(!accepts_encoding(&axum::http::HeaderMap::new(), "gzip"));
    let tag = static_etag(b"abc");
    let tag_s = tag.to_str().unwrap().to_string();
    assert_eq!(tag, static_etag(b"abc"));
    assert_ne!(tag, static_etag(b"abd"));
    let leaked: &'static str = Box::leak(format!("\"zzz\", W/{tag_s}").into_boxed_str());
    assert!(etag_matches(&h(header::IF_NONE_MATCH, leaked), &tag));
    assert!(etag_matches(&h(header::IF_NONE_MATCH, "*"), &tag));
    assert!(!etag_matches(&h(header::IF_NONE_MATCH, "\"zzz\""), &tag));
}

// ---------- cleartext port ----------

#[tokio::test]
async fn the_cleartext_port_never_serves_the_app() {
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let router = cleartext_router(Arc::new("192.168.224.1".to_string()), Arc::clone(&flag));
    let login = r#"{"password":"hunter2"}"#;

    for (m, uri, body) in [
        (Method::GET, "/", ""),
        (Method::GET, "/api/v1/bootstrap", ""),
        (Method::POST, "/api/v1/auth/login", login),
        (Method::GET, "/api/v1/public/preview", ""),
    ] {
        let r = send(&router, m.clone(), uri, &[], body).await;
        assert_eq!(r.status(), StatusCode::PERMANENT_REDIRECT, "{m} {uri}");
        assert_eq!(hdr(&r, "location"), format!("https://192.168.224.1{uri}"));
    }

    // redirect switched off: still nothing but a pointer to HTTPS
    flag.store(false, std::sync::atomic::Ordering::Release);
    for (m, uri, body) in [
        (Method::GET, "/", ""),
        (Method::GET, "/api/v1/bootstrap", ""),
        (Method::POST, "/api/v1/auth/login", login),
        (Method::GET, "/api/v1/public/preview", ""),
        (Method::GET, "/assets/index-AAAA1111.js", ""),
    ] {
        let r = send(&router, m.clone(), uri, &[], body).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{m} {uri}");
        assert!(hdr(&r, "set-cookie").is_empty());
        assert_eq!(text(r).await, "CellCore is served over HTTPS only.\n");
    }
    // the ACME HTTP-01 route exists in both modes (no challenge pending -> its own 404)
    let r = send(&router, Method::GET, "/.well-known/acme-challenge/abc", &[], "").await;
    assert_ne!(r.status(), StatusCode::PERMANENT_REDIRECT);
    assert_ne!(text(r).await, "CellCore is served over HTTPS only.\n");
}

// ---------- sessions, login, tokens ----------

#[tokio::test]
async fn login_sets_a_script_proof_cookie_and_is_audited_and_throttled() {
    let env = crate::paths::TestSandbox::new("http-login");
    let hash = crate::auth::sha512_crypt(b"Corr3ct-Horse", "saltsalt12345678", Some(1000));
    env.write("/etc/shadow", format!("root:{hash}:20000:0:99999:7:::\n"));
    let ctx = HttpCtx::for_tests(&env.root);
    let app = ctx.app.clone();
    let router = build_router(ctx);

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            let bad = r#"{"password":"wrong"}"#;
            let good = r#"{"password":"Corr3ct-Horse"}"#;

            let r = send(&router, Method::POST, "/api/v1/auth/login", &[], bad).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
            assert!(hdr(&r, "set-cookie").is_empty());
            let (failed, _) = app.audit.auth_failures();
            assert!(failed.iter().any(|f| f.peer == "192.168.224.50" && f.count == 1), "a failed login is recorded: {failed:?}");

            let r = send(&router, Method::POST, "/api/v1/auth/login", &[], good).await;
            assert_eq!(r.status(), StatusCode::OK);
            let cookie = hdr(&r, "set-cookie").to_string();
            for attr in ["HttpOnly", "SameSite=Strict", "Secure", "Path=/"] {
                assert!(cookie.split("; ").any(|a| a == attr), "{attr} missing: {cookie}");
            }
            let token = cookie.strip_prefix("qm_session=").and_then(|c| c.split(';').next()).unwrap().to_string();
            let raw = text(r).await;
            assert!(!raw.contains(&token), "the session token is never readable by script");
            let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert!(v.get("token").is_none(), "{v}");
            let csrf = v["csrfToken"].as_str().unwrap().to_string();
            let logins = serde_json::to_string(&app.audit.query(&Default::default())).unwrap();
            assert!(logins.contains("\"summary\":\"login\"") && logins.contains("/api/v1/auth/login"), "{logins}");
            assert!(!logins.contains(&token) && !logins.contains("Corr3ct-Horse"));

            // the cookie is the session; a change needs the CSRF header that only our own page knows
            let c = format!("qm_session={token}");
            assert_eq!(send(&router, Method::GET, "/api/v1/bootstrap", &[("cookie", &c)], "").await.status(), StatusCode::OK);
            assert_eq!(send(&router, Method::POST, "/api/v1/modem/refresh", &[("cookie", &c)], "").await.status(), StatusCode::FORBIDDEN);
            assert_eq!(send(&router, Method::POST, "/api/v1/modem/refresh", &[("cookie", &c), ("x-qm-csrf", "1")], "").await.status(), StatusCode::FORBIDDEN);
            assert_eq!(send(&router, Method::POST, "/api/v1/modem/refresh", &[("cookie", &c), ("x-qm-csrf", &csrf)], "").await.status(), StatusCode::OK);
            // logout ends it, and is in the audit log
            assert_eq!(send(&router, Method::POST, "/api/v1/auth/logout", &[("cookie", &c), ("x-qm-csrf", &csrf)], "").await.status(), StatusCode::OK);
            assert_eq!(send(&router, Method::GET, "/api/v1/bootstrap", &[("cookie", &c)], "").await.status(), StatusCode::UNAUTHORIZED);
            assert!(serde_json::to_string(&app.audit.query(&Default::default())).unwrap().contains("/api/v1/auth/logout"));

            // guessing from one address locks that address out, with a Retry-After,
            // and the right password does not get through during the lockout
            let attacker = [192, 168, 224, 77];
            let mut seen = Vec::new();
            let mut retry = 0u64;
            for _ in 0..8 {
                let r = send_from(&router, attacker, Method::POST, "/api/v1/auth/login", &[], bad).await;
                if r.status() == StatusCode::TOO_MANY_REQUESTS {
                    retry = hdr(&r, "retry-after").parse().unwrap();
                }
                seen.push(r.status());
            }
            assert_eq!(seen[0], StatusCode::UNAUTHORIZED);
            assert_eq!(seen[7], StatusCode::TOO_MANY_REQUESTS, "{seen:?}");
            assert!((1..=1800).contains(&retry), "{retry}");
            let r = send_from(&router, attacker, Method::POST, "/api/v1/auth/login", &[], good).await;
            assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
            // the owner, on another address that has logged in before, is not affected
            let r = send(&router, Method::POST, "/api/v1/auth/login", &[], good).await;
            assert_eq!(r.status(), StatusCode::OK);
            // the same throttle guards the other password prompts
            let r = send_from(
                &router,
                attacker,
                Method::POST,
                "/api/v1/system/password",
                &[("cookie", &format!("qm_session={}", app.auth.create_session().await.unwrap().token)), ("x-qm-csrf", "bad")],
                r#"{"currentPassword":"x","newPassword":"y"}"#,
            )
            .await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "CSRF is checked before the password prompt is reachable");
        })
        .await;
}

#[tokio::test]
async fn v7_03_assurance_reads_are_protected_and_cached() {
    let dir = web_root("assurance");
    let ctx = HttpCtx::for_tests(&dir);
    let app = ctx.app.clone();
    let (_, token) = app.tokens.create("monitor", crate::tokens::TokenKind::Read, None).unwrap();
    let auth = format!("Bearer {token}");
    let router = build_router(ctx);
    let commands = || app.smd.stats().commands_total.load(std::sync::atomic::Ordering::Relaxed);
    let before = commands();
    for path in ["/api/v1/assurance", "/api/v1/assurance/incidents"] {
        assert_eq!(send(&router, Method::GET, path, &[], "").await.status(), StatusCode::UNAUTHORIZED);
        for _ in 0..2 {
            let response = send(&router, Method::GET, path, &[("authorization", &auth)], "").await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let body = json(response).await;
            assert_eq!(body["schemaVersion"], 1);
            assert!(body["epoch"].is_string());
            if path.ends_with("incidents") {
                assert!(body["cursor"].is_u64());
                assert!(body["transitions"].as_array().unwrap().len() <= 64);
                assert!(body["incidents"].as_array().unwrap().len() <= 16);
            } else {
                assert_eq!(body["paths"].as_array().unwrap().len(), 4);
            }
            for forbidden in ["imsi", "iccid", "phoneNumber", "destination", "rawCommands"] {
                assert!(!body.to_string().contains(forbidden));
            }
        }
    }
    let bad = send(&router, Method::GET, "/api/v1/assurance/incidents?after=-1", &[("authorization", &auth)], "").await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(commands(), before);
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn read_tokens_get_telemetry_without_identifiers_or_client_lists() {
    let dir = web_root("readtok");
    let ctx = HttpCtx::for_tests(&dir);
    let app = ctx.app.clone();
    let masked = crate::telemetry::store_phone_number(&app, "+15551234567".into()).await;
    {
        let mut m = app.modem.write().await;
        m.identity.phone_number = masked;
        m.serving = Some(crate::parsers::ServingCellInfo {
            state: "NOCONN".into(),
            rat: "NR5G-SA".into(),
            ..Default::default()
        });
        m.mimo = crate::parsers::MimoSignalData {
            rsrp: vec![Some(-90.0), Some(-94.0), None, Some(-92.0)],
            rsrq: vec![Some(-11.0); 4],
            sinr: vec![Some(18.0), Some(16.0), None, Some(17.0)],
            rat: Some("NR5G".into()),
        };
        m.operator = "Example Mobile".into();
        m.carriers = vec![crate::parsers::CarrierComponent {
            role: "PCC".into(),
            arfcn: 521_310,
            band: "n41".into(),
            pci: Some(258),
            bandwidth_mhz: Some(100.0),
            ..Default::default()
        }];
    }
    let (_, rd) = app.tokens.create("mon", crate::tokens::TokenKind::Read, None).unwrap();
    let (_, rw) = app.tokens.create("ops", crate::tokens::TokenKind::Rw, None).unwrap();
    let router = build_router(ctx);
    let (hr, hw) = (format!("Bearer {rd}"), format!("Bearer {rw}"));
    let ctx_app = app.clone();

    let r = send(&router, Method::GET, "/api/v1/bootstrap", &[("authorization", &hr)], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    let body = text(r).await;
    assert!(!body.contains("15551234567"), "a monitoring token does not learn the phone number");
    assert!(body.contains("Example Mobile"));
    assert!(!body.contains("rawCommands") && !body.contains("raw_commands"), "raw AT output is not part of the snapshot");
    // The snapshot (bootstrap, WebSocket) carries the masked number for everyone;
    // the full number is a secret an rw token or a session reads on purpose.
    let r = send(&router, Method::GET, "/api/v1/bootstrap", &[("authorization", &hw)], "").await;
    let body = text(r).await;
    assert!(!body.contains("15551234567") && body.contains("4567"), "{body}");
    let r = send(&router, Method::GET, "/api/v1/modem/secrets", &[("authorization", &hw)], "").await;
    assert_eq!(json(r).await["phoneNumber"], "+15551234567");

    // household inventory and logs are closed, Prometheus is open
    for p in ["/api/v1/dataplane/lan", "/api/v1/admin/network/neighbours", "/api/v1/system/logs", "/api/v1/events", "/api/v1/modem/secrets"] {
        assert_eq!(send(&router, Method::GET, p, &[("authorization", &hr)], "").await.status(), StatusCode::FORBIDDEN, "{p}");
    }
    assert_eq!(send(&router, Method::GET, "/api/v1/metrics", &[("authorization", &hr)], "").await.status(), StatusCode::OK);
    let r = send(&router, Method::GET, "/api/v1/network/lan", &[("authorization", &hr)], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    let lan = json(r).await;
    assert_eq!(lan["arpClients"].as_array().map(Vec::len), Some(0), "{lan}");

    // What anyone on the LAN sees before signing in: the radio technology and
    // one coarse tier, computed by the daemon. Nothing else: no model, operator,
    // bands, bandwidths or per-antenna readings.
    let r = send(&router, Method::GET, "/api/v1/public/preview", &[], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    let raw = text(r).await;
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["rat", "signalTier"], "{raw}");
    // RSRP mean -92 (strong), SINR mean 17 (excellent): the worse, strong.
    assert_eq!(v, serde_json::json!({ "rat": "NR5G", "signalTier": "strong" }));
    for leak in ["version", "pci", "arfcn", "521310", "258", "15551234567", "Example", "n41", "-90", "RM551E"] {
        assert!(!raw.contains(leak), "{leak} in {raw}");
    }
    // Not registered: nothing to report, and nothing invented.
    ctx_app.modem.write().await.serving = None;
    let r = send(&router, Method::GET, "/api/v1/public/preview", &[], "").await;
    assert_eq!(json(r).await, serde_json::json!({ "rat": null, "signalTier": null }));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn auth_status_is_closed_to_the_luci_origin() {
    let dir = web_root("status");
    let router = build_router(HttpCtx::for_tests(&dir));
    let r = send(&router, Method::GET, "/api/v1/auth/status", &[("referer", "https://192.168.224.1/cgi-bin/luci/admin")], "").await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = send(&router, Method::GET, "/api/v1/auth/status", &[("referer", "https://192.168.224.1/"), ("sec-fetch-site", "same-origin")], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(hdr(&r, "cache-control").starts_with("no-store"));
    let _ = fs::remove_dir_all(&dir);
}

// ---------- WebSocket ----------

async fn ws_upgrade_status(addr: SocketAddr, path: &str, extra: &str) -> u16 {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{extra}\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await.unwrap().unwrap();
    std::str::from_utf8(&buf[9..12]).unwrap().parse().unwrap()
}

#[tokio::test]
async fn websocket_needs_our_own_origin_and_the_session_cookie() {
    let dir = web_root("ws");
    let ctx = HttpCtx::for_tests(&dir);
    let sess = ctx.app.auth.create_session().await.unwrap();
    let router = build_router(ctx);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    let cookie = format!("Cookie: qm_session={}\r\n", sess.token);
    let own = format!("Origin: https://{addr}\r\n");

    assert_eq!(ws_upgrade_status(addr, "/api/v1/ws", &format!("{own}{cookie}")).await, 101);
    // another site in the same browser (the cookie rides along on a WebSocket)
    assert_eq!(ws_upgrade_status(addr, "/api/v1/ws", &format!("Origin: https://evil.example\r\n{cookie}")).await, 403);
    // the same host on another port is another origin
    assert_eq!(ws_upgrade_status(addr, "/api/v1/ws", &format!("Origin: https://127.0.0.1:1\r\n{cookie}")).await, 403);
    // browsers always send Origin on an upgrade
    assert_eq!(ws_upgrade_status(addr, "/api/v1/ws", &cookie).await, 403);
    // no cookie: the URL is not a place for credentials, and neither is Authorization
    assert_eq!(ws_upgrade_status(addr, &format!("/api/v1/ws?token={}", sess.token), &own).await, 401);
    assert_eq!(ws_upgrade_status(addr, "/api/v1/ws", &format!("{own}Authorization: Bearer {}\r\n", sess.token)).await, 401);
    let _ = fs::remove_dir_all(&dir);
}

/// An in-memory socket: what the pump sends is recorded; `stalled` models a
/// peer whose TCP window never opens.
struct FakeWs {
    inbound: tokio::sync::mpsc::UnboundedReceiver<Message>,
    sent: Arc<std::sync::Mutex<Vec<Message>>>,
    stalled: bool,
}

impl futures_util::Stream for FakeWs {
    type Item = Result<Message, axum::Error>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inbound.poll_recv(cx).map(|m| m.map(Ok))
    }
}

impl futures_util::Sink<Message> for FakeWs {
    type Error = axum::Error;
    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.stalled { Poll::Pending } else { Poll::Ready(Ok(())) }
    }
    fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        self.sent.lock().unwrap().push(item);
        Ok(())
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

type Sent = Arc<std::sync::Mutex<Vec<Message>>>;

fn fake_ws(stalled: bool) -> (FakeWs, tokio::sync::mpsc::UnboundedSender<Message>, Sent) {
    let (tx, inbound) = tokio::sync::mpsc::unbounded_channel();
    let sent: Sent = Default::default();
    (FakeWs { inbound, sent: Arc::clone(&sent), stalled }, tx, sent)
}

fn close_code(sent: &Sent) -> Option<u16> {
    sent.lock().unwrap().iter().rev().find_map(|m| match m {
        Message::Close(Some(f)) => Some(f.code),
        _ => None,
    })
}

#[tokio::test]
async fn a_client_that_fell_behind_is_told_to_resync() {
    let dir = fresh_dir("ws-lag");
    let ctx = HttpCtx::for_tests(&dir);
    let sess = ctx.app.auth.create_session().await.unwrap();
    let (tx, rx) = tokio::sync::broadcast::channel::<axum::extract::ws::Utf8Bytes>(2);
    for i in 0..5 {
        tx.send(format!("{{\"n\":{i}}}").into()).unwrap();
    }
    let (ws, _keep, sent) = fake_ws(false);
    tokio::time::timeout(Duration::from_secs(5), ws_pump(ctx.app.clone(), ws, sess.token.clone(), rx))
        .await
        .expect("the pump ends instead of silently skipping frames");
    assert_eq!(close_code(&sent), Some(1013));
    assert!(
        !sent.lock().unwrap().iter().any(|m| matches!(m, Message::Text(_))),
        "nothing after the gap is delivered as if it were contiguous"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn frames_flow_and_a_revoked_session_closes_the_stream() {
    let dir = fresh_dir("ws-revoke");
    let ctx = HttpCtx::for_tests(&dir);
    let app = ctx.app.clone();
    let sess = app.auth.create_session().await.unwrap();
    let (tx, rx) = tokio::sync::broadcast::channel::<axum::extract::ws::Utf8Bytes>(16);
    let (ws, _keep, sent) = fake_ws(false);
    let pump = tokio::spawn(ws_pump(app.clone(), ws, sess.token.clone(), rx));
    tx.send("{\"channel\":\"x\"}".into()).unwrap();
    for _ in 0..200 {
        if !sent.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(matches!(sent.lock().unwrap().first(), Some(Message::Text(t)) if t.as_str() == "{\"channel\":\"x\"}"));
    app.auth.revoke_session(&sess.token).await;
    tokio::time::timeout(Duration::from_secs(5), pump).await.expect("closed on logout").unwrap();
    assert_eq!(close_code(&sent), Some(4401));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_reading_is_dropped_after_the_send_timeout() {
    let dir = fresh_dir("ws-stall");
    let ctx = HttpCtx::for_tests(&dir);
    let sess = ctx.app.auth.create_session().await.unwrap();
    let (tx, rx) = tokio::sync::broadcast::channel::<axum::extract::ws::Utf8Bytes>(16);
    tx.send("{\"n\":1}".into()).unwrap();
    let (ws, _keep, sent) = fake_ws(true);
    let t0 = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(3600), ws_pump(ctx.app.clone(), ws, sess.token.clone(), rx))
        .await
        .expect("a stalled peer does not pin the task");
    let took = t0.elapsed();
    assert!(took >= WS_SEND_TIMEOUT && took < WS_SEND_TIMEOUT + Duration::from_secs(2), "{took:?}");
    assert!(sent.lock().unwrap().is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn a_silent_peer_is_closed_when_pongs_stop() {
    let dir = fresh_dir("ws-pong");
    let ctx = HttpCtx::for_tests(&dir);
    let sess = ctx.app.auth.create_session().await.unwrap();
    let (_tx, rx) = tokio::sync::broadcast::channel::<axum::extract::ws::Utf8Bytes>(16);
    let (ws, _keep, sent) = fake_ws(false);
    let t0 = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(3600), ws_pump(ctx.app.clone(), ws, sess.token.clone(), rx))
        .await
        .expect("closed");
    assert!(t0.elapsed() >= WS_PONG_TIMEOUT && t0.elapsed() <= WS_PONG_TIMEOUT + WS_PING_INTERVAL);
    assert_eq!(close_code(&sent), Some(1001));
    assert!(sent.lock().unwrap().iter().filter(|m| matches!(m, Message::Ping(_))).count() >= 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn websocket_origin_rule() {
    let mk = |host: &'static str, origin: Option<&'static str>| {
        let mut h = axum::http::HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static(host));
        if let Some(o) = origin {
            h.insert(header::ORIGIN, HeaderValue::from_static(o));
        }
        h
    };
    assert!(origin_is_this_host(&mk("192.168.224.1", Some("https://192.168.224.1")), None));
    assert!(origin_is_this_host(&mk("Modem.LAN", Some("https://modem.lan")), None));
    assert!(!origin_is_this_host(&mk("192.168.224.1", Some("https://192.168.224.1:8443")), None));
    assert!(!origin_is_this_host(&mk("192.168.224.1", Some("https://192.168.224.1.evil.example")), None));
    assert!(!origin_is_this_host(&mk("192.168.224.1", Some("null")), None));
    assert!(!origin_is_this_host(&mk("192.168.224.1", None), None));
    // HTTP/2 has no Host header; the :authority stands in
    let mut h2 = axum::http::HeaderMap::new();
    h2.insert(header::ORIGIN, HeaderValue::from_static("https://192.168.224.1"));
    assert!(origin_is_this_host(&h2, Some("192.168.224.1")));
    assert!(!origin_is_this_host(&h2, None));
}

// ---------- connection admission ----------

#[test]
fn new_connections_are_rate_limited_per_address() {
    let limits = ConnLimits { max_conns: 1000, max_per_ip: 1000, reserved: 0, light_client: 1000, new_conn_burst: 5, new_conn_per_sec: 2, ..ConnLimits::default() };
    let t = Arc::new(ConnTracker::new(limits));
    let churner: std::net::IpAddr = "192.168.224.50".parse().unwrap();
    let owner: std::net::IpAddr = "192.168.224.10".parse().unwrap();
    let t0 = std::time::Instant::now();
    // open-and-close as fast as possible: the burst, then nothing
    let admitted = (0..50).filter(|_| t.try_admit_at(churner, t0).is_some()).count();
    assert_eq!(admitted, 5);
    // someone else is unaffected
    assert!(t.try_admit_at(owner, t0).is_some());
    // it refills at the configured rate and never beyond the burst
    assert_eq!((0..50).filter(|_| t.try_admit_at(churner, t0 + Duration::from_secs(1)).is_some()).count(), 2);
    assert_eq!((0..50).filter(|_| t.try_admit_at(churner, t0 + Duration::from_secs(3600)).is_some()).count(), 5);

    // more addresses than the table holds share one bucket instead of evicting anyone
    let mut rate = ConnRate::new(limits.new_conn_burst, t0);
    for i in 0..CONN_RATE_PEERS as u32 {
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        assert!(rate.take(ip, &limits, t0));
    }
    let extra = |i: u32| std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + i));
    assert_eq!((0..50).filter(|i| rate.take(extra(*i), &limits, t0)).count(), 5, "spoofed extras drain the shared bucket only");
    assert_eq!(rate.peers.len(), CONN_RATE_PEERS);
    let known = std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000));
    assert!(rate.take(known, &limits, t0), "a tracked client keeps its own allowance");
}

#[test]
fn handshake_crypto_cannot_take_more_than_the_tokio_workers() {
    let d = ConnLimits::default();
    assert!(d.max_handshakes <= crate::TOKIO_WORKERS, "{} > {}", d.max_handshakes, crate::TOKIO_WORKERS);
    assert!(d.max_handshakes_per_ip < d.max_handshakes, "one client must not take every handshake slot");
}

#[test]
fn per_client_limits_count_ipv4_addresses_and_ipv6_per_slash_64() {
    let k = |s: &str| client_key(s.parse().unwrap()).to_string();
    assert_eq!(k("192.168.224.50"), "192.168.224.50");
    assert_eq!(k("::ffff:192.168.224.50"), "192.168.224.50");
    assert_eq!(k("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::");
    assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff::9"));
    assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"));
    // Link-local too: a host cannot multiply its budget with self-assigned addresses.
    assert_eq!(k("fe80::1234"), k("fe80::abcd:1"));
    // Addresses of one routed /64 share the per-client waiting slots.
    let t = Arc::new(ConnTracker::new(ConnLimits::default()));
    let key = |s: &str| client_key(s.parse().unwrap());
    let held: Vec<_> = (1..=6).map(|i| t.try_hello(key(&format!("2001:db8::{i}")), false).expect("slot")).collect();
    assert!(t.try_hello(key("2001:db8::99"), false).is_none());
    assert!(t.try_hello(key("2001:db8:0:1::1"), false).is_some());
    drop(held);
    assert!(t.try_hello(key("2001:db8::99"), false).is_some());
}

#[test]
fn the_accept_path_keys_a_known_peer_by_its_own_address() {
    let owner: std::net::IpAddr = "2001:db8:5:6::10".parse().unwrap();
    let t = Arc::new(ConnTracker::new(ConnLimits::default()).with_known_peers(move |ip| ip == owner));
    assert_eq!(t.peer_key(owner), (owner, true));
    assert_eq!(t.peer_key("2001:db8:5:6::66".parse().unwrap()), ("2001:db8:5:6::".parse().unwrap(), false));
    assert_eq!(t.peer_key("::ffff:192.168.224.9".parse().unwrap()), ("192.168.224.9".parse().unwrap(), false));
    // A neighbour in the owner's /64 uses up its connection cap and its new-connection rate.
    let mut held = Vec::new();
    for i in 0..200u16 {
        if let Some(g) = t.admit_peer(format!("2001:db8:5:6::{:x}", 0x100 + i).parse().unwrap()) {
            held.push(g);
        }
    }
    assert!(t.admit_peer("2001:db8:5:6::ffff".parse().unwrap()).is_none(), "the /64 is exhausted");
    // The owner is still admitted, under its own address and as known.
    let g = t.admit_peer(owner).expect("known peer admitted");
    assert_eq!((g.key(), g.known()), (owner, true));
    // Without a recognised login the same address shares the /64's budget.
    let plain = Arc::new(ConnTracker::new(ConnLimits::default()));
    let _n: Vec<_> = (0..200u16).filter_map(|i| plain.admit_peer(format!("2001:db8:5:6::{:x}", 0x100 + i).parse().unwrap())).collect();
    assert!(plain.admit_peer(owner).is_none());
}

#[tokio::test]
async fn a_known_peer_gets_in_while_its_slash_64_neighbour_saturates_every_slot() {
    let t = Arc::new(ConnTracker::new(ConnLimits::default()));
    let owner: std::net::IpAddr = "2001:db8:5:6::10".parse().unwrap();
    let neighbour = client_key("2001:db8:5:6::66".parse().unwrap());
    assert_eq!(neighbour, client_key(owner), "same /64");
    // The neighbour fills its waiting slots and holds both general crypto slots
    // (from a second address too), with more handshakes queued behind.
    let _w: Vec<_> = (0..6).map(|_| t.try_hello(neighbour, false).expect("slot")).collect();
    assert!(t.try_hello(neighbour, false).is_none());
    let other = client_key("2001:db8:7::1".parse().unwrap());
    let _c1 = t.handshake_permit(neighbour, false).await.unwrap();
    let _c2 = t.handshake_permit(other, false).await.unwrap();
    // A known peer is counted under its own address and reaches the reserved slot.
    let _h = t.try_hello(owner, true).expect("own waiting slot");
    let got = tokio::time::timeout(Duration::from_millis(100), t.handshake_permit(owner, true)).await;
    assert!(matches!(got, Ok(Some(_))), "the owner must get the reserved crypto slot");
}

#[test]
fn a_new_stranger_is_admitted_while_heavy_clients_sit_at_their_cap() {
    let l = ConnLimits::default();
    let t = Arc::new(ConnTracker::new(l));
    // Ten heavy clients each try to hold their full 6 waiting slots: the first
    // ones fill the pool up to the reserve, the rest get only 2 each.
    let mut held = Vec::new();
    for c in 1..=10u8 {
        let k: std::net::IpAddr = [10, 0, 0, c].into();
        while let Some(p) = t.try_hello(k, false) {
            held.push(p);
        }
    }
    assert_eq!(held.len(), (l.max_hello_waiting - l.hello_reserved) + 2 * l.hello_light_client);
    // New clients still get a slot each, until the reserve itself is used up.
    let mut newcomers = Vec::new();
    for c in 1..=8u8 {
        let k: std::net::IpAddr = [10, 1, 0, c].into();
        newcomers.push(t.try_hello(k, false).expect("a new client gets a reserved slot"));
    }
    // A heavy client cannot take a reserved slot.
    assert!(t.try_hello([10, 0, 0, 1].into(), false).is_none());
}

#[tokio::test(start_paused = true)]
async fn one_client_cannot_queue_more_than_its_crypto_waiting_cap() {
    let l = ConnLimits::default();
    let t = Arc::new(ConnTracker::new(l));
    let a: std::net::IpAddr = "192.168.224.70".parse().unwrap();
    let _held = t.handshake_permit(a, false).await.unwrap();
    let queued: Vec<_> = (0..l.max_handshake_waiting_per_ip).map(|_| {
        let t = Arc::clone(&t);
        tokio::spawn(async move { t.handshake_permit(a, false).await.is_some() })
    }).collect();
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    // Four already wait behind the held slot (the cap): the next is refused at once.
    let start = tokio::time::Instant::now();
    assert!(t.handshake_permit(a, false).await.is_none());
    assert_eq!(start.elapsed(), Duration::ZERO);
    drop(queued);
}

#[tokio::test(start_paused = true)]
async fn a_known_peer_gets_the_reserved_crypto_slot_when_the_others_are_busy() {
    let t = Arc::new(ConnTracker::new(ConnLimits::default()));
    let x: std::net::IpAddr = "192.168.224.60".parse().unwrap();
    let y: std::net::IpAddr = "192.168.224.61".parse().unwrap();
    let owner: std::net::IpAddr = "192.168.224.62".parse().unwrap();
    let _x = t.handshake_permit(x, false).await.expect("x");
    let _y = t.handshake_permit(y, false).await.expect("y");
    // Both general slots are held (e.g. two clients stalling after their ClientHello).
    assert!(t.handshake_permit(owner, false).await.is_none(), "an unknown client waits them out");
    let start = tokio::time::Instant::now();
    let _o = t.handshake_permit(owner, true).await.expect("the owner uses the reserved slot");
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test]
async fn connections_that_never_send_a_client_hello_do_not_block_a_real_handshake() {
    let dir = std::env::temp_dir().join(format!("qm-tls-stall-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    generate_self_signed_cert(&cert, &key, None).unwrap();
    let server_cfg = Arc::new(load_tls_config(&cert, &key).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let slots = Arc::new(ConnTracker::new(ConnLimits::default()));
    let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel::<std::net::IpAddr>();
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else { return };
            let slots = Arc::clone(&slots);
            let cfg = Arc::clone(&server_cfg);
            let done = done_tx.clone();
            tokio::spawn(async move {
                if let Some(mut tls) = accept_tls(stream, client_key(peer.ip()), false, &slots, async { cfg }).await {
                    let _ = done.send(peer.ip());
                    let _ = tls.write_all(b"ok").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    // 32 connections from 8 addresses that open TCP and send nothing: far
    // more than the 2 crypto slots.
    let mut stalled = Vec::new();
    for a in 2..10u8 {
        for _ in 0..4 {
            let sock = tokio::net::TcpSocket::new_v4().unwrap();
            sock.bind(std::net::SocketAddr::from(([127, 0, 0, a], 0))).unwrap();
            stalled.push(sock.connect(addr).await.unwrap());
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // A real client from another address completes its handshake at once.
    // The test certificate is a self-signed CA, which webpki refuses as a
    // server certificate; certificate checks are not what this test is about.
    #[derive(Debug)]
    struct AnyCert;
    impl rustls::client::danger::ServerCertVerifier for AnyCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
        }
    }
    let client_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let started = std::time::Instant::now();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = tokio::time::timeout(Duration::from_secs(2), connector.connect(name, tcp))
        .await
        .expect("handshake blocked by stalled connections")
        .expect("handshake failed");
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    assert_eq!(buf, b"ok");
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    assert_eq!(done_rx.recv().await, Some("127.0.0.1".parse().unwrap()));
    // The stalled ones are still waiting for their ClientHello; none of them got through.
    assert!(done_rx.try_recv().is_err());
    drop(stalled);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn tls_handshakes_are_bounded_globally_and_per_address() {
    let limits = ConnLimits { max_handshakes: 3, max_handshakes_per_ip: 2, handshake: Duration::from_secs(5), ..ConnLimits::default() };
    let t = Arc::new(ConnTracker::new(limits));
    let a: std::net::IpAddr = "192.168.224.50".parse().unwrap();
    let b: std::net::IpAddr = "192.168.224.51".parse().unwrap();
    let c: std::net::IpAddr = "192.168.224.52".parse().unwrap();

    let a1 = t.handshake_permit(a, false).await.expect("first");
    let _a2 = t.handshake_permit(a, false).await.expect("second");
    // a third stalled handshake from the same address waits behind its own and gives up
    let t0 = tokio::time::Instant::now();
    assert!(t.handshake_permit(a, false).await.is_none());
    assert!(t0.elapsed() >= limits.handshake);
    // it did not take a global slot while waiting: another client still gets in
    let _b1 = t.handshake_permit(b, false).await.expect("other client");
    // now all three global slots are busy
    assert!(t.handshake_permit(c, false).await.is_none());
    // finishing one frees a slot straight away
    drop(a1);
    let _c1 = t.handshake_permit(c, false).await.expect("slot released");
    // per-address bookkeeping does not grow without bound
    assert!(t.hs_per_ip.lock().unwrap().len() <= 3);
    drop((_a2, _b1, _c1));
    assert!(t.hs_per_ip.lock().unwrap().is_empty());
}

static V7_08_CACHE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

struct ResetEvidenceCache;
impl Drop for ResetEvidenceCache {
    fn drop(&mut self) {
        crate::dataplane::ul_shaper::reset_cache_for_tests();
    }
}

#[tokio::test]
async fn v7_08_mock_router_fiber_healthy_cellular_v4_failed_reconnect_and_revocation() {
    tokio::time::timeout(Duration::from_secs(15), async {
    let _lock = V7_08_CACHE_LOCK.lock().await;
    let _reset = ResetEvidenceCache;
    crate::dataplane::ul_shaper::reset_cache_for_tests();
    crate::dataplane::ul_shaper::set_test_native_state(true, true, true, true);

    let dir = web_root("v7_08_router");
    let ctx = HttpCtx::for_tests(&dir);
    let app = ctx.app.clone();
    let (_, read_tok) = app.tokens.create("mon", crate::tokens::TokenKind::Read, None).unwrap();
    let (_, rw_tok) = app.tokens.create("ops", crate::tokens::TokenKind::Rw, None).unwrap();
    let (rep_info, rep_tok) = app
        .tokens
        .create("upstream-router", crate::tokens::TokenKind::Reporter, None)
        .unwrap();
    let (rep2_info, rep2_tok) = app
        .tokens
        .create("upstream-router-2", crate::tokens::TokenKind::Reporter, None)
        .unwrap();

    let auth_read = format!("Bearer {read_tok}");
    let auth_rw = format!("Bearer {rw_tok}");
    let auth_rep = format!("Bearer {rep_tok}");
    let auth_rep2 = format!("Bearer {rep2_tok}");
    let router = build_router(ctx);

    // 1. Poll GET /api/v1/assurance/router with Reporter token to obtain epoch + generation.
    let r = send(&router, Method::GET, "/api/v1/assurance/router", &[("authorization", &auth_rep)], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    let r_body = json(r).await;
    let epoch = r_body["epoch"].as_str().unwrap().to_string();
    assert_eq!(r_body["refreshIntervalMs"], 60_000);
    assert_eq!(r_body["maxTtlMs"], 180_000);
    let v4_gen = r_body["families"]["v4"]["generation"].clone();
    let v6_gen = r_body["families"]["v6"]["generation"].clone();

    // 2. Read and Rw tokens receive 403 on POST /api/v1/assurance/observations.
    let v4_fail_payload = serde_json::json!({
        "epoch": epoch,
        "generation": v4_gen,
        "sequence": 1,
        "family": "v4",
        "vantage": "downstream",
        "path": "cellular",
        "ageMs": 500,
        "ttlMs": 60000,
        "owner": "router",
        "passed": false
    })
    .to_string();
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_read)], &v4_fail_payload)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rw)], &v4_fail_payload)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Reject fiber observations, extra/unknown fields, and invalid owners.
    let fiber_payload = serde_json::json!({
        "epoch": epoch,
        "generation": v4_gen,
        "sequence": 1,
        "family": "v4",
        "vantage": "downstream",
        "path": "fiber",
        "ageMs": 500,
        "ttlMs": 60000,
        "owner": "router",
        "passed": true
    })
    .to_string();
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &fiber_payload)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let extra_field_payload = serde_json::json!({
        "epoch": epoch,
        "generation": v4_gen,
        "sequence": 1,
        "family": "v4",
        "vantage": "downstream",
        "path": "cellular",
        "ageMs": 500,
        "ttlMs": 60000,
        "owner": "router",
        "passed": true,
        "reporterId": "spoofed",
        "destination": "1.1.1.1"
    })
    .to_string();
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &extra_field_payload)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let bad_owner_payload = serde_json::json!({
        "epoch": epoch,
        "generation": v4_gen,
        "sequence": 1,
        "family": "v4",
        "vantage": "downstream",
        "path": "cellular",
        "ageMs": 500,
        "ttlMs": 60000,
        "owner": "modem",
        "passed": true
    })
    .to_string();
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &bad_owner_payload)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 4. Mock router reports cellular IPv4 failed (even though fiber may be healthy) & IPv6 passed.
    let resp4 = send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &v4_fail_payload).await;
    assert_eq!(resp4.status(), StatusCode::OK);
    let v6_ok_payload = serde_json::json!({
        "epoch": epoch,
        "generation": v6_gen,
        "sequence": 1,
        "family": "v6",
        "vantage": "downstream",
        "path": "cellular",
        "ageMs": 400,
        "ttlMs": 60000,
        "owner": "router",
        "passed": true
    })
    .to_string();
    let resp6 = send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &v6_ok_payload).await;
    assert_eq!(resp6.status(), StatusCode::OK);

    // Verify GET /api/v1/assurance reflects downstream v4 failed & downstream v6 verified while gateway v4 is unsupported (passthrough).
    let assurance = json(send(&router, Method::GET, "/api/v1/assurance", &[("authorization", &auth_read)], "").await).await;
    let paths = assurance["paths"].as_array().unwrap();
    let v4_gw = paths.iter().find(|p| p["family"] == "v4" && p["vantage"] == "gateway").unwrap();
    let v4_ds = paths.iter().find(|p| p["family"] == "v4" && p["vantage"] == "downstream").unwrap();
    let v6_ds = paths.iter().find(|p| p["family"] == "v6" && p["vantage"] == "downstream").unwrap();
    assert_eq!(v4_gw["verdict"], "unsupported");
    assert_eq!(v4_ds["verdict"], "failed");
    assert_eq!(v6_ds["verdict"], "verified");
    assert!(v4_ds["expiresInMs"].as_u64().unwrap() > 0);

    // Duplicate / out-of-order sequence rejected (409).
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &v4_fail_payload)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    // Conflicting second reporter token rejected while first reporter is bound.
    let conflict_payload = serde_json::json!({
        "epoch": epoch,
        "generation": v4_gen,
        "sequence": 2,
        "family": "v4",
        "vantage": "downstream",
        "path": "cellular",
        "ageMs": 200,
        "ttlMs": 60000,
        "owner": "router",
        "passed": true
    })
    .to_string();
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep2)], &conflict_payload)
            .await
            .status(),
        StatusCode::CONFLICT
    );

    // 5. Simulate bearer reconnect on v4: generation advances, old sequence/generation rejected, fresh sequence=1 accepted.
    crate::dataplane::ul_shaper::set_test_native_state(true, true, false, true);
    crate::dataplane::ul_shaper::set_test_native_state(true, true, true, true);
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &conflict_payload)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let r2 = json(send(&router, Method::GET, "/api/v1/assurance/router", &[("authorization", &auth_rep)], "").await).await;
    let new_v4_gen = r2["families"]["v4"]["generation"].clone();
    assert_ne!(new_v4_gen, v4_gen);
    let reconnected_ok = serde_json::json!({
        "epoch": epoch,
        "generation": new_v4_gen,
        "sequence": 1,
        "family": "v4",
        "vantage": "downstream",
        "path": "cellular",
        "ageMs": 100,
        "ttlMs": 60000,
        "owner": "router",
        "passed": true
    })
    .to_string();
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &reconnected_ok)
            .await
            .status(),
        StatusCode::OK
    );

    // 6. Revoking reporter token discards both slots and allows replacement reporter token to bind.
    app.tokens.revoke(&rep_info.id).unwrap();
    let after_revoke = json(send(&router, Method::GET, "/api/v1/assurance/router", &[("authorization", &auth_read)], "").await).await;
    assert_eq!(after_revoke["reporterBound"], false);
    assert_eq!(after_revoke["families"]["v4"]["verdict"], "unverified");
    assert_eq!(after_revoke["families"]["v6"]["verdict"], "unsupported");
    assert_eq!(after_revoke["families"]["v6"]["reasonCodes"], serde_json::json!(["passthrough"]));
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &reconnected_ok)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep2)], &reconnected_ok)
            .await
            .status(),
        StatusCode::OK
    );
    app.tokens.revoke(&rep2_info.id).unwrap();
    let _ = fs::remove_dir_all(&dir);
    })
    .await
    .expect("v7_08 mock router test timed out");
}

#[tokio::test]
async fn v7_08_revoke_all_immediately_clears_router_evidence_on_metrics() {
    let _lock = V7_08_CACHE_LOCK.lock().await;
    let _reset = ResetEvidenceCache;
    crate::dataplane::ul_shaper::reset_cache_for_tests();
    crate::dataplane::ul_shaper::set_test_native_state(true, false, true, false);

    let dir = web_root("v7_08_revoke_all_metrics");
    let ctx = HttpCtx::for_tests(&dir);
    let app = ctx.app.clone();
    let (rep_info, rep_tok) = app
        .tokens
        .create("r10-revall", crate::tokens::TokenKind::Reporter, None)
        .unwrap();
    let (_, read_tok) = app
        .tokens
        .create("mon-revall", crate::tokens::TokenKind::Read, None)
        .unwrap();
    let router = build_router(ctx);
    let auth_rep = format!("Bearer {rep_tok}");
    let auth_read = format!("Bearer {read_tok}");

    let r0 = json(send(&router, Method::GET, "/api/v1/assurance/router", &[("authorization", &auth_read)], "").await).await;
    let epoch = r0["epoch"].as_str().unwrap().to_string();
    let v4_gen = r0["families"]["v4"]["generation"].clone();
    let ok_obs = serde_json::json!({
        "epoch": epoch,
        "generation": v4_gen,
        "sequence": 1,
        "family": "v4",
        "vantage": "downstream",
        "path": "cellular",
        "ageMs": 100,
        "ttlMs": 60000,
        "owner": "router",
        "passed": true
    })
    .to_string();
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep)], &ok_obs)
            .await
            .status(),
        StatusCode::OK
    );
    assert!(
        crate::dataplane::ul_shaper::router_snapshot().reporter_bound,
        "downstream router reporter must be bound before revoke_all (token {})",
        rep_info.id
    );
    assert_eq!(
        crate::dataplane::wan_evidence()[1].verdict,
        cellcore_model::Verdict::Verified,
        "expected verified downstream cellular evidence before revoke_all"
    );

    // Trigger revoke_all(): bound router reporter must clear immediately without waiting for TTL.
    let revoked = app.tokens.revoke_all();
    assert_eq!(revoked.count, 2);
    assert!(
        !crate::dataplane::ul_shaper::router_snapshot().reporter_bound,
        "revoke_all must immediately unbind router reporter"
    );
    assert_eq!(
        crate::dataplane::wan_evidence()[1].verdict,
        cellcore_model::Verdict::Unverified,
        "revoke_all must immediately reset downstream cellular evidence to unverified"
    );

    // Also verify /api/v1/metrics gather_as resyncs reporter state if a stale observation remained.
    let (_read2_info, read2_tok) = app
        .tokens
        .create("mon-revall-2", crate::tokens::TokenKind::Read, None)
        .unwrap();
    let auth_read2 = format!("Bearer {read2_tok}");
    let metrics_after = send(&router, Method::GET, "/api/v1/metrics", &[("authorization", &auth_read2)], "").await;
    assert_eq!(metrics_after.status(), StatusCode::OK);
    let _ = axum::body::to_bytes(metrics_after.into_body(), 1024 * 1024).await.unwrap();

    let (rep2, rep2_tok) = app
        .tokens
        .create("r10-revall-2", crate::tokens::TokenKind::Reporter, None)
        .unwrap();
    let auth_rep2 = format!("Bearer {rep2_tok}");
    let r1 = json(send(&router, Method::GET, "/api/v1/assurance/router", &[("authorization", &auth_read2)], "").await).await;
    let rep2_obs = serde_json::json!({
        "epoch": r1["epoch"].as_str().unwrap(),
        "generation": r1["families"]["v4"]["generation"].clone(),
        "sequence": 1,
        "family": "v4",
        "vantage": "downstream",
        "path": "cellular",
        "ageMs": 100,
        "ttlMs": 60000,
        "owner": "router",
        "passed": true
    })
    .to_string();
    assert_eq!(
        send(&router, Method::POST, "/api/v1/assurance/observations", &[("authorization", &auth_rep2)], &rep2_obs)
            .await
            .status(),
        StatusCode::OK
    );
    assert!(crate::dataplane::ul_shaper::router_snapshot().reporter_bound);
    app.tokens.revoke(&rep2.id).unwrap();
    let metrics_final = send(&router, Method::GET, "/api/v1/metrics", &[("authorization", &auth_read2)], "").await;
    assert_eq!(metrics_final.status(), StatusCode::OK);
    assert!(!crate::dataplane::ul_shaper::router_snapshot().reporter_bound);
    assert_eq!(
        crate::dataplane::wan_evidence()[1].verdict,
        cellcore_model::Verdict::Unverified
    );

    let _ = fs::remove_dir_all(&dir);
}
