//! Route-level regression tests for input validation and safety (4.1.1 QA
//! findings). They drive the real router with an authenticated session; the
//! test AppState has no modem, so anything that reaches the AT queue fails
//! with 502 and every 4xx below is decided before a single AT write.

use std::{net::SocketAddr, time::Duration};

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};

use crate::{
    auth::AuthStore,
    http::{HttpCtx, build_router},
    paths::{TEST_ENV, TestEnv},
    state::AppState,
};

struct T {
    router: axum::Router,
    cookie: String,
    csrf: String,
    app: AppState,
    /// File/tool sandbox every request runs under. There is no "host paths"
    /// mode: a route test must never read or write the machine it runs on.
    env: TestEnv,
}

async fn setup(tag: &str) -> T {
    let dir = std::env::temp_dir().join(format!("qm-val-{tag}-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let auth = AuthStore::new(dir.join("sessions"));
    let app = AppState::for_tests(dir.clone(), auth.clone());
    let (root, bin) = (dir.join("root"), dir.join("bin"));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    let env = TestEnv { root: Some(root.display().to_string()), bin: Some(bin.display().to_string()) };
    build(app, auth, env).await
}

async fn build(app: AppState, auth: AuthStore, env: TestEnv) -> T {
    let ctx = HttpCtx {
        app: app.clone(),
        enforce_uhttpd_loopback: true,
    };
    let sess = auth.create_session().await.unwrap();
    T { router: build_router(ctx), cookie: format!("qm_session={}", sess.token), csrf: sess.csrf_token, app, env }
}

fn request(t: &T, method: Method, uri: &str, body: Body, len: Option<usize>, authed: bool) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri).header(header::HOST, "192.168.224.1");
    if authed {
        b = b.header(header::COOKIE, &t.cookie).header("x-qm-csrf", &t.csrf);
    }
    if let Some(n) = len {
        b = b.header(header::CONTENT_TYPE, "application/json").header(header::CONTENT_LENGTH, n);
    }
    let mut req = b.body(body).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 168, 224, 50], 40000))));
    req
}

async fn send(t: &T, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
    let text = if body.is_null() { String::new() } else { body.to_string() };
    let len = (!text.is_empty()).then_some(text.len());
    let fut = tower::ServiceExt::oneshot(t.router.clone(), request(t, method, uri, Body::from(text), len, true));
    let resp = TEST_ENV.scope(t.env.clone(), fut).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Summary of every audit entry so far.
fn audit_summaries(t: &T) -> Vec<String> {
    let v = serde_json::to_value(t.app.audit.query(&Default::default())).unwrap();
    v.as_array().unwrap().iter().map(|e| e["summary"].as_str().unwrap_or("").to_string()).collect()
}

async fn post(t: &T, uri: &str, body: Value) -> (StatusCode, Value) {
    send(t, Method::POST, uri, body).await
}

#[tokio::test]
async fn band_lock_refuses_empty_and_unknown_bands_before_any_write() {
    let t = setup("bands").await;
    // every RAT empty: would take the backup WAN off the air
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": [], "nsaNr5gBands": [], "nr5gBands": [] })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // mode unknown -> AUTO: every RAT must keep a band
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": [], "nr5gBands": ["41"] })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // ...unless the request itself picks a mode that does not use that RAT
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": [], "nsaNr5gBands": [], "nr5gBands": ["41"], "modePref": "LTE" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "LTE-only mode with no LTE band: {v}");
    // not a 3GPP band
    for bad in [json!(["999"]), json!(["0"]), json!(["200"])] {
        let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": bad, "nsaNr5gBands": ["41"], "nr5gBands": ["41"] })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"], "modePref": "GSM" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[tokio::test]
async fn band_lock_write_failure_reports_what_was_applied() {
    let t = setup("bandfail").await;
    // valid request, but the modem never confirms the first write
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2", "66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"] })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(v["status"], "error");
    assert_eq!(v["failed"], "lte_band", "{v}");
    assert_eq!(v["applied"], json!([]), "{v}");
    assert_eq!(v["notApplied"], json!(["nsa_nr5g_band", "nr5g_band"]), "{v}");
    assert_eq!(v["partial"], false, "{v}");
    assert!(v["error"].as_str().unwrap().contains("nothing was changed"), "{v}");
}

#[tokio::test]
async fn mode_request_is_validated_as_a_whole() {
    let t = setup("mode").await;
    for body in [
        json!({ "modePref": "LTE", "simSlot": 9 }),
        json!({ "modePref": "LTE", "apn": "a\"b" }),
        json!({ "nr5gDisableMode": 1, "simSlot": 0 }),
        json!({ "simSlot": 1, "apn": "ok.apn", "pdpType": "PPP" }),
        json!({ "pdpType": "IP" }),
    ] {
        let (s, v) = post(&t, "/api/v1/cellular/mode", body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
    // a valid request that the modem cannot confirm reports the failed step
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "simSlot": 2 })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(v["failed"], "sim_slot", "{v}");
}

#[tokio::test]
async fn cell_lock_enforces_3gpp_ranges() {
    let t = setup("lock").await;
    for body in [
        json!({ "rat": "lte", "pci": 504, "arfcn": 66786 }),
        json!({ "rat": "lte", "pci": -1, "arfcn": 66786 }),
        json!({ "rat": "lte", "pci": 1, "arfcn": -5 }),
        json!({ "rat": "lte", "pci": 1, "arfcn": 262_144 }),
        json!({ "rat": "nr5g", "pci": 1008, "arfcn": 521_310, "scs": 30, "band": 41 }),
        json!({ "rat": "nr5g", "pci": 1, "arfcn": 3_279_166, "scs": 30, "band": 41 }),
        json!({ "rat": "nr5g", "pci": 1, "arfcn": 521_310, "scs": 45, "band": 41 }),
        json!({ "rat": "nr5g", "pci": 1, "arfcn": 521_310, "scs": 30, "band": -41 }),
        json!({ "rat": "nr5g", "pci": 1, "arfcn": 521_310, "scs": 30, "band": 0 }),
    ] {
        let (s, v) = post(&t, "/api/v1/cellular/cell-lock", body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
    // in range: reaches the (absent) modem
    let (s, _) = post(&t, "/api/v1/cellular/cell-lock", json!({ "rat": "nr5g", "pci": 1007, "arfcn": 3_279_165, "scs": 240, "band": 261 })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    let (s, _) = post(&t, "/api/v1/cellular/cell-lock", json!({ "rat": "lte", "pci": 503, "arfcn": 262_143 })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn ping_targets_cannot_inject_arguments() {
    let t = setup("ping").await;
    for host in ["-f 8.8.8.8", "-f", "8.8.8.8 -s 65000", "a b", "$(reboot)", "--help", "1.1.1.1;reboot"] {
        let (s, v) = post(&t, "/api/v1/diagnostics/latency", json!({ "host": host })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "latency {host:?}: {v}");
        let (s, v) = post(&t, "/api/v1/diagnostics/quecwatch", json!({ "enabled": false, "pingTarget": host })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "quecwatch {host:?}: {v}");
    }
    let (s, v) = post(&t, "/api/v1/speedtest/start", json!({ "serverId": -5 })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[tokio::test]
async fn profile_delete_of_a_missing_index_is_404() {
    // Seed profiles.json with one profile (index 0): index 999 is missing -> 404.
    let (t, sbx) = setup_sandboxed("prof", None).await;
    sbx.seed_profiles(&profile0());
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/profiles?index=999", Value::Null).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // Valid fields + missing index -> 404
    let (s, v) = post(&t, "/api/v1/cellular/profiles", json!({ "index": 999, "name": "x", "iccid": "89012600000000000017", "apn": "a" })).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // Invalid fields or legacy/invalid networkType + missing index -> 400 (validated before index lookup)
    for body in [
        json!({ "index": 999, "name": "x", "iccid": "89012600000000000017", "apn": "a\"b" }),
        json!({ "index": 999, "name": "x", "iccid": "89012600000000000017", "apn": "a", "networkType": "WCDMA:LTE" }),
        json!({ "index": 999, "name": "x", "iccid": "89012600000000000017", "apn": "a", "networkType": "GSM" }),
        json!({ "name": "x", "iccid": "89012600000000000017", "apn": "a\"b" }),
        json!({ "name": "x\"y", "iccid": "89012600000000000017", "apn": "a" }),
        json!({ "name": "x", "iccid": "89012600000000000017", "apn": "a", "lteBands": "2;AT+CFUN=0" }),
        json!({ "name": "x", "iccid": "89012600000000000017", "apn": "a", "networkType": "GSM\"" }),
        json!({ "name": "x", "iccid": "89012600000000000017", "apn": "a", "ttl": "999" }),
        json!({ "name": "x", "iccid": "89012600000000000017", "apn": "a", "imei": "123" }),
    ] {
        let (s, v) = post(&t, "/api/v1/cellular/profiles", body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
}

#[tokio::test]
async fn maintenance_validates_schedule_and_smtp_before_writing() {
    let t = setup("maint").await;
    for body in [
        json!({ "scheduledRebootEnabled": true, "scheduledRebootTime": "99:99", "scheduledRebootDays": ["sunday"] }),
        json!({ "scheduledRebootEnabled": true, "scheduledRebootTime": "04:00", "scheduledRebootDays": ["someday"] }),
        json!({ "scheduledRebootEnabled": true, "scheduledRebootTime": "4:00\n* * * * * reboot", "scheduledRebootDays": ["sunday"] }),
        json!({ "scheduledRebootEnabled": true, "scheduledRebootTime": "04:00", "scheduledRebootDays": [] }),
        // a partial SMTP set is refused instead of silently ignored
        json!({ "smtpSender": "qa@example.com", "smtpPassword": "p" }),
        json!({ "smtpSender": "qa@example.com\nhost evil.example", "smtpPassword": "p", "smtpRecipient": "ops@example.com" }),
        json!({ "smtpSender": "qa@example.com", "smtpPassword": "p\npasswordeval rm -rf /", "smtpRecipient": "ops@example.com" }),
        json!({ "smtpSender": "qa@example.com", "smtpPassword": "p", "smtpRecipient": "-oQ/tmp/x@example.com" }),
        // the schedule is not written when the SMTP part of the same request is bad
        json!({ "scheduledRebootEnabled": true, "scheduledRebootTime": "04:00", "scheduledRebootDays": ["sunday"], "smtpSender": "bad", "smtpPassword": "p", "smtpRecipient": "ops@example.com" }),
    ] {
        let (s, v) = post(&t, "/api/v1/system/maintenance", body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
}

#[test]
fn smtp_addresses_cannot_become_flags_or_header_lists() {
    for bad in ["-oQ/tmp/x@example.com", "a@b,c@d", "a@b;c", "x <a@b>", "a@b\nBcc: c@d"] {
        assert!(!crate::handlers::is_plain_email(bad), "{bad:?}");
    }
    assert!(crate::handlers::is_plain_email("alerts+modem@example.com"));
}

#[tokio::test]
async fn tailscale_start_when_not_installed_is_409() {
    // the unit-test host has no /etc/init.d/tailscale (QM_ROOT is never set here)
    if std::path::Path::new("/etc/init.d/tailscale").exists() {
        return;
    }
    let t = setup("ts").await;
    let (s, v) = post(&t, "/api/v1/network/lan", json!({ "action": "tailscale_toggle", "enabled": true })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["error"].as_str().unwrap().contains("not installed"), "{v}");
}

#[tokio::test]
async fn empty_at_command_is_a_client_error() {
    let t = setup("at").await;
    for cmd in ["", "   ", "\t"] {
        let (s, v) = post(&t, "/api/v1/modem/at", json!({ "command": cmd, "confirm": true })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{cmd:?}: {v}");
    }
    let (s, v) = post(&t, "/api/v1/modem/at", json!({ "confirm": true })).await;
    assert!(s.is_client_error(), "missing command: {s} {v}");
}

// Raw /etc tarball upload tests removed in v4.2.0: admin/backup.rs was replaced by
// appbackup.rs declarative JSON backup/preview/apply under /api/v1/system/config-backup/*.

// ─────────────── radio safety, profiles, cell lock (4.1.1 re-review) ───────────────

use crate::fakeat::{Fail, FakeModem, Radio};

/// Per-test sandbox: a file root and a bin dir.
struct Sandbox {
    dir: std::path::PathBuf,
}

fn profile0() -> Value {
    json!([{
        "index": 0,
        "name": "TMO",
        "iccid": "89012600000000000017",
        "imei": "",
        "apn": "fast.t-mobile.com",
        "pdp_type": "IPV4V6",
        "lte_bands": "",
        "sa_nr5g_bands": "",
        "nsa_nr5g_bands": "",
        "network_type": "LTE:NR5G",
        "ttl": "0",
        "mobile_provider": "Other",
        "mbn_profile": "",
        "paused": "0"
    }])
}

impl Sandbox {
    fn new(tag: &str) -> (Sandbox, TestEnv) {
        let dir = std::env::temp_dir().join(format!("qm-sbx-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("root/etc/cellcore")).unwrap();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let env = TestEnv { root: Some(dir.join("root").display().to_string()), bin: Some(dir.join("bin").display().to_string()) };
        (Sandbox { dir }, env)
    }
    fn seed_profiles(&self, items: &Value) {
        let p = self.root().join("etc/cellcore/profiles.json");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, serde_json::to_vec_pretty(items).unwrap()).unwrap();
    }
    fn read_profiles(&self) -> Vec<Value> {
        let p = self.root().join("etc/cellcore/profiles.json");
        let raw = std::fs::read_to_string(&p).unwrap_or_else(|_| "[]".into());
        serde_json::from_str(&raw).unwrap()
    }
    fn root(&self) -> std::path::PathBuf {
        self.dir.join("root")
    }
}

async fn setup_sandboxed(tag: &str, modem: Option<&FakeModem>) -> (T, Sandbox) {
    let (sbx, env) = Sandbox::new(tag);
    let www = sbx.dir.join("www");
    let _ = std::fs::create_dir_all(&www);
    let auth = AuthStore::new(sbx.dir.join("sessions"));
    let app = match modem {
        Some(m) => AppState::for_tests_with_smd(www, auth.clone(), m.client()),
        None => AppState::for_tests(www, auth.clone()),
    };
    (build(app, auth, env).await, sbx)
}

async fn setup_modem(tag: &str, radio: Radio) -> (T, FakeModem, Sandbox) {
    let m = FakeModem::new(radio);
    let (t, sbx) = setup_sandboxed(tag, Some(&m)).await;
    (t, m, sbx)
}

/// RATs a mode lets the modem use, [LTE, NR5G-NSA, NR5G-SA]. Written out
/// here from the Quectel semantics (nr5g_disable_mode 1 = SA off, 2 = NSA
/// off), not derived from the code under test.
fn allowed(mode: &str, disable: i32) -> [bool; 3] {
    match (mode, disable) {
        ("LTE", _) => [true, false, false],
        ("NR5G", 1) => [false, false, false],
        ("NR5G", _) => [false, false, true],
        (_, 1) => [true, true, false],
        (_, 2) => [true, false, true],
        _ => [true, true, true],
    }
}

fn has_bands(r: &Radio) -> [bool; 3] {
    [!r.lte.is_empty(), !r.nsa.is_empty(), !r.sa.is_empty()]
}

/// The invariant: at least one RAT the mode allows has at least one band.
fn usable(r: &Radio) -> bool {
    allowed(&r.mode, r.disable).iter().zip(has_bands(r)).any(|(a, b)| *a && b)
}

/// What the band lock enforces on top: no allowed RAT is left without bands.
fn strict_ok(r: &Radio) -> bool {
    usable(r) && allowed(&r.mode, r.disable).iter().zip(has_bands(r)).all(|(a, b)| !*a || b)
}

fn pattern(p: u8) -> (Vec<&'static str>, Vec<&'static str>, Vec<&'static str>) {
    (
        if p & 1 != 0 { vec!["2", "66"] } else { vec![] },
        if p & 2 != 0 { vec!["41"] } else { vec![] },
        if p & 4 != 0 { vec!["41", "71"] } else { vec![] },
    )
}

fn start_states() -> Vec<Radio> {
    vec![
        Radio::new("2:4:66", "41", "41:71", "AUTO", 0),
        Radio::new("2", "", "", "LTE", 0),
        Radio::new("", "", "41", "NR5G", 0),
        Radio::new("12", "71", "", "LTE:NR5G", 1),
        Radio::new("12", "", "71", "AUTO", 2),
        Radio::new("", "", "25", "NR5G", 2),
    ]
}

#[tokio::test]
async fn band_lock_invariant_holds_for_every_mode_and_band_combination() {
    let (t, m, _sbx) = setup_modem("inv-bands", Radio::new("2", "", "", "LTE", 0)).await;
    let (mut checked, mut accepted) = (0, 0);
    for start in start_states() {
        assert!(strict_ok(&start), "start state {start:?}");
        for mode in [None, Some("AUTO"), Some("LTE"), Some("NR5G"), Some("LTE:NR5G")] {
            for disable in [None, Some(0), Some(1), Some(2)] {
                for p in 0..8u8 {
                    m.reset(start.clone());
                    let (lte, nsa, sa) = pattern(p);
                    let mut body = json!({ "lteBands": lte, "nsaNr5gBands": nsa, "nr5gBands": sa });
                    if let Some(md) = mode {
                        body["modePref"] = json!(md);
                    }
                    if let Some(d) = disable {
                        body["nr5gDisableMode"] = json!(d);
                    }
                    let target = Radio::new(
                        &lte.join(":"),
                        &nsa.join(":"),
                        &sa.join(":"),
                        mode.unwrap_or(&start.mode),
                        disable.unwrap_or(start.disable),
                    );
                    let (s, v) = post(&t, "/api/v1/cellular/bands", body.clone()).await;
                    let ctx = format!("start {start:?} body {body} -> {s} {v}");
                    if strict_ok(&target) {
                        assert_eq!(s, StatusCode::OK, "valid change refused: {ctx}");
                        assert_eq!(m.radio(), target, "{ctx}");
                        for snap in m.snapshots() {
                            assert!(usable(&snap), "intermediate state has no usable RAT: {snap:?} {ctx}");
                            assert!(strict_ok(&snap), "intermediate state strands an allowed RAT: {snap:?} {ctx}");
                        }
                        accepted += 1;
                    } else {
                        assert_eq!(s, StatusCode::BAD_REQUEST, "unusable change accepted: {ctx}");
                        assert_eq!(m.writes(), Vec::<String>::new(), "refused but written: {ctx}");
                        assert_eq!(m.radio(), start, "{ctx}");
                    }
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 6 * 5 * 4 * 8);
    assert!(accepted > 100 && checked - accepted > 100, "{accepted} of {checked} accepted");
}

#[tokio::test]
async fn nr5g_only_with_sa_disabled_is_refused_everywhere() {
    let (t, m, _sbx) = setup_modem("nr5g-sa-off", Radio::new("2:66", "41", "41:71", "AUTO", 0)).await;
    // the verifiers' bypass: every list empty, NR5G-only with SA disabled
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": [], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "NR5G", "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // ...with bands on every RAT it is still a mode with no usable RAT
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"], "modePref": "NR5G", "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // network mode: refused regardless of the bands, with a plain message
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "NR5G", "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let msg = v["error"].as_str().unwrap_or_default();
    assert!(msg.contains("NR5G") && msg.contains("SA"), "{v}");
    // half of it, with the other half already on the modem
    m.reset(Radio::new("2:66", "41", "41:71", "AUTO", 1));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "NR5G" })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    m.reset(Radio::new("", "", "41", "NR5G", 0));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": [], "nsaNr5gBands": [], "nr5gBands": ["41"], "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(m.writes(), Vec::<String>::new());
    // a backup that carries the combination is rejected before anything is applied
    let mut b = serde_json::to_value(crate::appbackup::tests::sample()).unwrap();
    b["radio"]["modePref"] = json!("NR5G");
    b["radio"]["nr5gDisableMode"] = json!(1);
    let (s, v) = post(&t, "/api/v1/system/config-backup/apply", json!({ "bundle": b, "items": ["radio.mode"], "confirm": "RESTORE" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(m.writes(), Vec::<String>::new());
}

#[tokio::test]
async fn network_mode_invariant_holds_for_every_mode_and_band_combination() {
    let (t, m, _sbx) = setup_modem("inv-mode", Radio::new("2", "", "", "LTE", 0)).await;
    for p in 0..8u8 {
        let (lte, nsa, sa) = pattern(p);
        let lists = (lte.join(":"), nsa.join(":"), sa.join(":"));
        // the first mode under which these bands are a valid starting point
        let start = [("AUTO", 0), ("LTE:NR5G", 1), ("AUTO", 2), ("LTE", 0), ("NR5G", 0)]
            .iter()
            .map(|(md, d)| Radio::new(&lists.0, &lists.1, &lists.2, md, *d))
            .find(strict_ok)
            .unwrap_or_else(|| Radio::new(&lists.0, &lists.1, &lists.2, "AUTO", 0));
        for mode in [None, Some("AUTO"), Some("LTE"), Some("NR5G"), Some("LTE:NR5G")] {
            for disable in [None, Some(0), Some(1), Some(2)] {
                if mode.is_none() && disable.is_none() {
                    continue;
                }
                m.reset(start.clone());
                let mut body = json!({});
                if let Some(md) = mode {
                    body["modePref"] = json!(md);
                }
                if let Some(d) = disable {
                    body["nr5gDisableMode"] = json!(d);
                }
                let target = Radio { mode: mode.unwrap_or(&start.mode).to_string(), disable: disable.unwrap_or(start.disable), ..start.clone() };
                let (s, v) = post(&t, "/api/v1/cellular/mode", body.clone()).await;
                let ctx = format!("start {start:?} body {body} -> {s} {v}");
                if strict_ok(&target) {
                    assert_eq!(s, StatusCode::OK, "valid mode refused: {ctx}");
                    assert_eq!(m.radio(), target, "{ctx}");
                    if strict_ok(&start) {
                        for snap in m.snapshots() {
                            assert!(strict_ok(&snap), "intermediate state {snap:?}: {ctx}");
                        }
                    }
                } else {
                    assert_eq!(s, StatusCode::CONFLICT, "unusable mode accepted: {ctx}");
                    assert_eq!(m.writes(), Vec::<String>::new(), "{ctx}");
                }
            }
        }
    }
}

fn w(cmds: &[&str]) -> Vec<String> {
    cmds.iter().map(|c| c.to_string()).collect()
}

#[tokio::test]
async fn radio_writes_widen_first_then_mode_then_narrow() {
    let (t, m, _sbx) = setup_modem("order", Radio::new("2:4:66", "41", "41:71", "AUTO", 0)).await;
    // AUTO -> LTE-only: NR lists are cleared only once the mode no longer uses them
    // (nr5gDisableMode is already 0, so that no-op write is skipped).
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2", "66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "nr5gDisableMode": 0 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        m.writes(),
        w(&[
            "AT+QNWPREFCFG=\"lte_band\",2:66",
            "AT+QNWPREFCFG=\"mode_pref\",LTE",
            "AT+QNWPREFCFG=\"nsa_nr5g_band\",0",
            "AT+QNWPREFCFG=\"nr5g_band\",0",
        ])
    );
    assert!(m.snapshots().iter().all(strict_ok), "{:?}", m.snapshots());

    // LTE-only -> AUTO with SA disabled: the bands the new mode needs first, and
    // SA is disabled before AUTO lands (AUTO with SA still enabled would use SA
    // while it has no band). lte_band and nr5g_band already match, so skipped.
    m.reset(Radio::new("2", "", "", "LTE", 0));
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": ["41"], "nr5gBands": [], "modePref": "AUTO", "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        m.writes(),
        w(&[
            "AT+QNWPREFCFG=\"nsa_nr5g_band\",41",
            "AT+QNWPREFCFG=\"nr5g_disable_mode\",1",
            "AT+QNWPREFCFG=\"mode_pref\",AUTO",
        ])
    );
    assert!(m.snapshots().iter().all(strict_ok), "{:?}", m.snapshots());

    // network mode alone, same rule: AUTO,1 (no SA band) -> LTE,0 writes the mode first
    m.reset(Radio::new("2", "41", "", "AUTO", 1));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "nr5gDisableMode": 0 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.writes(), w(&["AT+QNWPREFCFG=\"mode_pref\",LTE", "AT+QNWPREFCFG=\"nr5g_disable_mode\",0"]));
    assert!(m.snapshots().iter().all(strict_ok), "{:?}", m.snapshots());
    m.reset(Radio::new("2", "41", "", "LTE", 0));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "AUTO", "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.writes(), w(&["AT+QNWPREFCFG=\"nr5g_disable_mode\",1", "AT+QNWPREFCFG=\"mode_pref\",AUTO"]));
    assert!(m.snapshots().iter().all(strict_ok), "{:?}", m.snapshots());
}

#[tokio::test]
async fn failed_radio_write_rolls_back_what_was_applied() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, _sbx) = setup_modem("rollback", start.clone()).await;
    let lte_only = json!({ "lteBands": ["2", "66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "nr5gDisableMode": 0 });

    // modem ERROR on the mode write: 422, the LTE list already written is restored
    m.fail("\"mode_pref\",", Fail::Cme(50), Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/bands", lte_only.clone()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["failed"], "mode_pref", "{v}");
    assert_eq!(v["applied"], json!(["lte_band"]), "{v}");
    assert_eq!(v["notApplied"], json!(["nsa_nr5g_band", "nr5g_band"]), "{v}");
    assert_eq!(v["partial"], true, "{v}");
    assert_eq!(v["rollback"]["attempted"], true, "{v}");
    assert_eq!(v["rollback"]["ok"], true, "{v}");
    assert_eq!(v["rollback"]["restored"], json!(["lte_band"]), "{v}");
    assert!(v["error"].as_str().unwrap().contains("CME ERROR: 50"), "{v}");
    assert_eq!(
        m.writes(),
        w(&["AT+QNWPREFCFG=\"lte_band\",2:66", "AT+QNWPREFCFG=\"mode_pref\",LTE", "AT+QNWPREFCFG=\"lte_band\",2:4:66"])
    );
    assert_eq!(m.radio(), start);
    assert!(m.snapshots().iter().all(strict_ok), "{:?}", m.snapshots());

    // the line drops on the mode write: 502, rollback over the reopened line
    m.reset(start.clone());
    m.fail("\"mode_pref\",", Fail::Drop, Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/bands", lte_only.clone()).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(v["failed"], "mode_pref", "{v}");
    assert_eq!(v["rollback"]["ok"], true, "{v}");
    assert_eq!(m.radio(), start);

    // the rollback itself fails: reported, not hidden
    m.reset(start.clone());
    m.fail("\"mode_pref\",", Fail::Error, Some(1));
    m.fail("\"lte_band\",2:4:66", Fail::Error, None);
    let (s, v) = post(&t, "/api/v1/cellular/bands", lte_only).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["rollback"]["attempted"], true, "{v}");
    assert_eq!(v["rollback"]["ok"], false, "{v}");
    assert_eq!(v["rollback"]["failed"], json!(["lte_band"]), "{v}");
    assert!(v["error"].as_str().unwrap().to_ascii_lowercase().contains("rollback failed"), "{v}");

    // network settings: the mode change is undone when the SIM switch fails
    m.reset(Radio::new("2", "41", "41", "AUTO", 1));
    m.fail("AT+QUIMSLOT=", Fail::Cme(3), Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "nr5gDisableMode": 0, "simSlot": 2 })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["failed"], "sim_slot", "{v}");
    assert_eq!(v["applied"], json!(["nr5g_disable_mode"]), "{v}");
    assert_eq!(v["rollback"]["ok"], true, "{v}");
    assert_eq!(
        m.writes(),
        w(&["AT+QNWPREFCFG=\"nr5g_disable_mode\",0", "AT+QUIMSLOT=2", "AT+QNWPREFCFG=\"nr5g_disable_mode\",1"])
    );
    assert_eq!(m.radio().disable, 1);

    // ...and the SIM slot when the APN write fails
    m.reset(Radio::new("2", "41", "41", "AUTO", 0));
    m.fail("AT+CGDCONT=", Fail::Error, Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "simSlot": 2, "apn": "new.apn" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["applied"], json!(["sim_slot"]), "{v}");
    assert_eq!(v["rollback"]["restored"], json!(["sim_slot"]), "{v}");
    assert_eq!(m.with(|s| s.sim_slot), 1);
    assert_eq!(m.with(|s| s.cgdcont.1.clone()), "old.apn");
}

#[tokio::test]
async fn restore_applies_mode_and_bands_as_one_change() {
    // the device has LTE only; the backup (consistent) is LTE:NR5G with full lists
    let (t, m, _sbx) = setup_modem("restore", Radio::new("2", "", "", "LTE", 0)).await;
    let bundle = serde_json::to_value(crate::appbackup::tests::sample()).unwrap();
    let (s, v) = post(&t, "/api/v1/system/config-backup/apply", json!({ "bundle": bundle, "items": ["radio.mode", "radio.bands"], "confirm": "RESTORE" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["results"].as_array().unwrap().iter().all(|r| r["ok"] == true), "{v}");
    assert_eq!(m.radio(), Radio::new("2:66", "41", "41:71", "LTE:NR5G", 0));
    assert!(m.snapshots().iter().all(strict_ok), "{:?}", m.snapshots());
    assert_eq!(
        m.writes(),
        w(&[
            "AT+QNWPREFCFG=\"lte_band\",2:66",
            "AT+QNWPREFCFG=\"nsa_nr5g_band\",41",
            "AT+QNWPREFCFG=\"nr5g_band\",41:71",
            "AT+QNWPREFCFG=\"mode_pref\",LTE:NR5G",
        ])
    );
    // mode alone is still checked against the bands on the device
    m.reset(Radio::new("2", "", "", "LTE", 0));
    let (s, v) = post(&t, "/api/v1/system/config-backup/apply", json!({ "bundle": bundle, "items": ["radio.mode"], "confirm": "RESTORE" })).await;
    assert_eq!(s, StatusCode::MULTI_STATUS, "{v}");
    assert_eq!(m.writes(), Vec::<String>::new());
}

#[tokio::test]
async fn band_checks_never_trust_a_stale_mode() {
    let (t, m, _sbx) = setup_modem("stale", Radio::new("2", "", "", "LTE", 0)).await;
    let lte_only = json!({ "lteBands": ["2"], "nsaNr5gBands": [], "nr5gBands": [] });
    // the daemon learns LTE-only...
    let (s, _) = send(&t, Method::GET, "/api/v1/cellular/mode", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    // ...then cellctl / the menu / r10-modem-ctl switch the modem to AUTO over IPC
    let r = crate::ipc::dispatch_ipc(
        t.app.clone(),
        crate::ipc::IpcRequest::QuectelAt { command: "AT+QNWPREFCFG=\"mode_pref\",AUTO".into(), timeout_secs: Some(5) },
        true,
    )
    .await;
    assert!(r.ok, "{:?}", r.error);
    // an LTE-only band lock would now leave NSA/SA (used by AUTO) without bands
    let (s, v) = post(&t, "/api/v1/cellular/bands", lte_only.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(m.writes(), w(&["AT+QNWPREFCFG=\"mode_pref\",AUTO"]));

    // same, when the mode cannot be re-read: the IPC write must have dropped
    // the cached LTE-only mode, so the strictest assumption applies
    m.reset(Radio::new("2", "", "", "LTE", 0));
    let (s, _) = send(&t, Method::GET, "/api/v1/cellular/mode", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    let r = crate::ipc::dispatch_ipc(
        t.app.clone(),
        crate::ipc::IpcRequest::QuectelAt { command: "at+qnwprefcfg=\"mode_pref\",AUTO".into(), timeout_secs: Some(5) },
        true,
    )
    .await;
    assert!(r.ok, "{:?}", r.error);
    m.fail("AT+QNWPREFCFG=\"mode_pref\"", Fail::Error, None);
    let (s, v) = post(&t, "/api/v1/cellular/bands", lte_only).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(m.radio().nsa, "");
    assert_eq!(m.writes(), w(&["at+qnwprefcfg=\"mode_pref\",AUTO"]));
}

#[tokio::test]
async fn cell_lock_reports_modem_and_persistence_failures() {
    let (t, m, sbx) = setup_modem("lockfail", Radio::new("2", "41", "41", "AUTO", 0)).await;
    let lte = json!({ "rat": "lte", "pci": 371, "arfcn": 66786, "persist": true });
    // success: locked, persisted, save_ctrl sent
    let (s, v) = post(&t, "/api/v1/cellular/cell-lock", lte.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let saved = std::fs::read_to_string(sbx.root().join("etc/cellcore/settings.json")).unwrap();
    assert!(saved.contains("1,66786,371"), "{saved}");
    assert_eq!(m.with(|s| s.save_ctrl.clone()), Some("1,0".to_string()));

    // the modem refuses save_ctrl (persisting the lock across reboots): 422
    m.fail("\"save_ctrl\",", Fail::Cme(3), Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/cell-lock", lte.clone()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v["error"].as_str().unwrap().contains("save_ctrl"), "{v}");

    // the settings file cannot be written: 500
    let qm_dir = sbx.root().join("etc/cellcore");
    std::fs::remove_dir_all(&qm_dir).unwrap();
    std::fs::write(&qm_dir, b"not a directory").unwrap();
    let (s, v) = post(&t, "/api/v1/cellular/cell-lock", lte.clone()).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/cell-lock", json!({ "scheduleEnabled": true, "startTime": "01:00", "endTime": "02:00" })).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    std::fs::remove_file(&qm_dir).unwrap();

    // unlock: a modem ERROR is a 422, a dropped line a 502, never success
    m.fail("\"common/4g\",0", Fail::Cme(3), Some(1));
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/cell-lock?rat=lte", Value::Null).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(m.with(|s| s.lock4g.clone()), Some("1,66786,371".to_string()), "still locked");
    assert_eq!(t.app.settings.read().await.cell_lock_lte, "1,66786,371", "the lock is still recorded");
    m.fail("\"common/5g\",0", Fail::Drop, Some(1));
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/cell-lock", Value::Null).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/cell-lock", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.with(|s| (s.lock4g.clone(), s.lock5g.clone())), (None, None));
    let saved = std::fs::read_to_string(sbx.root().join("etc/cellcore/settings.json")).unwrap();
    assert!(!saved.contains("1,66786,371"), "unlock is persisted: {saved}");
}

const ICCID: &str = "89012600000000000017";

#[tokio::test]
async fn profile_names_and_network_types_accept_benign_text() {
    let (t, sbx) = setup_sandboxed("prof-text", None).await;
    sbx.seed_profiles(&profile0());
    // (WCDMA:LTE was accepted as new input before 4.1.1 round 3; new input is
    // now the canonical set, so it moved to the refused list below and the
    // stored-verbatim check moved to a canonical combination.)
    for (name, net) in [("Mom's SIM", "LTE:NR5G"), ("Work (backup) #2 & co.", ""), ("Café ✓", "nr5g"), ("x`y", "NR5G:LTE")] {
        let (s, v) = post(&t, "/api/v1/cellular/profiles", json!({ "name": name, "iccid": ICCID, "apn": "fast.t-mobile.com", "networkType": net })).await;
        assert_eq!(s, StatusCode::OK, "{name:?} / {net:?}: {v}");
    }
    let stored = sbx.read_profiles();
    assert!(stored.iter().any(|p| p["name"] == "Mom's SIM" && p["network_type"] == "LTE:NR5G"), "{stored:?}");
    assert!(stored.iter().any(|p| p["name"] == "Café ✓" && p["network_type"] == "NR5G"), "known values are normalised: {stored:?}");
    assert!(stored.iter().any(|p| p["name"] == "x`y" && p["network_type"] == "NR5G:LTE"), "{stored:?}");
    assert!(!stored.iter().any(|p| p["network_type"].as_str().unwrap_or_default().contains("WCDMA")), "{stored:?}");
    assert!(stored.iter().any(|p| p["name"] == "Work (backup) #2 & co." && p["network_type"] == ""), "{stored:?}");
    // still refused: control characters, double quotes, backslashes, colons in
    // names; anything in a network type that is not a mode token list
    for body in [
        json!({ "name": "a\nb", "iccid": ICCID, "apn": "a" }),
        json!({ "name": "a\u{7f}b", "iccid": ICCID, "apn": "a" }),
        json!({ "name": "a\"b", "iccid": ICCID, "apn": "a" }),
        json!({ "name": "a\\b", "iccid": ICCID, "apn": "a" }),
        json!({ "name": "a:b", "iccid": ICCID, "apn": "a" }),
        json!({ "name": "x".repeat(65), "iccid": ICCID, "apn": "a" }),
        json!({ "name": "x", "iccid": ICCID, "apn": "a", "networkType": "LTE,NR5G" }),
        json!({ "name": "x", "iccid": ICCID, "apn": "a", "networkType": "LTE NR5G" }),
        json!({ "name": "x", "iccid": ICCID, "apn": "a", "networkType": "LTE;+CFUN=0" }),
        json!({ "name": "x", "iccid": ICCID, "apn": "a", "networkType": "A".repeat(33) }),
        json!({ "name": "x`y", "iccid": ICCID, "apn": "a", "networkType": "WCDMA:LTE" }),
    ] {
        let (s, v) = post(&t, "/api/v1/cellular/profiles", body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
    // a stored name with an apostrophe reads back intact from profiles.json
    sbx.seed_profiles(&json!([{
        "index": 0,
        "name": "Mom's SIM",
        "iccid": ICCID,
        "imei": "",
        "apn": "a",
        "pdp_type": "IPV4V6",
        "lte_bands": "",
        "sa_nr5g_bands": "",
        "nsa_nr5g_bands": "",
        "network_type": "LTE:NR5G",
        "ttl": "0",
        "mobile_provider": "Other",
        "mbn_profile": "",
        "paused": "0"
    }]));
    let (s, v) = send(&t, Method::GET, "/api/v1/cellular/profiles", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["profiles"][0]["name"], "Mom's SIM", "{v}");

    // Default SIM-less profiles (omitted or empty iccid) succeed with valid 3GPP PDP types,
    // while non-empty invalid iccid ("*", short digits) and non-3GPP PDP ("IPV4") are refused.
    for ok_body in [
        json!({ "name": "Default SIM-less", "apn": "internet", "pdpType": "IPV4V6" }),
        json!({ "name": "Default IPv4", "iccid": "", "apn": "fast.t-mobile.com", "pdpType": "IP" }),
        json!({ "name": "Default IPv6", "iccid": "   ", "apn": "ims", "pdpType": "IPV6" }),
    ] {
        let (s, v) = post(&t, "/api/v1/cellular/profiles", ok_body.clone()).await;
        assert_eq!(s, StatusCode::OK, "{ok_body}: {v}");
    }
    let (s, v) = send(&t, Method::GET, "/api/v1/cellular/profiles", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let names: Vec<&str> = v["profiles"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
    assert!(names.contains(&"Default SIM-less"), "{names:?}");
    assert!(names.contains(&"Default IPv4"), "{names:?}");
    for bad_body in [
        json!({ "name": "Wildcard", "iccid": "*", "apn": "internet", "pdpType": "IPV4V6" }),
        json!({ "name": "Short", "iccid": "12345", "apn": "internet", "pdpType": "IPV4V6" }),
        json!({ "name": "BadPdp", "iccid": "", "apn": "internet", "pdpType": "IPV4" }),
    ] {
        let (s, v) = post(&t, "/api/v1/cellular/profiles", bad_body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad_body}: {v}");
    }
}

#[tokio::test]
async fn profile_bands_and_ttl_are_strict() {
    let (t, m, sbx) = setup_modem("prof-num", Radio::new("2", "41", "41", "AUTO", 0)).await;
    sbx.seed_profiles(&profile0());
    // a name of its own each time, so that only the value under test decides
    let count = std::cell::Cell::new(0);
    let base = |k: &str, v: &str| {
        count.set(count.get() + 1);
        let mut b = json!({ "name": format!("x{}", count.get()), "iccid": ICCID, "apn": "a" });
        b[k] = json!(v);
        b
    };
    for (k, v) in [
        ("lteBands", "0"),
        ("lteBands", "999"),
        ("lteBands", "0:0:000"),
        ("lteBands", "200"),
        ("lteBands", "2::66"),
        ("lteBands", "2;AT"),
        ("saNr5gBands", "0"),
        ("saNr5gBands", "300"),
        ("nsaNr5gBands", "999"),
        ("ttl", "+5"),
        ("ttl", "064"),
        ("ttl", "256"),
        ("ttl", "-1"),
        ("ttl", "1.5"),
        ("ttl", " 6 4"),
    ] {
        let (s, r) = post(&t, "/api/v1/cellular/profiles", base(k, v)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{k}={v:?}: {r}");
    }
    for (k, v, stored) in [
        ("lteBands", "2:66:71", "2:66:71"),
        ("lteBands", "2,66", "2:66"),
        ("lteBands", "", ""),
        ("saNr5gBands", "41:258", "41:258"),
        ("ttl", "0", "0"),
        ("ttl", "", "0"),
        ("ttl", "1", "1"),
        ("ttl", "65", "65"),
        ("ttl", "255", "255"),
    ] {
        let (s, r) = post(&t, "/api/v1/cellular/profiles", base(k, v)).await;
        assert_eq!(s, StatusCode::OK, "{k}={v:?}: {r}");
        let warnings = r["warnings"].as_array().cloned().unwrap_or_default();
        if v.contains(',') {
            assert!(
                warnings.iter().any(|w| w.as_str().unwrap_or_default().contains("comma")),
                "expected comma conversion warning for {k}={v:?}: {r}"
            );
        } else {
            assert!(warnings.is_empty(), "unexpected warning for {k}={v:?}: {r}");
        }
        let key = match k {
            "lteBands" => "lte_bands",
            "saNr5gBands" => "sa_nr5g_bands",
            _ => "ttl",
        };
        let items = sbx.read_profiles();
        let last = items.last().expect("saved profile");
        assert_eq!(last[key], stored, "{k}={v:?}: {last}");
    }
    // legacy "0,2,66" as new POST input is refused with 400 (band 0 invalid)
    let (s, r) = post(&t, "/api/v1/cellular/profiles", base("lteBands", "0,2,66")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    // once the modem has reported its bands, a 3GPP band it lacks is refused
    let (s, _) = send(&t, Method::GET, "/api/v1/cellular/bands", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!m.with(|s| s.policy.0.split(':').any(|b| b == "8")));
    let (s, r) = post(&t, "/api/v1/cellular/profiles", base("lteBands", "2:8")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
}

#[tokio::test]
async fn profile_lookup_errors_are_not_reported_as_missing() {
    let (t, sbx) = setup_sandboxed("prof-err", None).await;
    sbx.seed_profiles(&profile0());
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/profiles?index=0", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // no profiles.json at all: nothing exists -> 404
    let path = sbx.root().join("etc/cellcore/profiles.json");
    let _ = std::fs::remove_file(&path);
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/profiles?index=0", Value::Null).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // corrupt profiles.json: a server error, not 404
    std::fs::write(&path, "{not valid json").unwrap();
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/profiles?index=0", Value::Null).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert!(v["error"].as_str().unwrap().contains("Corrupt profiles store"), "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/profiles", json!({ "index": 0, "name": "x", "iccid": ICCID, "apn": "a" })).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/profiles/pause", json!({ "index": 0, "paused": true })).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    // unreadable profiles.json (directory instead of file): I/O error -> 500
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/profiles?index=0", Value::Null).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert!(v["error"].as_str().unwrap().contains("Could not read profiles"), "{v}");
}

// ───────────── radio safety: lost replies, repair, serialization (round 3) ─────────────

const LTE_266: &str = "AT+QNWPREFCFG=\"lte_band\",2:66";
const MODE_LTE: &str = "AT+QNWPREFCFG=\"mode_pref\",LTE";
const DIS_0: &str = "AT+QNWPREFCFG=\"nr5g_disable_mode\",0";
const NSA_0: &str = "AT+QNWPREFCFG=\"nsa_nr5g_band\",0";
const SA_0: &str = "AT+QNWPREFCFG=\"nr5g_band\",0";

fn bands_json(list: &str) -> Value {
    json!(list.split(':').filter(|b| !b.is_empty()).collect::<Vec<_>>())
}

/// The `finalState` a failure response must carry for this radio.
fn radio_json(r: &Radio) -> Value {
    json!({
        "lteBands": bands_json(&r.lte),
        "nsaNr5gBands": bands_json(&r.nsa),
        "nr5gBands": bands_json(&r.sa),
        "modePref": r.mode,
        "nr5gDisableMode": r.disable,
    })
}

/// A failed radio change: never a success, and what it reports about the
/// modem is what the modem holds. `safe` must be true (every case here keeps
/// the line readable, so the daemon can always verify and repair).
fn assert_honest_and_safe(m: &FakeModem, start: &Radio, s: StatusCode, v: &Value, ctx: &str) {
    assert!(s == StatusCode::UNPROCESSABLE_ENTITY || s == StatusCode::BAD_GATEWAY, "a failed change must be 422/502: {ctx}");
    let fin = m.radio();
    assert_eq!(v["rollback"]["safe"], true, "{ctx}");
    assert!(usable(&fin) && strict_ok(&fin), "final radio {fin:?} breaks the invariant: {ctx}");
    assert_eq!(v["rollback"]["finalState"], radio_json(&fin), "reported final state is not the modem's: {ctx}");
    assert_eq!(v["rollback"]["ok"] == true, fin == *start, "rollback.ok must mean back at the pre-request state ({fin:?}): {ctx}");
    for snap in m.snapshots() {
        assert!(usable(&snap) && strict_ok(&snap), "intermediate state {snap:?}: {ctx}");
    }
}

#[tokio::test]
async fn lost_reply_writes_are_reconciled_from_the_modem() {
    // disable=2 so nr5g_disable_mode=0 also changes its key (all 5 radio steps run).
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 2);
    let (t, m, _sbx) = setup_modem("lost", start.clone()).await;
    let lte_only = json!({ "lteBands": ["2", "66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "nr5gDisableMode": 0 });
    // every write of the plan is applied by the modem (reply lost or apply-then-refuse)
    // or dropped before being applied.
    for (cmd, key) in [(LTE_266, "lte_band"), (MODE_LTE, "mode_pref"), (DIS_0, "nr5g_disable_mode"), (NSA_0, "nsa_nr5g_band"), (SA_0, "nr5g_band")] {
        for (fail, want_status, want_applied) in [
            (Fail::ApplyDrop, StatusCode::BAD_GATEWAY, true),
            (Fail::Drop, StatusCode::BAD_GATEWAY, false),
            (Fail::ApplyCme(50), StatusCode::UNPROCESSABLE_ENTITY, true),
        ] {
            m.reset(start.clone());
            m.fail_exact(cmd, fail.clone(), Some(1));
            let (s, v) = post(&t, "/api/v1/cellular/bands", lte_only.clone()).await;
            let ctx = format!("{cmd} {fail:?} -> {s} {v}");
            assert_eq!(s, want_status, "{ctx}");
            assert_eq!(v["failed"], key, "{ctx}");
            assert_eq!(v["failedWriteApplied"], want_applied, "{ctx}");
            if want_applied {
                assert_eq!(v["partial"], true, "{ctx}");
            }
            if fail == Fail::ApplyCme(50) {
                assert!(
                    v["error"].as_str().unwrap_or_default().contains("was applied even though the modem returned an error"),
                    "{ctx}"
                );
            }
            assert_eq!(m.radio(), start, "rolled back to start: {ctx}");
            assert_honest_and_safe(&m, &start, s, &v, &ctx);
        }
    }
    // sim_slot and apn: Drop (not applied), ApplyDrop (applied, reply lost), ApplyCme(50) (apply-then-refuse)
    for (cmd, key, body) in [
        ("AT+QUIMSLOT=2", "sim_slot", json!({ "simSlot": 2 })),
        ("AT+CGDCONT=1,\"IPV4V6\",\"new.apn\"", "apn", json!({ "apn": "new.apn" })),
    ] {
        for (fail, want_status, want_applied) in [
            (Fail::ApplyDrop, StatusCode::BAD_GATEWAY, true),
            (Fail::Drop, StatusCode::BAD_GATEWAY, false),
            (Fail::ApplyCme(50), StatusCode::UNPROCESSABLE_ENTITY, true),
        ] {
            m.reset(start.clone());
            m.with(|s| {
                s.sim_slot = 1;
                s.cgdcont = ("IPV4V6".into(), "old.apn".into());
            });
            m.fail_exact(cmd, fail.clone(), Some(1));
            let (s, v) = post(&t, "/api/v1/cellular/mode", body.clone()).await;
            let ctx = format!("{key} {fail:?} -> {s} {v}");
            assert_eq!(s, want_status, "{ctx}");
            assert_eq!(v["failed"], key, "{ctx}");
            assert_eq!(v["failedWriteApplied"], want_applied, "{ctx}");
            assert_eq!(v["partial"], want_applied, "{ctx}");
            assert_eq!(m.with(|s| s.sim_slot), 1, "{ctx}");
            assert_eq!(m.with(|s| s.cgdcont.clone()), ("IPV4V6".into(), "old.apn".into()), "{ctx}");
            if want_applied {
                assert_eq!(v["rollback"]["restored"], json!([key]), "{ctx}");
                assert_eq!(v["rollback"]["ok"], true, "{ctx}");
            } else {
                assert_eq!(v["rollback"]["restored"], json!([]), "{ctx}");
                assert_eq!(m.writes(), vec![cmd.to_string()], "dropped non-applied write must not trigger blind undo: {ctx}");
            }
            if fail == Fail::ApplyCme(50) {
                assert!(
                    v["error"].as_str().unwrap_or_default().contains("was applied even though the modem returned an error"),
                    "{ctx}"
                );
            }
        }
    }
    // the undo's own reply is lost (but applied): the re-read sees it, no blind retry
    m.reset(start.clone());
    m.fail_exact(MODE_LTE, Fail::Cme(50), Some(1));
    m.fail_exact("AT+QNWPREFCFG=\"lte_band\",2:4:66", Fail::ApplyDrop, Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/bands", lte_only.clone()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(m.radio(), start);
    assert_eq!(m.writes().iter().filter(|w| *w == "AT+QNWPREFCFG=\"lte_band\",2:4:66").count(), 1, "{:?}", m.writes());
    assert_honest_and_safe(&m, &start, s, &v, &v.to_string());
    // network mode: the mode write lands but its reply is lost; the SIM is never switched
    let start2 = Radio::new("2", "41", "41", "AUTO", 1);
    m.reset(start2.clone());
    m.fail_exact(DIS_0, Fail::ApplyDrop, Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "nr5gDisableMode": 0, "simSlot": 2 })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(v["failedWriteApplied"], true, "{v}");
    assert_eq!(m.radio(), start2, "{v}");
    assert_eq!(m.with(|s| s.sim_slot), 1);
    assert!(!m.writes().iter().any(|w| w.starts_with("AT+QUIMSLOT=")), "{:?}", m.writes());
    assert_honest_and_safe(&m, &start2, s, &v, &v.to_string());
}

#[tokio::test]
async fn failed_undo_replans_from_the_real_state() {
    // the verifiers' case: NR5G-only on n41 -> LTE-only. Clearing nr5g_band is
    // refused, and so is putting mode_pref back; a blind reverse undo would
    // then clear lte_band and leave LTE-only mode with no LTE band.
    let start = Radio::new("", "", "41", "NR5G", 0);
    let (t, m, _sbx) = setup_modem("undo", start.clone()).await;
    let to_lte = json!({ "lteBands": ["2"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE" });
    m.fail_exact(SA_0, Fail::Cme(50), Some(1));
    m.fail_exact("AT+QNWPREFCFG=\"mode_pref\",NR5G", Fail::Cme(50), None);
    let (s, v) = post(&t, "/api/v1/cellular/bands", to_lte.clone()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["failed"], "nr5g_band", "{v}");
    assert_eq!(v["rollback"]["ok"], false, "{v}");
    assert!(v["rollback"]["failed"].as_array().unwrap().contains(&json!("mode_pref")), "{v}");
    assert!(!m.writes().contains(&"AT+QNWPREFCFG=\"lte_band\",0".to_string()), "LTE band cleared under LTE-only: {:?}", m.writes());
    assert_eq!(m.radio(), Radio::new("2", "", "41", "LTE", 0), "{v}");
    assert_honest_and_safe(&m, &start, s, &v, &v.to_string());

    // AUTO variant: the forward plan lands AUTO with SA disabled; the undo of
    // the mode is refused after nr5g_disable_mode was already put back
    m.reset(start.clone());
    let to_auto = json!({ "lteBands": ["2"], "nsaNr5gBands": ["41"], "nr5gBands": [], "modePref": "AUTO", "nr5gDisableMode": 1 });
    m.fail_exact(SA_0, Fail::Cme(50), Some(1));
    m.fail_exact("AT+QNWPREFCFG=\"mode_pref\",NR5G", Fail::Error, None);
    let (s, v) = post(&t, "/api/v1/cellular/bands", to_auto.clone()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["rollback"]["ok"], false, "{v}");
    assert_honest_and_safe(&m, &start, s, &v, &v.to_string());

    // the mode undo is applied but its reply is lost: the re-read sees NR5G and
    // the repair finishes (lte_band cleared only once LTE is no longer in use)
    for req in [to_lte, to_auto] {
        m.reset(start.clone());
        m.fail_exact(SA_0, Fail::Cme(50), Some(1));
        m.fail_exact("AT+QNWPREFCFG=\"mode_pref\",NR5G", Fail::ApplyDrop, Some(1));
        let (s, v) = post(&t, "/api/v1/cellular/bands", req.clone()).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
        assert_eq!(m.radio(), start, "{req} -> {v}");
        assert_eq!(v["rollback"]["ok"], true, "{v}");
        assert_honest_and_safe(&m, &start, s, &v, &v.to_string());
    }

    // the line stays dead after the failure: nothing can be verified, and the
    // response says so instead of claiming a rollback
    m.reset(Radio::new("2:4:66", "41", "41:71", "AUTO", 0));
    m.fail_exact(MODE_LTE, Fail::Cme(50), Some(1));
    m.fail_exact("AT+QNWPREFCFG=\"mode_pref\"", Fail::Delay(0), Some(1)); // the pre-read still answers
    m.fail_exact("AT+QNWPREFCFG=\"mode_pref\"", Fail::Drop, None);
    let lte_only = json!({ "lteBands": ["2", "66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "nr5gDisableMode": 0 });
    let (s, v) = post(&t, "/api/v1/cellular/bands", lte_only).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["rollback"]["safe"], false, "{v}");
    assert_eq!(v["rollback"]["ok"], false, "{v}");
    assert_eq!(v["rollback"]["finalState"], Value::Null, "{v}");
}

/// Every single-write fault on the forward plan (refused / dropped / applied
/// with the reply lost), alone and combined with every fault on the repair
/// writes that follow it: the radio always ends usable and the response
/// reports the real final state.
#[tokio::test]
async fn fault_sweep_every_write_and_undo_fault_ends_safe() {
    let cases: Vec<(Radio, Value)> = vec![
        (Radio::new("2:4:66", "41", "41:71", "AUTO", 0), json!({ "lteBands": ["2", "66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "nr5gDisableMode": 0 })),
        (Radio::new("", "", "41", "NR5G", 0), json!({ "lteBands": ["2"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE" })),
        (Radio::new("", "", "41", "NR5G", 0), json!({ "lteBands": ["2"], "nsaNr5gBands": ["41"], "nr5gBands": [], "modePref": "AUTO", "nr5gDisableMode": 1 })),
        (Radio::new("2", "", "", "LTE", 0), json!({ "lteBands": ["2"], "nsaNr5gBands": ["41"], "nr5gBands": [], "modePref": "AUTO", "nr5gDisableMode": 1 })),
        (Radio::new("2", "", "", "LTE", 0), json!({ "lteBands": [], "nsaNr5gBands": [], "nr5gBands": ["41"], "modePref": "NR5G", "nr5gDisableMode": 0 })),
        (Radio::new("12", "71", "", "LTE:NR5G", 1), json!({ "lteBands": ["12"], "nsaNr5gBands": [], "nr5gBands": ["71"], "modePref": "AUTO", "nr5gDisableMode": 2 })),
        (Radio::new("12", "", "71", "AUTO", 2), json!({ "lteBands": ["2", "66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41", "71"], "modePref": "AUTO", "nr5gDisableMode": 0 })),
    ];
    let (t, m, _sbx) = setup_modem("sweep", cases[0].0.clone()).await;
    let faults = [Fail::Cme(50), Fail::ApplyCme(50), Fail::Drop, Fail::ApplyDrop];
    let (mut single, mut double) = (0, 0);
    for (start, body) in &cases {
        m.reset(start.clone());
        let (s, v) = post(&t, "/api/v1/cellular/bands", body.clone()).await;
        assert_eq!(s, StatusCode::OK, "{start:?} {body}: {v}");
        let plan = m.writes();
        assert!(plan.len() >= 3, "{plan:?}");
        for fw in &plan {
            for f in &faults {
                m.reset(start.clone());
                m.fail_exact(fw, f.clone(), Some(1));
                let (s, v) = post(&t, "/api/v1/cellular/bands", body.clone()).await;
                let ctx = format!("{start:?} {body} fault {f:?} on {fw} -> {s} {v} writes {:?}", m.writes());
                assert_honest_and_safe(&m, start, s, &v, &ctx);
                assert_eq!(m.radio(), *start, "a single fault is fully rolled back: {ctx}");
                single += 1;
                // the repair writes this fault caused, each faulted in turn
                let writes = m.writes();
                let at = writes.iter().position(|w| w == fw).unwrap();
                let mut repair: Vec<String> = writes[at + 1..].to_vec();
                repair.dedup();
                for rw in repair {
                    for (g, times) in [
                        (Fail::Cme(50), None),
                        (Fail::ApplyCme(50), Some(1)),
                        (Fail::Drop, Some(1)),
                        (Fail::ApplyDrop, Some(1)),
                    ] {
                        m.reset(start.clone());
                        m.fail_exact(fw, f.clone(), Some(1));
                        m.fail_exact(&rw, g.clone(), times);
                        let (s, v) = post(&t, "/api/v1/cellular/bands", body.clone()).await;
                        let ctx = format!("{start:?} {body} fault {f:?} on {fw}, then {g:?} on {rw} -> {s} {v} writes {:?}", m.writes());
                        assert_honest_and_safe(&m, start, s, &v, &ctx);
                        double += 1;
                    }
                }
            }
        }
    }
    assert!(single >= 80 && double >= 150, "{single} single, {double} double faults");
}

/// Commands of the log between the first and the last of `ours` (inclusive)
/// that are not in `ours`: what slipped into the middle of a change.
fn interleaved(log: &[String], ours: &[&str]) -> Vec<String> {
    let first = log.iter().position(|c| ours.contains(&c.as_str()));
    let last = log.iter().rposition(|c| ours.contains(&c.as_str()));
    match (first, last) {
        (Some(a), Some(b)) => log[a..=b].iter().filter(|c| !ours.contains(&c.as_str())).cloned().collect(),
        _ => Vec::new(),
    }
}

#[tokio::test]
async fn radio_changes_are_serialized() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, _sbx) = setup_modem("serial", start.clone()).await;
    let lte_only = json!({ "lteBands": ["2", "66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "nr5gDisableMode": 0 });
    let a_writes = [LTE_266, MODE_LTE, NSA_0, SA_0];
    // A: AUTO -> LTE-only (slow writes). B: network mode back to AUTO, valid
    // against what it reads. Interleaved, B's AUTO lands between A's mode write
    // and A's NR clears: AUTO with no NR band.
    for delay_ms in [0u64, 40, 100, 180, 260, 400] {
        m.reset(start.clone());
        m.fail("\",", Fail::Delay(60), None);
        let a = post(&t, "/api/v1/cellular/bands", lte_only.clone());
        let b = async {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            post(&t, "/api/v1/cellular/mode", json!({ "modePref": "AUTO" })).await
        };
        let ((sa, va), (sb, vb)) = tokio::join!(a, b);
        let ctx = format!("B after {delay_ms} ms: A {sa} {va} / B {sb} {vb} / log {:?}", m.log());
        assert_eq!(sa, StatusCode::OK, "{ctx}");
        let fin = m.radio();
        assert!(strict_ok(&fin), "final {fin:?}: {ctx}");
        for snap in m.snapshots() {
            assert!(strict_ok(&snap), "intermediate {snap:?}: {ctx}");
        }
        // B planned from fresh state: before A (AUTO, a no-op, then A wins) or
        // after A (LTE-only with no NR band: AUTO is refused)
        if sb == StatusCode::OK {
            assert_eq!(fin, Radio::new("2:66", "", "", "LTE", 0), "{ctx}");
        } else {
            assert_eq!(sb, StatusCode::CONFLICT, "{ctx}");
        }
        assert_eq!(interleaved(&m.log(), &a_writes), Vec::<String>::new(), "{ctx}");
    }

    // the raw AT console (HTTP and IPC) and the cell lock wait for a radio change in progress
    for (i, who) in ["console", "ipc", "cell-lock"].into_iter().enumerate() {
        m.reset(start.clone());
        m.fail("\",", Fail::Delay(60), None);
        let a = post(&t, "/api/v1/cellular/bands", lte_only.clone());
        let b = async {
            tokio::time::sleep(Duration::from_millis(90)).await;
            match i {
                0 => {
                    let (s, v) = post(&t, "/api/v1/modem/at", json!({ "command": "AT+QNWPREFCFG=\"nr5g_band\",41", "confirm": true })).await;
                    assert_eq!(s, StatusCode::OK, "{v}");
                }
                1 => {
                    let r = crate::ipc::dispatch_ipc(
                        t.app.clone(),
                        crate::ipc::IpcRequest::QuectelAt { command: "AT+QNWPREFCFG=\"nr5g_band\",41".into(), timeout_secs: Some(5) },
                        true,
                    )
                    .await;
                    assert!(r.ok, "{:?}", r.error);
                }
                _ => {
                    let (s, v) = post(&t, "/api/v1/cellular/cell-lock", json!({ "rat": "lte", "pci": 371, "arfcn": 66786 })).await;
                    assert_eq!(s, StatusCode::OK, "{v}");
                }
            }
        };
        let ((sa, va), ()) = tokio::join!(a, b);
        assert_eq!(sa, StatusCode::OK, "{who}: {va}");
        assert_eq!(interleaved(&m.log(), &a_writes), Vec::<String>::new(), "{who} slipped into a band change: {:?}", m.log());
    }
}

#[tokio::test]
async fn network_mode_reads_any_lte_nr5g_combination() {
    let (t, m, _sbx) = setup_modem("modes", Radio::new("2:66", "41", "41:71", "NR5G:LTE", 0)).await;
    // NR5G:LTE is LTE + NR (like AUTO): disabling SA keeps LTE and NSA
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.radio(), Radio::new("2:66", "41", "41:71", "NR5G:LTE", 1));
    // ...and is checked as LTE + NR, not as unreadable: SA without a band is a 409
    m.reset(Radio::new("2", "41", "", "NR5G:LTE", 1));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "nr5gDisableMode": 0 })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["error"].as_str().unwrap().contains("NR5G-SA"), "{v}");
    for weird in ["LTE:NR5G", "lte:nr5g", "NR5G:LTE", "WCDMA:LTE:NR5G", "LTE:NR5G:WCDMA"] {
        m.reset(Radio::new("2", "41", "41", weird, 0));
        let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "nr5gDisableMode": 2 })).await;
        assert_eq!(s, StatusCode::OK, "{weird}: {v}");
        assert_eq!(m.radio().disable, 2, "{weird}");
    }
    // an LTE-only combination the modem reports (WCDMA has no band lock here)
    m.reset(Radio::new("2", "", "", "WCDMA:LTE", 0));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // truly unreadable: a partial change cannot be checked (502, nothing written)...
    m.reset(Radio::new("2:66", "41", "41:71", "GSM?", 0));
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "nr5gDisableMode": 1 })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(m.writes(), Vec::<String>::new());
    // ...but a request that names the mode proceeds on the strict assumption
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "nr5gDisableMode": 0 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.radio(), Radio::new("2:66", "41", "41:71", "LTE", 0));
    m.reset(Radio::new("2:66", "41", "41:71", "GSM?", 0));
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"], "modePref": "AUTO", "nr5gDisableMode": 0 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.radio(), Radio::new("2", "41", "41", "AUTO", 0));
}

fn legacy_profile() -> Value {
    json!([{
        "index": 0,
        "name": "Legacy",
        "iccid": "89012600000000000017",
        "imei": "",
        "apn": "fast.t-mobile.com",
        "pdp_type": "IPV4V6",
        "lte_bands": "2:0:66",
        "sa_nr5g_bands": "0",
        "nsa_nr5g_bands": "0,41",
        "network_type": "WCDMA:LTE",
        "ttl": "064",
        "mobile_provider": "Other",
        "mbn_profile": "",
        "paused": "0"
    }])
}

#[tokio::test]
async fn legacy_profile_values_are_normalised_on_read() {
    let (t, sbx) = setup_sandboxed("prof-legacy", None).await;
    sbx.seed_profiles(&legacy_profile());
    let (s, v) = send(&t, Method::GET, "/api/v1/cellular/profiles", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let p = &v["profiles"][0];
    assert_eq!(p["ttl"], "64", "{v}");
    assert_eq!(p["lte_bands"], "2:66", "{v}");
    assert_eq!(p["sa_nr5g_bands"], "", "{v}");
    assert_eq!(p["nsa_nr5g_bands"], "41", "{v}");
    assert_eq!(p["network_type"], "WCDMA:LTE", "legacy network types are kept: {v}");
    let warnings = v["warnings"].as_array().cloned().unwrap_or_default();
    assert!(warnings.iter().any(|w| w.as_str().unwrap().contains("064")), "{v}");
    assert!(warnings.iter().any(|w| w.as_str().unwrap().contains("band 0")), "{v}");

    // The separator alone ("2,66") is not worth a warning; a dropped band 0 is.
    sbx.seed_profiles(&json!([{
        "index": 0,
        "name": "CommaOnly",
        "iccid": ICCID,
        "imei": "",
        "apn": "a",
        "pdp_type": "IPV4V6",
        "lte_bands": "2,66",
        "sa_nr5g_bands": "",
        "nsa_nr5g_bands": "0,2,66",
        "network_type": "LTE:NR5G",
        "ttl": "0",
        "mobile_provider": "Other",
        "mbn_profile": "",
        "paused": "0"
    }]));
    let (s, v2) = send(&t, Method::GET, "/api/v1/cellular/profiles", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v2}");
    assert_eq!(v2["profiles"][0]["lte_bands"], "2:66", "{v2}");
    assert_eq!(v2["profiles"][0]["nsa_nr5g_bands"], "2:66", "{v2}");
    let w2 = v2["warnings"].as_array().cloned().unwrap_or_default();
    assert_eq!(w2.len(), 1, "{v2}");
    assert!(w2.iter().any(|w| w.as_str().unwrap().contains("\"0,2,66\"") && w.as_str().unwrap().contains("band 0")), "{v2}");

    // Restore legacy profile for editing test below
    sbx.seed_profiles(&legacy_profile());
    // editing it as read back works (the legacy network type unchanged included)
    let mut edit = json!({ "index": 0, "name": "Legacy", "iccid": ICCID, "apn": "fast.t-mobile.com" });
    for (k, f) in [("ttl", "ttl"), ("lteBands", "lte_bands"), ("saNr5gBands", "sa_nr5g_bands"), ("nsaNr5gBands", "nsa_nr5g_bands"), ("networkType", "network_type")] {
        edit[k] = p[f].clone();
    }
    let (s, r) = post(&t, "/api/v1/cellular/profiles", edit.clone()).await;
    assert_eq!(s, StatusCode::OK, "{edit}: {r}");
    let saved = sbx.read_profiles();
    assert_eq!(saved[0]["ttl"], "64", "{saved:?}");
    assert_eq!(saved[0]["lte_bands"], "2:66", "{saved:?}");
    assert_eq!(saved[0]["network_type"], "WCDMA:LTE", "{saved:?}");
    // the same legacy values as NEW input are still refused
    for (k, bad) in [("ttl", "064"), ("lteBands", "2:0:66"), ("lteBands", "0,2,66"), ("saNr5gBands", "0")] {
        let mut b = json!({ "name": "New", "iccid": ICCID, "apn": "a" });
        b[k] = json!(bad);
        let (s, r) = post(&t, "/api/v1/cellular/profiles", b).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{k}={bad}: {r}");
    }
    // a backup holding legacy values restores, normalised
    let mut bundle = serde_json::to_value(crate::appbackup::tests::sample()).unwrap();
    bundle["profiles"][0]["name"] = json!("Legacy");
    bundle["profiles"][0]["ttl"] = json!("064");
    bundle["profiles"][0]["lteBands"] = json!("0");
    bundle["profiles"][0]["saNr5gBands"] = json!("0,41");
    bundle["profiles"][0]["networkType"] = json!("WCDMA:LTE");
    let (s, r) = post(&t, "/api/v1/system/config-backup/apply", json!({ "bundle": bundle, "items": ["profiles"], "confirm": "RESTORE" })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let msg = r["results"][0]["message"].as_str().unwrap_or_default();
    assert!(msg.contains("064"), "the normalisation is reported: {r}");
    assert!(msg.contains("band 0"), "the dropped band is reported: {r}");
    let restored = sbx.read_profiles();
    assert_eq!(restored[0]["ttl"], "64", "{restored:?}");
    assert_eq!(restored[0]["lte_bands"], "", "{restored:?}");
    assert_eq!(restored[0]["sa_nr5g_bands"], "41", "{restored:?}");
}

#[tokio::test]
async fn new_network_types_are_canonical() {
    let (t, sbx) = setup_sandboxed("prof-net", None).await;
    sbx.seed_profiles(&profile0());
    for (n, (net, stored)) in [("AUTO", "AUTO"), ("lte", "LTE"), ("Nr5g", "NR5G"), ("lte:nr5g", "LTE:NR5G"), ("NR5G:LTE", "NR5G:LTE"), ("", "")].into_iter().enumerate() {
        let (s, v) = post(&t, "/api/v1/cellular/profiles", json!({ "name": format!("x{n}"), "iccid": ICCID, "apn": "a", "networkType": net })).await;
        assert_eq!(s, StatusCode::OK, "{net:?}: {v}");
        let items = sbx.read_profiles();
        let last = items.last().expect("saved profile");
        assert_eq!(last["network_type"], stored, "{net:?}: {last}");
    }
    for net in ["WCDMA:LTE", "GSM", "LTE:LTE", "LTE:", ":NR5G", "AUTO:LTE", "5G", "LTE1"] {
        let (s, v) = post(&t, "/api/v1/cellular/profiles", json!({ "name": "refused", "iccid": ICCID, "apn": "a", "networkType": net })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{net:?}: {v}");
    }
    // backups find a profile by its name, so there is one of each; an edit may keep its own
    let (s, v) = post(&t, "/api/v1/cellular/profiles", json!({ "name": "X0", "iccid": ICCID, "apn": "a" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap_or_default().contains("already a profile named"), "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/profiles", json!({ "index": 0, "name": "TMO", "iccid": ICCID, "apn": "fast.t-mobile.com" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // editing a profile to a legacy value it does not already hold is new input
    let (s, v) = post(&t, "/api/v1/cellular/profiles", json!({ "index": 0, "name": "TMO", "iccid": ICCID, "apn": "fast.t-mobile.com", "networkType": "WCDMA:LTE" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[tokio::test]
async fn pure_noop_radio_and_mode_requests_emit_zero_writes() {
    let start = Radio::new("2:66", "41", "41:71", "AUTO", 0);
    let (t, m, _sbx) = setup_modem("noop", start.clone()).await;

    // Identical band lock (even with reordered band list): 0 writes
    let (s, v) = post(
        &t,
        "/api/v1/cellular/bands",
        json!({ "lteBands": ["66", "2"], "nsaNr5gBands": ["41"], "nr5gBands": ["71", "41"], "modePref": "AUTO", "nr5gDisableMode": 0 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], json!([]), "{v}");
    assert_eq!(m.writes(), Vec::<String>::new());

    // Identical mode, disable, sim_slot, and case-insensitive (pdp, apn): 0 writes
    let (s, v) = post(
        &t,
        "/api/v1/cellular/mode",
        json!({ "modePref": "AUTO", "nr5gDisableMode": 0, "simSlot": 1, "apn": "OLD.APN", "pdpType": "ipv4v6" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], json!([]), "{v}");
    assert_eq!(m.writes(), Vec::<String>::new());

    // Unknown modem mode_pref ("GSM?"): setting modePref="AUTO" is NOT a no-op and repairs it
    for endpoint in [
        ("/api/v1/cellular/bands", json!({ "lteBands": ["2", "66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41", "71"], "modePref": "AUTO", "nr5gDisableMode": 0 })),
        ("/api/v1/cellular/mode", json!({ "modePref": "AUTO" })),
    ] {
        m.reset(Radio::new("2:66", "41", "41:71", "GSM?", 0));
        let (s, v) = post(&t, endpoint.0, endpoint.1).await;
        assert_eq!(s, StatusCode::OK, "{} -> {v}", endpoint.0);
        assert_eq!(v["applied"], json!(["mode_pref"]), "{v}");
        assert_eq!(m.writes(), w(&["AT+QNWPREFCFG=\"mode_pref\",AUTO"]));
        assert_eq!(m.radio().mode, "AUTO");
    }
}

#[tokio::test]
async fn r10_cfun_recovery_respects_bounded_radio_lock() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, _sbx) = setup_modem("r10-lock", start.clone()).await;

    // 1. R10Status is completely lock-free and keeps its 19-key output while radio_lock is held
    let guard = crate::radio::lock(&t.app).await;
    let t0 = std::time::Instant::now();
    let st = crate::ipc::dispatch_ipc(t.app.clone(), crate::ipc::IpcRequest::R10Status, true).await;
    assert!(st.ok, "{:?}", st.error);
    assert!(t0.elapsed() < Duration::from_secs(2), "R10Status blocked on radio_lock");
    assert_eq!(st.output.lines().count(), 25, "{}", st.output);
    for key in [
        "wan_up=", "wan_uptime=", "l3_device=", "modem_uptime_s=", "at_token_ok=", "cfun=",
        "rsrp_dbm=", "rat=", "band=", "mode=", "lte_band=", "lte_rsrp_dbm=", "lte_rsrq_db=",
        "nr_band=", "nr_rsrp_dbm=", "nr_sinr_db=", "nr_rsrq_db=",
        "wan_v4_usable=", "wan_v6_usable=",
        "dl_phy_ceiling_mbps=", "ul_phy_ceiling_mbps=", "pre_congestion_signal=",
        "ul_power_headroom_db=", "hw_offload_mode=", "hw_offload_pct=",
    ] {
        assert!(st.output.contains(key), "missing {key}: {}", st.output);
    }

    // 2. QuectelAt radio write times out cleanly if radio_lock stays held past timeout_secs
    let busy = crate::ipc::dispatch_ipc(
        t.app.clone(),
        crate::ipc::IpcRequest::QuectelAt { command: "AT+CFUN=0".into(), timeout_secs: Some(1) },
        true,
    )
    .await;
    assert!(!busy.ok);
    assert_eq!(busy.error.as_deref(), Some("AT command timed out (AT+CFUN=0): radio busy"));
    drop(guard);

    // 3. Route10 wan-restart serializes behind an in-flight radio write and forgets cached mode
    m.reset(Radio::new("2", "", "", "LTE", 0));
    let (s, _) = send(&t, Method::GET, "/api/v1/cellular/mode", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    m.reset(start.clone());
    m.fail("\",", Fail::Delay(60), None);
    let lte_only = json!({ "lteBands": ["2", "66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "nr5gDisableMode": 0 });
    let a = post(&t, "/api/v1/cellular/bands", lte_only);
    let b = async {
        tokio::time::sleep(Duration::from_millis(80)).await;
        crate::ipc::dispatch_ipc(t.app.clone(), crate::ipc::IpcRequest::R10WanRestart, true).await
    };
    let ((sa, va), rb) = tokio::join!(a, b);
    assert_eq!(sa, StatusCode::OK, "{va}");
    assert!(rb.ok, "{:?}", rb.error);
    let a_writes = [LTE_266, MODE_LTE, NSA_0, SA_0];
    assert_eq!(interleaved(&m.log(), &a_writes), Vec::<String>::new(), "wan-restart interleaved: {:?}", m.log());
    assert!(m.log().iter().any(|c| c == "AT+CFUN=1"), "wan-restart ran CFUN=1: {:?}", m.log());
    // cached mode was forgotten by wan-restart -> fallback assumes AUTO when mode_pref read fails
    m.fail("AT+QNWPREFCFG=\"mode_pref\"", Fail::Error, None);
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": [], "nr5gBands": [] })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "cached LTE mode should have been forgotten: {v}");

    // 4. Route10 modem-reset still proceeds if radio_lock stays held past the 5s bound
    m.reset(start);
    let held = crate::radio::lock(&t.app).await;
    let res = crate::ipc::dispatch_ipc(t.app.clone(), crate::ipc::IpcRequest::R10ModemReset, true).await;
    assert!(res.ok && !res.output.contains("in_progress"), "{res:?}");
    let log = m.log();
    assert!(log.iter().any(|c| c == "AT+CFUN=0") && log.iter().any(|c| c == "AT+CFUN=1"), "{log:?}");
    drop(held);
}

#[tokio::test]
async fn quecwatch_cfun_recovery_respects_bounded_radio_lock() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, _sbx) = setup_modem("qw-lock", start.clone()).await;

    // 1. LinkWatch CFUN recovery serializes cleanly behind an in-flight radio write
    m.fail("\",", Fail::Delay(60), None);
    let lte_only = json!({ "lteBands": ["2", "66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "nr5gDisableMode": 0 });
    let mut cfg = t.app.settings.read().await.clone();
    cfg.quecwatch_connection_refresh = true;
    cfg.quecwatch_auto_sim_failover = false;

    let a = post(&t, "/api/v1/cellular/bands", lte_only);
    let b = async {
        tokio::time::sleep(Duration::from_millis(80)).await;
        crate::telemetry::trigger_quecwatch_recovery(&t.app, &cfg, 1).await
    };
    let ((sa, va), ran) = tokio::join!(a, b);
    assert_eq!(sa, StatusCode::OK, "{va}");
    assert!(ran);
    let a_writes = [LTE_266, MODE_LTE, NSA_0, SA_0];
    assert_eq!(interleaved(&m.log(), &a_writes), Vec::<String>::new(), "LinkWatch interleaved: {:?}", m.log());
    assert!(m.log().iter().any(|c| c == "AT+CFUN=0") && m.log().iter().any(|c| c == "AT+CFUN=1"), "{:?}", m.log());
    // cached mode was forgotten by LinkWatch recovery
    m.fail("AT+QNWPREFCFG=\"mode_pref\"", Fail::Error, None);
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": [], "nr5gBands": [] })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "cached LTE mode should have been forgotten: {v}");

    // 2. LinkWatch SIM failover recovery proceeds if radio_lock stays held past the 8s bound
    m.reset(start);
    cfg.quecwatch_connection_refresh = false;
    cfg.quecwatch_auto_sim_failover = true;
    let held = crate::radio::lock(&t.app).await;
    let t0 = std::time::Instant::now();
    assert!(crate::telemetry::trigger_quecwatch_recovery(&t.app, &cfg, 1).await);
    assert!(t0.elapsed() >= Duration::from_secs(8));
    assert_eq!(m.with(|s| s.sim_slot), 2, "SIM failover still ran after bounded lock wait");
    drop(held);
}

#[tokio::test]
async fn speedtest_start_rejects_malformed_unknown_and_wrong_content_type_without_spawning() {
    let _serial = crate::speedtest::TEST_SERIAL.lock().await;
    use std::os::unix::fs::PermissionsExt;

    let (t, sbx) = setup_sandboxed("speedtest-start-val", None).await;
    let marker = sbx.dir.join("spawned.marker");
    let bin_dir = sbx.root().join("usr/bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(sbx.root().join("tmp/cellcore")).unwrap();
    std::fs::create_dir_all(sbx.root().join("etc/cellcore")).unwrap();
    let script = bin_dir.join("speedtest");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ntouch '{}'\nprintf '%s\\n' '{{\"type\":\"result\",\"ping\":{{\"latency\":10.0,\"jitter\":0.5}},\"download\":{{\"bandwidth\":12500000,\"latency\":{{\"iqm\":15.0}}}},\"upload\":{{\"bandwidth\":12500000,\"latency\":{{\"iqm\":15.0}}}},\"server\":{{\"id\":1,\"name\":\"S\",\"location\":\"C\"}}}}'\n",
            marker.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let send_raw = |ct: Option<&str>, raw: Vec<u8>| {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/speedtest/start")
            .header(header::HOST, "192.168.224.1")
            .header(header::COOKIE, &t.cookie)
            .header("x-qm-csrf", &t.csrf);
        if let Some(ct) = ct {
            b = b.header(header::CONTENT_TYPE, ct);
        }
        let mut req = b.body(Body::from(raw)).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 168, 224, 50], 40000))));
        let router = t.router.clone();
        let env = t.env.clone();
        async move {
            TEST_ENV
                .scope(env, tower::ServiceExt::oneshot(router, req))
                .await
                .unwrap()
                .status()
        }
    };

    assert_eq!(send_raw(Some("application/json"), b"{".to_vec()).await, StatusCode::BAD_REQUEST);
    assert_eq!(
        send_raw(Some("application/json"), br#"{"command":5}"#.to_vec()).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(send_raw(Some("text/plain"), b"{}".to_vec()).await, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        send_raw(Some("application/json"), br#"{"serverId":-5}"#.to_vec()).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send_raw(Some("application/json"), br#"{"engine":"speedtest-cli"}"#.to_vec()).await,
        StatusCode::BAD_REQUEST
    );
    // No engine takes a server number.
    assert_eq!(
        send_raw(Some("application/json"), br#"{"engine":"cloudflare","serverId":5}"#.to_vec()).await,
        StatusCode::BAD_REQUEST
    );
    assert!(!marker.exists(), "invalid POST /api/v1/speedtest/start must never spawn speedtest");
    assert!(t.app.speedtest_pid.lock().await.is_none());

    // Empty body without Content-Type starts the pure-Rust native speedtest (200)
    // and must NEVER execute an external /usr/bin/speedtest binary.
    assert_eq!(send_raw(None, Vec::new()).await, StatusCode::OK);
    assert_eq!(t.app.speedtest_live.read().await.engine.as_deref(), Some("native"));
    let _ = crate::speedtest::stop_speedtest(&t.app).await;
    assert!(!marker.exists(), "native speedtest must never exec /usr/bin/speedtest");
    assert!(t.app.speedtest_pid.lock().await.is_none());
}

// ---------------------------------------------------------------------------
// Firmware flash and forced slot switch: typed confirmation + package hash
// ---------------------------------------------------------------------------

/// A device with slot A active and a small, valid rootfs package in /tmp/pkg.
fn firmware_fixture(sbx: &Sandbox) -> String {
    use md5::Digest as _;
    let root = sbx.root();
    let put = |rel: &str, data: &[u8]| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        p
    };
    put("proc/mtd", crate::firmware_ab::PROC_MTD_R02A02.as_bytes());
    put("proc/cmdline", b"ubi.mtd=55 SLOT_SUFFIX=_a root=ubi0:rootfs\n");
    put("etc/quectel-project-version", b"Project Name: RM551EGL00AAA_VA\nProject Rev : RM551EGL00AAR02A02M8G_01.001\n");
    put("sys/class/ubi/ubi0/mtd_num", b"55\n");
    put("sys/class/ubi/ubi2/mtd_num", b"57\n");
    let abctl = put(
        "sbin/abctl",
        b"#!/bin/sh\ncase \"$1\" in\n--boot_slot) echo _a ;;\n--get_unbootable) echo 0 ;;\n--get_trialboot_status) echo 0 ;;\n*) exit 0 ;;\nesac\n",
    );
    let body = std::fs::read_to_string(&abctl).unwrap();
    crate::paths::write_executable(&abctl, &body);

    let boot = b"ANDROID!synthetic-boot-image-data-for-test";
    let mut sys = b"UBI#".to_vec();
    sys.extend_from_slice(&[0x55u8; 4096]);
    put("tmp/pkg/update/boot.img", boot);
    put("tmp/pkg/update/sysfs.ubi", &sys);
    put(
        "tmp/pkg/update/firehose/rawprogram_nand_p4K_b256K_update.xml",
        br#"<?xml version="1.0" ?>
<data>
  <erase c_project_name="RM551EGL00AAA_VA" />
  <program filename="..\boot.img" label="boot" num_partition_sectors="100" />
  <program filename="..\sysfs.ubi" label="system" num_partition_sectors="200" />
</data>
"#,
    );
    put(
        "tmp/pkg/md5.txt",
        format!(
            "FILE:\\update\\boot.img:{}\r\nFILE:\\update\\sysfs.ubi:{}\r\n",
            hex::encode(md5::Md5::digest(boot)),
            hex::encode(md5::Md5::digest(&sys))
        )
        .as_bytes(),
    );
    "/tmp/pkg".to_string()
}

#[tokio::test]
async fn firmware_flash_needs_the_inspected_hash_and_a_typed_confirmation() {
    let (t, sbx) = setup_sandboxed("fw-confirm", None).await;
    let path = firmware_fixture(&sbx);
    const FLASH: &str = "/api/v1/system/firmware-ab/flash";

    let (st, inspect) = post(&t, "/api/v1/system/firmware-ab/inspect", json!({ "path": path })).await;
    assert_eq!(st, StatusCode::OK, "{inspect}");
    let sha = inspect["packageSha256"].as_str().expect("inspect reports the package hash").to_string();
    assert_eq!(sha.len(), 64);
    assert_eq!(inspect["plan"]["targetSlot"], "_b", "{inspect}");

    // No hash: refused before anything else.
    let (st, body) = post(&t, FLASH, json!({ "path": path, "confirm": "FLASH _b" })).await;
    assert_eq!(st, StatusCode::PRECONDITION_REQUIRED, "{body}");
    assert!(body["error"].as_str().unwrap().contains("sha256"), "{body}");

    // A hash of some other package: refused, and audited.
    let (st, body) = post(&t, FLASH, json!({ "path": path, "sha256": "0".repeat(64), "confirm": "FLASH _b" })).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");

    // Right hash, no or wrong phrase: 428 naming the phrase for this slot.
    for confirm in [json!(null), json!("FLASH"), json!("FLASH _a"), json!("yes")] {
        let (st, body) = post(&t, FLASH, json!({ "path": path, "sha256": sha, "confirm": confirm })).await;
        assert_eq!(st, StatusCode::PRECONDITION_REQUIRED, "{confirm}: {body}");
        assert_eq!(body["confirm"], "FLASH _b", "{body}");
    }

    // Any safety override needs the other phrase; the ordinary one is not enough.
    for overrides in [json!({ "verifyReadback": false }), json!({ "allowNoManifest": true }), json!({ "allowProjectMismatch": true })] {
        let mut req = json!({ "path": path, "sha256": sha, "confirm": "FLASH _b" });
        for (k, v) in overrides.as_object().unwrap() {
            req[k] = v.clone();
        }
        let (st, body) = post(&t, FLASH, req).await;
        assert_eq!(st, StatusCode::PRECONDITION_REQUIRED, "{overrides}: {body}");
        assert_eq!(body["confirm"], "FLASH _b WITH OVERRIDES", "{body}");
    }

    // None of the refusals started a job.
    let job = t.app.ab_flash.job.read().await.clone();
    assert!(!job.running && job.log.is_empty(), "{job:?}");

    // Every one of them is in the audit log, with what was asked for.
    let audit = audit_summaries(&t);
    let count = |needle: &str| audit.iter().filter(|a| a.contains(needle)).count();
    assert_eq!(count("firmware flash refused (no package hash sent): slot _b"), 1, "{audit:#?}");
    assert_eq!(count("firmware flash refused (package hash mismatch): slot _b"), 1, "{audit:#?}");
    assert_eq!(count("refused: confirmation phrase missing"), 1, "{audit:#?}");
    assert_eq!(count("refused: confirmation phrase wrong"), 6, "{audit:#?}");
    assert!(audit.iter().any(|a| a.contains("confirmation phrase wrong") && a.contains("overrides=[verifyReadback=false]")), "{audit:#?}");
    assert_eq!(count("firmware flash started"), 0, "{audit:#?}");

    // So are requests that are malformed or cannot be inspected.
    for (req, why) in [
        (json!({ "path": "/etc/passwd", "sha256": sha }), "firmware flash refused: "),
        (json!({ "path": path, "scope": "everything\nadmin: fake entry" }), "invalid scope 'everythingadmin: fake entry'"),
        (json!({ "path": path, "reboot": true, "activateSlot": false }), "reboot requires activateSlot"),
        (json!({ "path": "/tmp/nothing-here", "dryRun": true }), "firmware flash dry run refused: "),
    ] {
        let refusals = |a: &[String]| a.iter().filter(|a| a.contains(" refused")).count();
        let before = refusals(&audit_summaries(&t));
        let (st, body) = post(&t, FLASH, req.clone()).await;
        assert!(st.is_client_error(), "{req}: {st} {body}");
        let after = audit_summaries(&t);
        assert_eq!(refusals(&after), before + 1, "{req}: {after:#?}");
        assert!(after.iter().any(|a| a.contains(why)), "{req}: {after:#?}");
    }

    // The package changes after inspection: the old hash no longer starts a flash.
    std::fs::write(sbx.root().join("tmp/pkg/update/boot.img"), b"ANDROID!swapped-after-inspect").unwrap();
    let (st, body) = post(&t, FLASH, json!({ "path": path, "sha256": sha, "confirm": "FLASH _b" })).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(body["error"].as_str().unwrap().contains("not the one that was inspected"), "{body}");
    assert!(!t.app.ab_flash.job.read().await.running);
}

#[tokio::test]
async fn firmware_dry_run_starts_without_confirmation_and_reports_the_hash() {
    let (t, sbx) = setup_sandboxed("fw-dry", None).await;
    let path = firmware_fixture(&sbx);
    let (st, body) = post(&t, "/api/v1/system/firmware-ab/flash", json!({ "path": path, "dryRun": true })).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "dry-run");
    assert_eq!(body["packageSha256"].as_str().unwrap().len(), 64);
    for _ in 0..200 {
        if !t.app.ab_flash.job.read().await.running {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let job = t.app.ab_flash.job.read().await.clone();
    assert_eq!(job.ok, Some(true), "{job:?}");
}

#[tokio::test]
async fn forced_slot_switch_needs_a_named_slot_and_a_typed_confirmation() {
    let (t, sbx) = setup_sandboxed("fw-switch", None).await;
    firmware_fixture(&sbx);
    const SWITCH: &str = "/api/v1/system/firmware-ab/switch";

    let (st, body) = post(&t, SWITCH, json!({ "force": true })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    for confirm in [json!(null), json!("FORCE SWITCH _a"), json!("FLASH _b")] {
        let (st, body) = post(&t, SWITCH, json!({ "slot": "b", "force": true, "confirm": confirm })).await;
        assert_eq!(st, StatusCode::PRECONDITION_REQUIRED, "{confirm}: {body}");
        assert_eq!(body["confirm"], "FORCE SWITCH _b", "{body}");
    }

    let (st, body) = post(&t, SWITCH, json!({ "slot": "z" })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // Each refusal is audited, naming the slot where one was given.
    let audit = audit_summaries(&t);
    let count = |needle: &str| audit.iter().filter(|a| a.contains(needle)).count();
    assert_eq!(count("forced firmware slot switch refused: force requires an explicit slot"), 1, "{audit:#?}");
    assert_eq!(count("forced firmware slot switch to _b refused: confirmation phrase missing"), 1, "{audit:#?}");
    assert_eq!(count("forced firmware slot switch to _b refused: confirmation phrase wrong"), 2, "{audit:#?}");
    assert_eq!(count("firmware slot switch refused: invalid slot 'z'"), 1, "{audit:#?}");

    // With the phrase the request reaches the switch itself.
    let (st, body) = post(&t, SWITCH, json!({ "slot": "b", "force": true, "confirm": "FORCE SWITCH _b" })).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    // An ordinary switch needs no phrase (the dirty-slot guard still applies).
    let (st, body) = post(&t, SWITCH, json!({ "slot": "b" })).await;
    assert_ne!(st, StatusCode::PRECONDITION_REQUIRED, "{body}");
}

// ---------------------------------------------------------------------------
// Keep-or-revert for radio changes, first-run marker, safe mode
// ---------------------------------------------------------------------------

async fn in_env<F: std::future::Future>(t: &T, f: F) -> F::Output {
    TEST_ENV.scope(t.env.clone(), f).await
}

#[tokio::test]
async fn band_change_on_trial_is_kept_on_confirm_and_put_back_on_cancel() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, sbx) = setup_modem("revert-confirm", start.clone()).await;
    let pending_file = sbx.root().join("etc/cellcore/pending-revert.json");
    let narrow = json!({ "lteBands": ["66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"], "commitConfirm": true });

    // a window outside 15..600 is refused before any write
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"], "confirmSeconds": 5 })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(m.writes().is_empty());

    let (s, v) = post(&t, "/api/v1/cellular/bands", narrow.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pendingRevert"]["windowSecs"], 90, "{v}");
    assert_eq!(v["pendingRevert"]["what"], json!(["bands"]), "{v}");
    assert!(v["pendingRevert"]["remainingSecs"].as_u64().is_some_and(|n| (89..=90).contains(&n)), "{v}");
    assert_eq!(v["pendingRevert"]["radio"]["previous"]["lteBands"], json!(["2", "4", "66"]), "{v}");
    assert!(pending_file.exists(), "the trial is on flash before the response");
    assert_eq!(m.radio().lte, "66");

    // visible in the status route and the bootstrap payload
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!(v["pendingRevert"]["what"], json!(["bands"]), "{v}");
    assert_eq!(v["defaultConfirmSecs"], 90);

    // a change that does not ask for a window cannot decide the open question
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE" })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(m.radio().mode, "AUTO");

    // keep it
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["confirmed"].clone(), v["pendingRevert"].clone()), (json!(true), Value::Null), "{v}");
    assert_eq!(v["lastRevert"]["outcome"], "confirmed", "{v}");
    assert!(!pending_file.exists());
    assert_eq!(m.radio().lte, "66", "kept");
    // confirming again is harmless
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", Value::Null).await;
    assert_eq!((s, v["confirmed"].clone()), (StatusCode::OK, json!(false)));

    // a second trial, cancelled: the modem is back where that trial started
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"], "confirmSeconds": 30 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pendingRevert"]["windowSecs"], 30, "{v}");
    assert_eq!(m.radio().lte, "2");
    let (s, v) = post(&t, "/api/v1/cellular/revert/cancel", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["reverted"].clone(), v["lastRevert"]["outcome"].clone(), v["lastRevert"]["reason"].clone()), (json!(true), json!("reverted"), json!("cancel")), "{v}");
    assert_eq!(m.radio(), Radio::new("66", "41", "41", "AUTO", 0));
    assert!(!pending_file.exists());
    assert!(m.snapshots().iter().all(usable), "{:?}", m.snapshots());
}

#[tokio::test]
async fn unconfirmed_radio_change_reverts_at_the_deadline_and_across_a_restart() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, sbx) = setup_modem("revert-timeout", start.clone()).await;
    let pending_file = sbx.root().join("etc/cellcore/pending-revert.json");

    // bands and mode in one trial, then a second change inside the window
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "confirmSeconds": 90 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": [], "nr5gBands": [], "confirmSeconds": 90 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pendingRevert"]["radio"]["previous"]["modePref"], "AUTO", "still reverts to the first starting point: {v}");
    assert_eq!(m.radio(), Radio::new("2", "", "", "LTE", 0));

    // not due yet: a tick does nothing
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.radio().mode, "LTE");

    // the window runs out with no confirmation
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.radio(), start, "everything is back, in an order that never strands the modem");
    assert!(m.snapshots().iter().all(usable), "{:?}", m.snapshots());
    assert!(!pending_file.exists());
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone(), v["lastRevert"]["reason"].clone()), (Value::Null, json!("reverted"), json!("timeout")), "{v}");

    // daemon restart in the middle of a window: the trial comes back from flash
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pendingRevert"]["what"], json!(["mode"]), "{v}");
    assert!(pending_file.exists());
    crate::revert::forget_for_test(&t.app);
    assert!(in_env(&t, async { crate::revert::load_persisted(&t.app) }).await);
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!(v["pendingRevert"]["what"], json!(["mode"]), "{v}");
    assert!(v["pendingRevert"]["remainingSecs"].as_u64().is_some_and(|n| (20..=90).contains(&n)), "{v}");
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.radio(), start);

    // the modem refuses the revert: the trial stays pending and is retried
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    m.fail("\"mode_pref\",AUTO", Fail::Cme(3), Some(1));
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.radio().mode, "LTE", "the write was refused");
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!(v["pendingRevert"]["attempts"], 1, "{v}");
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.radio(), start, "second attempt succeeds");

    // someone changed the radio again by other means: the revert leaves it alone
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    m.with(|st| st.radio.mode = "LTE:NR5G".into());
    let writes_before = m.writes().len();
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.writes().len(), writes_before, "no write over a newer change");
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone()), (Value::Null, json!("superseded")), "{v}");
}

#[tokio::test]
async fn cell_lock_on_trial_is_removed_again_unless_kept() {
    let (t, m, sbx) = setup_modem("revert-lock", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let lock = json!({ "rat": "lte", "pci": 371, "arfcn": 66786, "persist": true, "confirmSeconds": 60 });
    let (s, v) = post(&t, "/api/v1/cellular/cell-lock", lock.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pendingRevert"]["what"], json!(["cellLock"]), "{v}");
    assert_eq!(v["pendingRevert"]["cellLock"]["applied"]["lte"], "1,66786,371", "{v}");
    assert_eq!(m.with(|s| s.lock4g.clone()), Some("1,66786,371".to_string()));

    // not kept: unlocked on the modem, in the settings and in save_ctrl
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.with(|s| s.lock4g.clone()), None);
    assert_eq!(m.with(|s| s.save_ctrl.clone()), Some("0,0".to_string()));
    assert_eq!(t.app.settings.read().await.cell_lock_lte, "");
    let saved = std::fs::read_to_string(sbx.root().join("etc/cellcore/settings.json")).unwrap();
    assert!(!saved.contains("1,66786,371"), "{saved}");

    // kept: stays
    let (s, _) = post(&t, "/api/v1/cellular/cell-lock", lock.clone()).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", Value::Null).await;
    assert_eq!((s, v["confirmed"].clone()), (StatusCode::OK, json!(true)));
    assert_eq!(m.with(|s| s.lock4g.clone()), Some("1,66786,371".to_string()));

    // an unlock on trial, cancelled: the lock is put back
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/cell-lock?rat=lte&confirmSeconds=60", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pendingRevert"]["cellLock"]["previous"]["lte"], "1,66786,371", "{v}");
    assert_eq!(m.with(|s| s.lock4g.clone()), None);
    let (s, v) = post(&t, "/api/v1/cellular/revert/cancel", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.with(|s| s.lock4g.clone()), Some("1,66786,371".to_string()));
    assert_eq!(t.app.settings.read().await.cell_lock_lte, "1,66786,371");
    assert!(t.app.settings.read().await.cell_lock_lte_persist);
}

#[tokio::test]
async fn a_revert_the_modem_keeps_refusing_is_retried_until_it_works() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, sbx) = setup_modem("revert-forever", start.clone()).await;
    let pending_file = sbx.root().join("etc/cellcore/pending-revert.json");
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // the modem refuses the restore, again and again: well past the old limit of 4
    m.fail("\"mode_pref\",AUTO", Fail::Cme(3), None);
    for attempt in 1..=7u64 {
        crate::revert::expire_for_test(&t.app);
        in_env(&t, crate::revert::tick(&t.app)).await;
        assert_eq!(m.radio().mode, "LTE", "attempt {attempt} was refused");
        let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
        assert_eq!(v["pendingRevert"]["attempts"], attempt, "still pending after attempt {attempt}: {v}");
        assert!(v["pendingRevert"]["lastError"].as_str().is_some_and(|e| !e.is_empty()), "{v}");
        assert_eq!(v["lastRevert"], Value::Null, "never recorded as given up: {v}");
        let wait = crate::revert::retry_delay_secs(attempt as u32);
        assert!(v["pendingRevert"]["remainingSecs"].as_u64().is_some_and(|n| (wait - 1..=wait).contains(&n)), "next try in {wait}s: {v}");
        assert!(pending_file.exists(), "the record stays on flash after attempt {attempt}");
    }
    // 20 s apart at first, then backing off
    assert_eq!((crate::revert::retry_delay_secs(1), crate::revert::retry_delay_secs(7)), (20, 300));

    // a daemon restart keeps the record and starts a fresh set of quick attempts
    crate::revert::forget_for_test(&t.app);
    assert!(in_env(&t, async { crate::revert::load_persisted(&t.app) }).await);
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!(v["pendingRevert"]["attempts"], 0, "{v}");

    // the modem finally accepts
    m.with(|st| st.rules.clear());
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.radio(), start);
    assert!(!pending_file.exists());
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone()), (Value::Null, json!("reverted")), "{v}");

    // while it is being retried the user can still decide: keep stops the retries
    let (s, _) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    m.fail("\"mode_pref\",AUTO", Fail::Cme(3), None);
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    // (The fake modem reports no serving cell, so keeping needs force.)
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({ "force": true })).await;
    assert_eq!((s, v["confirmed"].clone(), v["pendingRevert"].clone()), (StatusCode::OK, json!(true), Value::Null), "{v}");
    assert!(!pending_file.exists());
    assert_eq!(m.radio().mode, "LTE");
}

#[tokio::test]
async fn keeping_a_trial_while_the_link_is_down_needs_force() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, _sbx) = setup_modem("revert-link-down", start.clone()).await;
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // The modem answers and reports no serving cell: the change cost the link.
    {
        let mut snap = t.app.modem.write().await;
        snap.answering = Some(true);
        snap.serving = None;
    }
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!((v["code"].clone(), v["reason"].clone()), (json!("link_down"), json!("no serving cell")), "{v}");
    assert!(v["pendingRevert"].is_object(), "nothing was kept: {v}");

    // A serving cell with CFUN offline refuses first as offline; setting CFUN=1
    // then tests the disconnected-bearer ("no data session") path.
    {
        let mut snap = t.app.modem.write().await;
        snap.serving = Some(crate::parsers::ServingCellInfo {
            rat: "LTE".into(),
            band: "66".into(),
            ..Default::default()
        });
        snap.bearers = vec![crate::parsers::WwanBearerInfo {
            status: "DISCONNECTED".into(),
            ..Default::default()
        }];
    }
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", Value::Null).await;
    assert_eq!((s, v["reason"].clone()), (StatusCode::CONFLICT, json!("radio offline (CFUN != 1)")), "{v}");
    {
        t.app.modem.write().await.identity.cfun = 1;
    }
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", Value::Null).await;
    assert_eq!((s, v["reason"].clone()), (StatusCode::CONFLICT, json!("no data session")), "{v}");

    // force keeps it (body or query).
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm?force=true", Value::Null).await;
    assert_eq!((s, v["confirmed"].clone()), (StatusCode::OK, json!(true)), "{v}");
    assert_eq!(m.radio().mode, "LTE");

    // A second trial with the link up is kept without force.
    let (s, _) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "AUTO", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    {
        // (The change refreshed the snapshot from the fake modem: set it again.)
        let mut snap = t.app.modem.write().await;
        snap.answering = Some(true);
        snap.identity.cfun = 1;
        snap.serving = Some(crate::parsers::ServingCellInfo {
            rat: "NR5G-SA".into(),
            band: "n41".into(),
            ..Default::default()
        });
        snap.bearers = vec![crate::parsers::WwanBearerInfo {
            status: "CONNECTED".into(),
            ..Default::default()
        }];
    }
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({})).await;
    assert_eq!((s, v["confirmed"].clone()), (StatusCode::OK, json!(true)), "{v}");

    // A modem that does not answer must be refused unless force: true is passed.
    let (s, _) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    {
        let mut snap = t.app.modem.write().await;
        snap.answering = Some(false);
        snap.serving = None;
    }
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({ "force": false })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({ "force": true })).await;
    assert_eq!((s, v["confirmed"].clone()), (StatusCode::OK, json!(true)), "{v}");
}

#[tokio::test]
async fn confirm_waits_for_a_revert_that_is_already_running() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, _sbx) = setup_modem("revert-confirm-race", start.clone()).await;
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // A revert in flight holds the radio lock for its whole AT sequence.
    let radio_lock = crate::radio::lock(&t.app).await;
    let early = tokio::time::timeout(Duration::from_millis(150), in_env(&t, crate::revert::confirm(&t.app))).await;
    assert!(early.is_err(), "confirm must not answer \"kept\" underneath a running revert");
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert!(v["pendingRevert"].is_object(), "the abandoned confirm changed nothing: {v}");
    drop(radio_lock);

    // The window ends as the user clicks Keep: the revert runs first, and
    // the confirm that follows reports what happened instead of "kept".
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.radio(), start);
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", Value::Null).await;
    assert_eq!((s, v["confirmed"].clone(), v["lastRevert"]["outcome"].clone()), (StatusCode::OK, json!(false), json!("reverted")), "{v}");
}

#[tokio::test]
async fn the_trial_is_on_flash_before_the_first_modem_write() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, sbx) = setup_modem("revert-intent", start.clone()).await;
    let pending_file = sbx.root().join("etc/cellcore/pending-revert.json");
    let to_lte = json!({ "lteBands": ["66"], "nsaNr5gBands": [], "nr5gBands": [], "modePref": "LTE", "confirmSeconds": 60 });

    // The first write is held up in the modem: the record is already there,
    // marked partial, and nothing is pending in memory yet.
    m.fail("\",", Fail::Delay(150), None);
    let during = async {
        while m.writes().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let raw = std::fs::read_to_string(&pending_file).expect("record written before the first write");
        let rec: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(rec["radio"]["partial"], true, "{rec}");
        assert_eq!(rec["radio"]["previous"]["modePref"], "AUTO", "{rec}");
        assert_eq!(rec["radio"]["applied"]["modePref"], "LTE", "{rec}");
        assert!(!t.app.radio.lock().unwrap().revert.is_pending_for_test(), "not a pending change until it is applied");
    };
    let ((s, v), ()) = tokio::join!(post(&t, "/api/v1/cellular/bands", to_lte.clone()), during);
    m.with(|st| st.rules.clear());
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pendingRevert"]["radio"]["partial"], false, "the applied trial replaces the write-ahead record: {v}");
    let (s, _) = post(&t, "/api/v1/cellular/revert/cancel", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(m.radio(), start);
    assert!(!pending_file.exists());

    // A change the modem refuses (and that is rolled back) leaves no record.
    m.fail("\"mode_pref\",", Fail::Cme(50), Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/bands", to_lte.clone()).await;
    assert_ne!(s, StatusCode::OK, "{v}");
    assert_eq!(m.radio(), start, "rolled back");
    assert!(!pending_file.exists(), "nothing left to revert");

    // The daemon dies between two writes of the change: the bands are
    // written, the mode is not. The modem holds neither the old nor the new
    // configuration, and the next start still puts the old one back.
    in_env(&t, async {
        let trial = crate::revert::Trial::new(
            crate::revert::RadioSnapshot { lte_bands: vec!["2".into(), "4".into(), "66".into()], nsa_nr5g_bands: vec!["41".into()], nr5g_bands: vec!["41".into(), "71".into()], mode_pref: "AUTO".into(), nr5g_disable_mode: 0 },
            crate::revert::RadioSnapshot { lte_bands: vec!["66".into()], nsa_nr5g_bands: vec![], nr5g_bands: vec![], mode_pref: "LTE".into(), nr5g_disable_mode: 0 },
        );
        crate::revert::prepare(&t.app, &["bands", "mode"], 60, crate::revert::Parts::radio(trial)).await.unwrap();
    })
    .await;
    m.with(|st| st.radio.lte = "66".into());
    assert!(in_env(&t, async { crate::revert::load_persisted(&t.app) }).await, "the interrupted change is found at start");
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!(v["pendingRevert"]["what"], json!(["bands", "mode"]), "{v}");
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.radio(), start, "a half-applied change is ours to undo, not a newer change to leave alone");
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!(v["lastRevert"]["outcome"], "reverted", "{v}");
    assert!(m.snapshots().iter().all(usable), "{:?}", m.snapshots());
}

#[tokio::test]
async fn cached_reads_follow_automatic_lock_reverts() {
    let (t, m, _sbx) = setup_modem("cache-lock", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    m.with(|s| s.report_locks = true);
    let lock_raw = || async { send(&t, Method::GET, "/api/v1/cellular/cell-lock", Value::Null).await.1["lteRaw"].to_string() };
    let (s, v) =
        post(&t, "/api/v1/cellular/cell-lock", json!({ "rat": "lte", "pci": 371, "arfcn": 66786, "confirmSeconds": 60 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(lock_raw().await.contains("66786"));
    // Not kept: nobody but the daemon touches the modem.
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    let raw = lock_raw().await;
    assert!(!raw.contains("66786"), "the reverted lock is still served from the cache: {raw}");
    // Read once more: served from memory, no AT command.
    m.with(|s| s.lock4g = Some("1,1300,5".into()));
    assert!(!lock_raw().await.contains("1300"));
}

#[tokio::test]
async fn cached_mode_follows_sim_switch_and_profile_apn() {
    let (t, m, sbx) = setup_modem("cache-sim", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let mode = || async { send(&t, Method::GET, "/api/v1/cellular/mode", Value::Null).await.1 };
    let before = mode().await;
    assert_eq!(before["simSlot"], 1, "{before}");
    let resp = in_env(&t, crate::ipc::dispatch_ipc(t.app.clone(), crate::ipc::IpcRequest::SimSwitch { slot: 2 }, true)).await;
    assert!(resp.ok, "{:?}", resp.error);
    // Read in between, before the profile sync of the new SIM.
    let v = mode().await;
    assert_eq!(v["simSlot"], 2, "{v}");
    let mut p = profile0();
    p[0]["iccid"] = json!("89012601234567890123");
    p[0]["apn"] = json!("new.sim.apn");
    sbx.seed_profiles(&p);
    t.app.secrets.write().await.iccid = "89012601234567890123".into();
    in_env(&t, crate::profiles::tick_iccid_profile_sync(&t.app)).await;
    assert_eq!(m.with(|s| s.cgdcont.1.clone()), "new.sim.apn");
    let v = mode().await;
    assert!(v["apnRaw"].as_str().unwrap().contains("new.sim.apn"), "{v}");
}

#[tokio::test]
async fn cached_tuning_carries_the_polled_phy() {
    use std::sync::atomic::Ordering;
    let (t, m, _sbx) = setup_modem("cache-tuning", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let get = || async { send(&t, Method::GET, "/api/v1/cellular/tuning", Value::Null).await.1 };
    let v = get().await;
    assert_eq!((v["cached"].clone(), v["phy"]["nr5gPathlossDb"].clone()), (json!(false), Value::Null), "{v}");
    // The telemetry loop polls the PHY; the cached tuning must not freeze it.
    t.app.phy_diag.write().await.nr5g_pathloss_db = Some(97);
    m.with(|s| s.cfg.insert("disable_lte_ca".into(), "1".into()));
    let v = get().await;
    assert_eq!((v["cached"].clone(), v["phy"]["nr5gPathlossDb"].clone()), (json!(true), json!(97)), "{v}");
    assert_eq!(v["tuning"]["lteCaEnabled"], true, "the tuning itself came from the cache: no AT was sent");
    let ipc = in_env(&t, crate::ipc::dispatch_ipc(t.app.clone(), crate::ipc::IpcRequest::TuningGet, true)).await;
    let v: Value = serde_json::from_str(&ipc.output).unwrap();
    assert_eq!((v["cached"].clone(), v["phy"]["nr5gPathlossDb"].clone()), (json!(true), json!(97)), "{v}");
    // Nothing polls the PHY any more: read the modem instead of serving old values.
    t.app.phy_diag_updated_ms.store(0, Ordering::Release);
    let v = get().await;
    assert_eq!((v["cached"].clone(), v["tuning"]["lteCaEnabled"].clone()), (json!(false), json!(false)), "{v}");
}

#[tokio::test]
async fn cell_lock_revert_sends_save_ctrl_again_after_it_failed() {
    let (t, m, sbx) = setup_modem("revert-lock-retry", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let pending_file = sbx.root().join("etc/cellcore/pending-revert.json");
    let lock = json!({ "rat": "lte", "pci": 371, "arfcn": 66786, "persist": true, "confirmSeconds": 60 });
    let (s, v) = post(&t, "/api/v1/cellular/cell-lock", lock.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.with(|s| s.save_ctrl.clone()), Some("1,0".to_string()));

    // the unlock goes through, save_ctrl is refused
    m.fail("\"save_ctrl\",", Fail::Cme(3), Some(1));
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.with(|s| s.lock4g.clone()), None);
    assert_eq!(m.with(|s| s.save_ctrl.clone()), Some("1,0".to_string()), "the keep-across-reboot flag is still the trial's");
    assert_eq!(t.app.settings.read().await.cell_lock_lte, "", "the settings are already back");
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!((v["pendingRevert"]["attempts"].clone(), v["pendingRevert"]["cellLock"]["partial"].clone()), (json!(1), json!(true)), "{v}");
    assert!(pending_file.exists());

    // the retry must not stop at "settings already match": save_ctrl goes out again
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    assert_eq!(m.with(|s| s.save_ctrl.clone()), Some("0,0".to_string()));
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone()), (Value::Null, json!("reverted")), "{v}");
    assert!(!pending_file.exists());

    // A lock refused by the modem leaves no write-ahead record behind.
    m.fail("\"common/4g\",1,", Fail::Cme(3), Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/cell-lock", lock.clone()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(!pending_file.exists());

    // The daemon died before the lock command: the write-ahead record is
    // reverted at the next start. The modem answers the redundant unlock
    // with an error (nothing to unlock), which is not a failed revert.
    m.with(|s| s.report_locks = true);
    in_env(&t, async {
        let before = crate::revert::CellLockSnapshot::default();
        let intended = crate::revert::CellLockSnapshot { lte: "1,66786,371".into(), lte_persist: true, ..Default::default() };
        crate::revert::prepare(&t.app, &["cellLock"], 60, crate::revert::Parts::cell_lock(crate::revert::Trial::new(before, intended))).await.unwrap();
    })
    .await;
    m.fail("\"common/4g\",0", Fail::Cme(3), None);
    m.fail("\"common/5g\",0", Fail::Cme(3), None);
    assert!(in_env(&t, async { crate::revert::load_persisted(&t.app) }).await);
    crate::revert::expire_for_test(&t.app);
    in_env(&t, crate::revert::tick(&t.app)).await;
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone()), (Value::Null, json!("reverted")), "{v}");
    assert_eq!(m.with(|s| s.save_ctrl.clone()), Some("0,0".to_string()));
}

// ---------------------------------------------------------------------------
// Keep-or-revert for MBN and radio tuning (3.0.1)
// ---------------------------------------------------------------------------

/// A fresh link report: serving cell and a connected data session.
async fn report_link_up(t: &T) {
    let mut snap = t.app.modem.write().await;
    snap.answering = Some(true);
    snap.identity.cfun = 1;
    snap.serving = Some(crate::parsers::ServingCellInfo { rat: "NR5G-SA".into(), band: "n41".into(), ..Default::default() });
    snap.bearers = vec![crate::parsers::WwanBearerInfo { status: "CONNECTED".into(), ..Default::default() }];
    snap.updated_mono_ms = crate::state::mono_ms();
}

/// A fresh link report: the modem answers, no serving cell.
async fn report_link_down(t: &T) {
    let mut snap = t.app.modem.write().await;
    snap.answering = Some(true);
    snap.serving = None;
    snap.bearers.clear();
    snap.updated_mono_ms = crate::state::mono_ms();
}

async fn revert_status(t: &T) -> Value {
    send(t, Method::GET, "/api/v1/cellular/revert", Value::Null).await.1
}

async fn tick(t: &T) {
    in_env(t, crate::revert::tick(&t.app)).await;
}

const TMO: &str = "Commercial-TMO";
const ATT: &str = "Commercial-ATT";

#[tokio::test]
async fn mbn_change_on_trial_restarts_the_modem_and_is_kept_once_the_link_is_back() {
    let (t, m, sbx) = setup_modem("mbn-keep", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let pending_file = sbx.root().join("etc/cellcore/pending-revert.json");

    let (s, v) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": ATT, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["restarting"], true, "{v}");
    let p = &v["pendingRevert"];
    assert_eq!((p["what"].clone(), p["stage"].clone(), p["windowSecs"].clone()), (json!(["mbn"]), json!("restarting"), json!(90)), "{v}");
    assert_eq!(p["mbn"]["previous"], json!({ "autoSel": false, "selected": TMO, "activated": TMO }), "{v}");
    assert_eq!(p["mbn"]["applied"]["selected"], ATT, "{v}");
    assert!(pending_file.exists(), "the trial is on flash before the modem restarts");
    assert_eq!(m.with(|st| (st.restarts, st.mbn_activated())), (1, ATT.to_string()), "the daemon restarted the modem to load it");

    // Nothing is known about the link while the modem restarts: keeping needs force.
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({})).await;
    assert_eq!((s, v["code"].clone(), v["reason"].clone()), (StatusCode::CONFLICT, json!("link_down"), json!("the modem is restarting")), "{v}");

    // The modem is not asked before the restart has had its minimum time.
    tick(&t).await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "restarting");
    crate::revert::restart_wait_over_for_test(&t.app);
    // A link report from before the modem came back does not count.
    report_link_up(&t).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!(v["pendingRevert"]["stage"], "settling", "the modem answers: wait for the link: {v}");
    assert_eq!(v["pendingRevert"]["mbn"]["applied"]["activated"], ATT, "what it loaded is recorded: {v}");
    assert_eq!(v["pendingRevert"]["unverified"], json!([]), "{v}");
    tick(&t).await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "settling", "a stale link report does not start the window");
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", Value::Null).await;
    assert_eq!((s, v["reason"].clone()), (StatusCode::CONFLICT, json!("waiting for the link after the restart")), "{v}");

    // Registered again but no data session reported yet (the bearer list is
    // empty right after a restart): still settling.
    {
        let mut snap = t.app.modem.write().await;
        snap.answering = Some(true);
        snap.serving = Some(crate::parsers::ServingCellInfo { rat: "NR5G-SA".into(), band: "n41".into(), ..Default::default() });
        snap.bearers.clear();
        snap.updated_mono_ms = crate::state::mono_ms();
    }
    tick(&t).await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "settling", "a serving cell without a data session is not a link that is up");

    // A fresh report with the link up: the keep window starts now, at its full length.
    report_link_up(&t).await;
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!(v["pendingRevert"]["stage"], "window", "{v}");
    assert!(v["pendingRevert"]["remainingSecs"].as_u64().is_some_and(|n| (89..=90).contains(&n)), "{v}");

    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({})).await;
    assert_eq!((s, v["confirmed"].clone(), v["pendingRevert"].clone()), (StatusCode::OK, json!(true), Value::Null), "{v}");
    assert!(!pending_file.exists());
    assert_eq!(m.with(|st| (st.restarts, st.mbn_activated(), st.mbn_selected())), (1, ATT.to_string(), ATT.to_string()), "kept, no second restart");

    // While an MBN change is on trial, no other change joins it or slips past it.
    let (s, v) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": TMO, "confirmSeconds": 60 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for (uri, body) in [
        ("/api/v1/cellular/bands", json!({ "lteBands": ["66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"], "commitConfirm": true })),
        ("/api/v1/cellular/mbn", json!({ "action": "autosel", "enabled": true })),
        ("/api/v1/cellular/mbn", json!({ "action": "select", "profileName": ATT, "commitConfirm": true })),
        ("/api/v1/cellular/tuning", json!({ "lteCaEnabled": false, "commitConfirm": true })),
        ("/api/v1/cellular/tuning", json!({ "lteCaEnabled": false })),
    ] {
        let (s, v) = post(&t, uri, body.clone()).await;
        assert_eq!(s, StatusCode::CONFLICT, "{uri} {body}: {v}");
    }
    assert!(!m.with(|st| st.mbn_autosel), "the refused AutoSel change was not sent");
}

#[tokio::test]
async fn mbn_change_not_kept_is_reverted_with_a_second_restart_and_verified() {
    let (t, m, sbx) = setup_modem("mbn-revert", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let pending_file = sbx.root().join("etc/cellcore/pending-revert.json");

    let (s, v) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": ATT, "confirmSeconds": 30 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.with(|st| st.mbn_activated()), ATT);

    // Back, but the link never comes up: the window starts after the settle limit anyway.
    crate::revert::restart_wait_over_for_test(&t.app);
    tick(&t).await;
    report_link_down(&t).await;
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"]["stage"].clone(), v["pendingRevert"]["windowSecs"].clone()), (json!("window"), json!(30)), "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({})).await;
    assert_eq!((s, v["reason"].clone()), (StatusCode::CONFLICT, json!("no serving cell")), "keeping a dead link needs force: {v}");

    // Not kept: the previous profile is selected again and the modem restarts to load it.
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!(v["pendingRevert"]["stage"], "reverting", "{v}");
    assert_eq!(m.with(|st| (st.restarts, st.mbn_selected(), st.mbn_activated())), (2, TMO.to_string(), TMO.to_string()));
    assert!(m.writes().contains(&format!("AT+QMBNCFG=\"Select\",\"{TMO}\"")), "{:?}", m.writes());
    assert!(pending_file.exists(), "still on flash until the modem confirms it");
    // Nothing left to keep, and a second revert changes nothing.
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({ "force": true })).await;
    assert_eq!((s, v["code"].clone()), (StatusCode::CONFLICT, json!("reverting")), "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/revert/cancel", Value::Null).await;
    assert_eq!((s, v["restoring"].clone()), (StatusCode::OK, json!(true)), "{v}");
    assert_eq!(m.with(|st| st.restarts), 2);

    // The modem answers after the restart with the previous profile loaded: done.
    tick(&t).await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "reverting", "not asked before the restart's minimum time");
    crate::revert::restart_wait_over_for_test(&t.app);
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone(), v["lastRevert"]["reason"].clone()), (Value::Null, json!("reverted"), json!("timeout")), "{v}");
    assert!(v["lastRevert"]["detail"].as_str().unwrap().contains(TMO), "{v}");
    assert!(!pending_file.exists());

    // Cancelled during the window: the same, with reason "cancel".
    let (s, _) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": ATT, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    crate::revert::restart_wait_over_for_test(&t.app);
    tick(&t).await;
    report_link_up(&t).await;
    tick(&t).await;
    let (s, v) = post(&t, "/api/v1/cellular/revert/cancel", Value::Null).await;
    assert_eq!((s, v["restoring"].clone(), v["pendingRevert"]["stage"].clone()), (StatusCode::OK, json!(true), json!("reverting")), "{v}");
    crate::revert::restart_wait_over_for_test(&t.app);
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!((v["lastRevert"]["outcome"].clone(), v["lastRevert"]["reason"].clone()), (json!("reverted"), json!("cancel")), "{v}");
    assert_eq!(m.with(|st| (st.restarts, st.mbn_activated())), (4, TMO.to_string()));

    // The modem does not come back after the revert's restart: a failed
    // attempt, retried, and finished once it answers.
    let (s, _) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "deactivate", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(m.with(|st| st.mbn_activated()), "", "Deactivate took effect at the restart");
    crate::revert::restart_wait_over_for_test(&t.app);
    tick(&t).await;
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "reverting");
    assert_eq!(m.with(|st| st.mbn_activated()), TMO, "Deactivate is undone by re-selecting what was loaded");
    m.fail("AT+QMBNCFG=\"List\"", Fail::Drop, None);
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"]["stage"].clone(), v["pendingRevert"]["attempts"].clone()), (json!("window"), json!(1)), "{v}");
    assert!(v["pendingRevert"]["lastError"].as_str().unwrap().contains("did not answer"), "{v}");
    m.with(|st| st.rules.clear());
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone()), (Value::Null, json!("reverted")), "the retry finds it already back: {v}");
    assert_eq!(m.with(|st| st.restarts), 6, "no extra restart once the previous profile is loaded");

    // The restart cannot be requested: the selection is put back at once.
    m.fail(crate::fakeat::RESTART_CMD, Fail::Cme(3), Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": ATT, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["reason"].clone()), (Value::Null, json!("restartFailed")), "{v}");
    assert_eq!(m.with(|st| (st.mbn_selected(), st.mbn_activated())), (TMO.to_string(), TMO.to_string()));
    assert!(!pending_file.exists());

    // A trial cannot start without the state it would restore.
    m.fail("AT+QMBNCFG=\"AutoSel\"", Fail::Cme(3), Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": ATT, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert!(v["error"].as_str().unwrap().contains("Nothing was changed"), "{v}");
    assert_eq!(m.with(|st| st.mbn_selected()), TMO);
}

#[tokio::test]
async fn mbn_and_tuning_trials_survive_a_daemon_restart_in_every_stage() {
    let (t, m, sbx) = setup_modem("trial-restart", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let pending_file = sbx.root().join("etc/cellcore/pending-revert.json");
    let restart_daemon = || async {
        crate::revert::forget_for_test(&t.app);
        assert!(in_env(&t, async { crate::revert::load_persisted(&t.app) }).await, "found on flash");
    };

    // Restarting: the daemon (or the whole unit) restarts with the modem.
    let (s, _) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": ATT, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    restart_daemon().await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"]["stage"].clone(), v["pendingRevert"]["what"].clone()), (json!("restarting"), json!(["mbn"])), "{v}");
    // After a restart the modem is asked at once.
    tick(&t).await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "settling");
    // Settling survives too, and still needs a report from after the restart.
    restart_daemon().await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "settling");
    report_link_up(&t).await;
    tick(&t).await;
    // Window: the countdown resumes.
    restart_daemon().await;
    let v = revert_status(&t).await;
    assert_eq!(v["pendingRevert"]["stage"], "window", "{v}");
    assert!(v["pendingRevert"]["remainingSecs"].as_u64().is_some_and(|n| (20..=90).contains(&n)), "{v}");
    // Reverting: the daemon restarts while the modem loads the previous profile.
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "reverting");
    restart_daemon().await;
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone()), (Value::Null, json!("reverted")), "{v}");
    assert_eq!(m.with(|st| st.mbn_activated()), TMO);
    assert!(!pending_file.exists());

    // The daemon died after Select, before the restart: the write-ahead record
    // reverts it at the next start, without restarting the modem (what is
    // loaded never changed).
    in_env(&t, async {
        let before = crate::mbn_trial::MbnSnapshot { auto_sel: false, selected: TMO.into(), activated: TMO.into() };
        let after = crate::mbn_trial::MbnSnapshot { selected: ATT.into(), ..before.clone() };
        let parts = crate::revert::Parts { mbn: Some(crate::revert::Trial::new(before, after)), ..Default::default() };
        crate::revert::prepare(&t.app, &["mbn"], 60, parts).await.unwrap();
    })
    .await;
    m.with(|st| st.mbns.iter_mut().for_each(|p| p.1 = p.0 == ATT));
    let restarts = m.with(|st| st.restarts);
    assert!(in_env(&t, async { crate::revert::load_persisted(&t.app) }).await);
    assert_eq!(revert_status(&t).await["pendingRevert"]["mbn"]["partial"], true);
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone()), (Value::Null, json!("reverted")), "{v}");
    assert_eq!(m.with(|st| (st.mbn_selected(), st.restarts)), (TMO.to_string(), restarts));

    // Tuning: settling and window survive a daemon restart; the revert after
    // it restores the value and cycles the radio again.
    let (s, v) = post(&t, "/api/v1/cellular/tuning", json!({ "lteCaEnabled": false, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pendingRevert"]["stage"], "settling", "{v}");
    restart_daemon().await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "settling");
    report_link_up(&t).await;
    tick(&t).await;
    restart_daemon().await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"]["stage"].clone(), v["pendingRevert"]["radioCycle"].clone()), (json!("window"), json!(true)), "{v}");
    let cycles = m.with(|st| st.cfun.len());
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    assert_eq!(m.with(|st| st.cfg["disable_lte_ca"].clone()), "0", "LTE CA is on again");
    assert_eq!(m.with(|st| st.cfun[cycles..].to_vec()), vec!["0".to_string(), "1".to_string()], "the revert cycles the radio too");
    assert!(!pending_file.exists());
}

#[tokio::test]
async fn tuning_trial_reverts_event_a3_to_disabled_with_its_offset() {
    // Found on the QA modem (3.0.1-1): the firmware refuses
    // `event_a3_offset,0,<offset>`, so a revert to "disabled, offset 5" must
    // be written as `1,5` then `0`. The fake modem refuses the same way.
    let (t, m, _sbx) = setup_modem("tuning-a3-off", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    m.with(|st| st.cfg.insert("event_a3_offset".into(), "0,5".into()));
    let (s, v) = post(&t, "/api/v1/cellular/tuning", json!({ "eventA3Enabled": true, "eventA3Offset": 6, "commitConfirm": true, "radioCycle": false })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.with(|st| st.cfg["event_a3_offset"].clone()), "1,6");
    report_link_down(&t).await;
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone()), (Value::Null, json!("reverted")), "{v}");
    assert_eq!(m.with(|st| st.cfg["event_a3_offset"].clone()), "0,5");

    // A plain disable (no offset) is the bare `,0` and keeps the offset.
    let (s, v) = post(&t, "/api/v1/cellular/tuning", json!({ "eventA3Enabled": true, "eventA3Offset": 8 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/tuning", json!({ "eventA3Enabled": false })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(m.with(|st| st.cfg["event_a3_offset"].clone()), "0,8");
}

#[tokio::test]
async fn tuning_change_on_trial_is_read_back_kept_or_reverted_field_by_field() {
    let (t, m, sbx) = setup_modem("tuning-trial", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let pending_file = sbx.root().join("etc/cellcore/pending-revert.json");

    // A window does not cover a SIM switch or the SAR override.
    for body in [json!({ "simSlot": 2, "commitConfirm": true }), json!({ "lteCaEnabled": false, "sarBackoffLockZero": true, "commitConfirm": true })] {
        let (s, v) = post(&t, "/api/v1/cellular/tuning", body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/tuning?refresh=1", Value::Null).await;
    assert_eq!(v["trial"]["notCovered"], json!(["simSlot", "sarBackoffLockZero"]), "{v}");
    assert!(v["trial"]["covered"].as_array().unwrap().contains(&json!("eventA3Offset")), "{v}");

    // The modem says OK to the C-DRX write but keeps its value.
    m.with(|st| st.sticky.push("nr5g_cdrx".into()));
    let body = json!({ "lteCaEnabled": false, "eventA3Offset": 10, "lteBandPriority": ["66", "2"], "nr5gEarfcnLock": ["501390"], "nrCdrxEnabled": false, "confirmSeconds": 60 });
    let (s, v) = post(&t, "/api/v1/cellular/tuning", body.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let p = &v["pendingRevert"];
    assert_eq!((p["what"].clone(), p["stage"].clone(), p["radioCycle"].clone()), (json!(["tuning"]), json!("settling"), json!(true)), "{v}");
    let prev = &p["tuning"]["previous"];
    assert_eq!(
        (prev["lteCaEnabled"].clone(), prev["eventA3Enabled"].clone(), prev["eventA3Offset"].clone(), prev["lteBandPriority"].clone(), prev["nr5gEarfcnLock"].clone()),
        (json!(true), json!(true), json!(6), json!([]), json!([])),
        "the previous value of every field written, both halves of a pair: {v}"
    );
    assert_eq!(p["tuning"]["applied"]["nr5gEarfcnLock"], json!(["501390:30"]), "canonical: {v}");
    assert_eq!(p["tuning"]["previous"]["dssEnabled"], Value::Null, "fields not written are not recorded: {v}");
    assert_eq!(v["unverified"], json!(["nrCdrxEnabled"]), "{v}");
    assert_eq!(p["unverified"], json!(["nrCdrxEnabled"]), "{v}");
    assert!(p["verifyNote"].as_str().unwrap().contains("nrCdrxEnabled"), "{v}");
    assert_eq!(v["radioCycled"], true, "{v}");
    assert_eq!(m.with(|st| st.cfun.clone()), vec!["0".to_string(), "1".to_string()]);
    assert_eq!(m.with(|st| (st.cfg["disable_lte_ca"].clone(), st.cfg["event_a3_offset"].clone(), st.cfg["lte_band_priority"].clone())), ("1".into(), "1,10".into(), "66:2".into()));
    assert!(pending_file.exists());

    // Not kept: every field goes back, the unverified one too, and the radio cycles again.
    m.with(|st| st.sticky.clear());
    m.with(|st| st.cfg.insert("nr5g_cdrx".into(), "0".into()));
    report_link_down(&t).await;
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "window");
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    let v = revert_status(&t).await;
    assert_eq!((v["pendingRevert"].clone(), v["lastRevert"]["outcome"].clone()), (Value::Null, json!("reverted")), "{v}");
    assert_eq!(
        m.with(|st| ["disable_lte_ca", "event_a3_offset", "lte_band_priority", "nr5g_earfcn_lock", "nr5g_cdrx"].map(|k| st.cfg[k].clone())),
        ["0", "1,6", "0", "0", "1"].map(String::from)
    );
    assert_eq!(m.with(|st| st.cfun.len()), 4);
    assert!(!pending_file.exists());

    // Kept: the values stay. Without a radio cycle the window starts at once.
    let (s, v) = post(&t, "/api/v1/cellular/tuning", json!({ "dssEnabled": false, "ratAcqOrder": "lte:nr5g", "commitConfirm": true, "radioCycle": false })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["pendingRevert"]["stage"].clone(), v["unverified"].clone()), (json!("window"), json!([])), "{v}");
    assert_eq!(m.with(|st| st.cfun.len()), 4, "no radio cycle asked for");
    report_link_up(&t).await;
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({})).await;
    assert_eq!((s, v["confirmed"].clone()), (StatusCode::OK, json!(true)), "{v}");
    assert_eq!(m.with(|st| (st.cfg["dss_enable"].clone(), st.cfg["rat_acq_order"].clone())), ("0".into(), "LTE:NR5G".into()));

    // Changed again by someone else during the window: that field is left alone, the rest goes back.
    let (s, _) = post(&t, "/api/v1/cellular/tuning", json!({ "nrCaEnabled": false, "ratAcqOrder": "NR5G:LTE", "commitConfirm": true, "radioCycle": false })).await;
    assert_eq!(s, StatusCode::OK);
    m.with(|st| st.cfg.insert("rat_acq_order".into(), "LTE".into()));
    let (s, _) = post(&t, "/api/v1/cellular/tuning", json!({ "nrdcEnabled": true, "commitConfirm": true, "radioCycle": false })).await;
    assert_eq!(s, StatusCode::CONFLICT, "one tuning trial at a time");
    let (s, v) = post(&t, "/api/v1/cellular/revert/cancel", Value::Null).await;
    assert_eq!((s, v["lastRevert"]["outcome"].clone()), (StatusCode::OK, json!("reverted")), "{v}");
    assert_eq!(m.with(|st| (st.cfg["disable_nr_ca"].clone(), st.cfg["rat_acq_order"].clone())), ("0".into(), "LTE".into()), "the newer search order stays");
    // Every field changed again: nothing is written, the trial is superseded.
    let (s, _) = post(&t, "/api/v1/cellular/tuning", json!({ "ratAcqOrder": "NR5G", "commitConfirm": true, "radioCycle": false })).await;
    assert_eq!(s, StatusCode::OK);
    m.with(|st| st.cfg.insert("rat_acq_order".into(), "LTE:NR5G:WCDMA".into()));
    let writes = m.writes().len();
    let (s, v) = post(&t, "/api/v1/cellular/revert/cancel", Value::Null).await;
    assert_eq!((s, v["lastRevert"]["outcome"].clone()), (StatusCode::OK, json!("superseded")), "{v}");
    assert_eq!(m.writes().len(), writes, "no write over a newer change");

    // A write the modem refuses half-way: what was written before it is put back, nothing stays on trial.
    m.fail("\"lte_band_priority\",", Fail::Cme(3), Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/tuning", json!({ "lteCaEnabled": false, "lteBandPriority": ["66"], "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!((v["applied"].clone(), v["pendingRevert"].clone()), (json!(["lteCaEnabled"]), Value::Null), "{v}");
    assert!(v["error"].as_str().unwrap().contains("put back"), "{v}");
    assert_eq!(m.with(|st| st.cfg["disable_lte_ca"].clone()), "0");
    assert!(!pending_file.exists());

    // A field that cannot be read cannot be put back: refused before any write.
    let writes = m.writes().len();
    m.fail_exact("AT+QNWCFG=\"dss_enable\"", Fail::Cme(3), Some(1));
    let (s, v) = post(&t, "/api/v1/cellular/tuning", json!({ "dssEnabled": true, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert!(v["error"].as_str().unwrap().contains("Nothing was changed"), "{v}");
    assert_eq!(m.writes().len(), writes);
}

#[tokio::test]
async fn keeping_an_mbn_or_tuning_trial_while_the_link_is_down_needs_force() {
    let (t, m, _sbx) = setup_modem("trial-link-down", Radio::new("2:66", "41", "41", "AUTO", 0)).await;

    // Tuning, still settling after its radio cycle: not known to work yet.
    let (s, _) = post(&t, "/api/v1/cellular/tuning", json!({ "lteCaEnabled": false, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({})).await;
    assert_eq!((s, v["code"].clone()), (StatusCode::CONFLICT, json!("link_down")), "{v}");
    assert!(v["pendingRevert"].is_object(), "nothing was kept: {v}");
    // In the window with the link down.
    report_link_down(&t).await;
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", Value::Null).await;
    assert_eq!((s, v["reason"].clone()), (StatusCode::CONFLICT, json!("no serving cell")), "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({ "force": true })).await;
    assert_eq!((s, v["confirmed"].clone()), (StatusCode::OK, json!(true)), "{v}");
    assert_eq!(m.with(|st| st.cfg["disable_lte_ca"].clone()), "1", "kept by force");

    // MBN, in its window with the link down: refused, then forced.
    let (s, _) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": ATT, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    crate::revert::restart_wait_over_for_test(&t.app);
    tick(&t).await;
    report_link_down(&t).await;
    crate::revert::expire_for_test(&t.app);
    tick(&t).await;
    assert_eq!(revert_status(&t).await["pendingRevert"]["stage"], "window");
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({})).await;
    assert_eq!((s, v["code"].clone(), v["reason"].clone()), (StatusCode::CONFLICT, json!("link_down"), json!("no serving cell")), "{v}");
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm?force=true", Value::Null).await;
    assert_eq!((s, v["confirmed"].clone()), (StatusCode::OK, json!(true)), "{v}");
    assert_eq!(m.with(|st| st.mbn_activated()), ATT);

    // With the link up the keep goes through without force.
    let (s, _) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": TMO, "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    crate::revert::restart_wait_over_for_test(&t.app);
    tick(&t).await;
    report_link_up(&t).await;
    tick(&t).await;
    let (s, v) = post(&t, "/api/v1/cellular/revert/confirm", json!({})).await;
    assert_eq!((s, v["confirmed"].clone()), (StatusCode::OK, json!(true)), "{v}");
}

#[tokio::test]
async fn first_run_marker_decides_setup_required_and_survives_restarts() {
    let (t, sbx) = setup_sandboxed("setup-marker", None).await;
    let marker = sbx.root().join("etc/cellcore/setup.json");
    let status = || async { send(&t, Method::GET, "/api/v1/auth/status", Value::Null).await.1 };

    // fresh install: the first start writes "pending"
    assert!(in_env(&t, async { crate::handlers::settle_setup_marker_at_start() }).await);
    assert!(std::fs::read_to_string(&marker).unwrap().contains("pending"));
    assert_eq!(status().await["setupRequired"], true);
    let (_, v) = send(&t, Method::GET, "/api/v1/bootstrap", Value::Null).await;
    assert_eq!(v["setupRequired"], true, "{v}");
    // ...and stays pending however much state the daemon writes afterwards
    std::fs::write(sbx.root().join("etc/cellcore/settings.json"), "{}").unwrap();
    assert!(in_env(&t, async { crate::handlers::settle_setup_marker_at_start() }).await, "a restart does not finish the guide");

    // not offered to callers that are not logged in
    let fut = tower::ServiceExt::oneshot(t.router.clone(), request(&t, Method::GET, "/api/v1/auth/status", Body::empty(), None, false));
    let resp = in_env(&t, fut).await.unwrap();
    let body: Value = serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert!(body.get("setupRequired").is_none(), "{body}");

    let (s, v) = post(&t, "/api/v1/system/setup/complete", json!({ "skipped": true })).await;
    assert_eq!((s, v["setupRequired"].clone()), (StatusCode::OK, json!(false)), "{v}");
    assert!(std::fs::read_to_string(&marker).unwrap().contains("skipped"));
    assert_eq!(status().await["setupRequired"], false);
    assert!(!in_env(&t, async { crate::handlers::settle_setup_marker_at_start() }).await);

    // the guide can be shown again
    let (s, _) = send(&t, Method::DELETE, "/api/v1/system/setup/complete", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(status().await["setupRequired"], true);

    // an install that was in use before the guide existed never sees it
    std::fs::remove_file(&marker).unwrap();
    assert!(!in_env(&t, async { crate::handlers::settle_setup_marker_at_start() }).await);
    assert!(std::fs::read_to_string(&marker).unwrap().contains("existing-install"));
    assert_eq!(status().await["setupRequired"], false);
}

#[tokio::test]
async fn safe_mode_is_reported_and_exit_is_refused_when_not_in_it() {
    let (t, _sbx) = setup_sandboxed("safe-mode", None).await;
    let (s, v) = send(&t, Method::GET, "/api/v1/system/safe-mode", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((v["active"].clone(), v["threshold"].clone(), v["windowSecs"].clone()), (json!(false), json!(4), json!(600)), "{v}");
    let (s, _) = post(&t, "/api/v1/system/safe-mode/exit", Value::Null).await;
    assert_eq!(s, StatusCode::CONFLICT, "never signals the process outside safe mode");
    let (_, v) = send(&t, Method::GET, "/api/v1/bootstrap", Value::Null).await;
    assert_eq!(v["safeMode"]["active"], false, "{v}");
    assert_eq!(v["pendingRevert"], Value::Null, "{v}");
}

#[tokio::test]
async fn locks_set_with_cellctl_are_stored_like_the_consoles() {
    let (t, m, sbx) = setup_modem("cli-lock", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let ipc = |req| in_env(&t, crate::ipc::dispatch_ipc(t.app.clone(), req, true));
    let set = |rat: &str, persist| crate::ipc::IpcRequest::LockSet {
        rat: rat.into(),
        pci: 371,
        arfcn: if rat == "lte" { 66786 } else { 521_310 },
        scs: None,
        band: None,
        persist,
    };
    let r = ipc(set("lte", true)).await;
    assert!(r.ok, "{r:?}");
    let r = ipc(set("5g", false)).await;
    assert!(r.ok, "{r:?}");
    {
        let s = t.app.settings.read().await;
        assert_eq!((s.cell_lock_lte.as_str(), s.cell_lock_nr5g.as_str()), ("1,66786,371", "371,521310,30,41"));
        assert!(s.cell_lock_lte_persist && !s.cell_lock_nr5g_persist);
    }
    assert_eq!(m.with(|s| s.save_ctrl.clone()), Some("1,0".into()), "a 5G lock leaves the LTE flag alone");
    let r = ipc(crate::ipc::IpcRequest::LockClear { rat: Some("lte".into()) }).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(m.with(|s| s.lock4g.clone()), None);
    let saved = std::fs::read_to_string(sbx.root().join("etc/cellcore/settings.json")).unwrap();
    assert!(!saved.contains("66786") && saved.contains("521310"), "{saved}");
}

#[tokio::test]
async fn a_channel_lock_is_stored_and_a_read_does_not_lose_it() {
    let (t, m, _sbx) = setup_modem("arfcn-store", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let (s, v) = post(&t, "/api/v1/cellular/tuning", json!({ "nr5gEarfcnLock": ["521310:30"] })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(t.app.settings.read().await.cell_lock_nr_arfcn, ["521310:30"]);
    // Released (a schedule, the dead-man), then a page reads the modem: still remembered.
    m.with(|st| st.cfg.insert("nr5g_earfcn_lock".into(), "0".into()));
    let (s, _) = send(&t, Method::GET, "/api/v1/cellular/tuning?refresh=1", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(in_env(&t, crate::radio_tuning::cached_nr_arfcn_lock(&t.app)).await, ["521310:30"]);
    let (s, v) = post(&t, "/api/v1/cellular/tuning", json!({ "nr5gEarfcnLock": [] })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(t.app.settings.read().await.cell_lock_nr_arfcn.is_empty(), "removed by the owner: gone");
}

#[tokio::test]
async fn bands_and_mode_the_modem_does_not_answer_are_null() {
    let (t, m, _sbx) = setup_modem("null-bands", Radio::new("2:66", "41", "41", "NR5G", 0)).await;
    m.fail("\"nr5g_band\"", Fail::Cme(3), Some(1));
    let (s, v) = send(&t, Method::GET, "/api/v1/cellular/bands", Value::Null).await;
    assert_eq!((s, v["nr5gBands"].clone(), v["lteBands"].clone()), (StatusCode::OK, Value::Null, json!(["2", "66"])), "{v}");
    m.fail("\"mode_pref\"", Fail::Cme(3), Some(1));
    let (s, v) = send(&t, Method::GET, "/api/v1/cellular/mode", Value::Null).await;
    assert_eq!((s, v["modePref"].clone(), v["nr5gDisableMode"].clone()), (StatusCode::OK, Value::Null, json!(0)), "{v}");
    let (_, v) = send(&t, Method::GET, "/api/v1/cellular/mode", Value::Null).await;
    assert_eq!(v["modePref"], "NR5G", "asked again, not cached: {v}");
}

#[tokio::test]
async fn leaving_the_aim_page_does_not_stop_it_for_another_viewer() {
    let (t, _m, _sbx) = setup_modem("aim-viewers", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let align = |body| post(&t, "/api/v1/cellular/align", body);
    let (s, v) = align(json!({ "active": true, "keepAwake": true, "markAzimuthDeg": 90.0, "markScore": 70 })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = align(json!({ "active": true, "markAzimuthDeg": 180.0 })).await;
    let id = v["align"]["marks"][0]["id"].as_str().unwrap().to_string();
    assert_ne!(v["align"]["marks"][1]["id"], json!(id));
    let (_, v) = align(json!({ "active": true, "resetPeaks": true })).await;
    assert_eq!(v["align"]["marks"].as_array().unwrap().len(), 2, "a peak reset keeps the marks: {v}");
    let (_, v) = align(json!({ "active": true, "deleteMark": id })).await;
    assert_eq!(v["align"]["marks"].as_array().unwrap().len(), 1, "{v}");
    t.app.aim_viewers.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let (_, v) = align(json!({ "active": false, "keepAwake": false })).await;
    assert_eq!((v["align"]["active"].clone(), v["align"]["keepAwake"].clone()), (json!(true), json!(true)), "{v}");
    t.app.aim_viewers.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    let (_, v) = align(json!({ "active": false })).await;
    assert_eq!((v["align"]["active"].clone(), v["align"]["keepAwake"].clone()), (json!(false), json!(false)), "{v}");
}

#[tokio::test]
async fn a_lock_schedule_that_never_runs_is_refused() {
    let (t, _m, _sbx) = setup_modem("sched-equal", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let (s, v) = post(&t, "/api/v1/cellular/cell-lock", json!({ "scheduleEnabled": true, "startTime": "08:00", "endTime": "08:00" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[tokio::test]
async fn uploaded_packages_can_be_deleted_and_unsigned_updates_are_refused() {
    let (t, _m, sbx) = setup_modem("staged-delete", Radio::new("2:66", "41", "41", "AUTO", 0)).await;
    let cache = sbx.root().join("usrdata/cache");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("fw.zip"), b"PK\x03\x04").unwrap();
    let del = |name: &str| {
        let uri = format!("/api/v1/system/firmware-ab/staged?name={name}");
        let t = &t;
        async move { send(t, Method::DELETE, &uri, Value::Null).await }
    };
    for bad in ["..%2F..%2Fetc%2Fpasswd", "a%2Fb.zip", "notes.txt", ""] {
        let (s, _) = del(bad).await;
        assert!(s == StatusCode::BAD_REQUEST || s == StatusCode::NOT_FOUND, "{bad}: {s}");
    }
    assert!(cache.join("fw.zip").exists());
    assert_eq!(del("fw.zip").await.0, StatusCode::OK);
    assert!(!cache.join("fw.zip").exists());
    assert_eq!(del("fw.zip").await.0, StatusCode::NOT_FOUND);

    let (s, v) = send(&t, Method::POST, "/api/v1/system/ota/bundle", json!({ "not": "a bundle" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(!sbx.root().join("tmp/cellcore-uploaded-bundle.tar.gz").exists());
    let (s, v) = post(&t, "/api/v1/system/ota", json!({ "action": "upgradeBundle" })).await;
    assert_eq!((s, v["confirm"].clone()), (StatusCode::PRECONDITION_REQUIRED, json!("UPGRADE")), "{v}");
    let (s, v) = post(&t, "/api/v1/system/ota", json!({ "action": "upgradeBundle", "confirm": "UPGRADE" })).await;
    assert_eq!(s, StatusCode::CONFLICT, "nothing uploaded: {v}");
}

async fn send_raw(t: &T, method: Method, uri: &str, raw: &str) -> (StatusCode, Value) {
    let len = (!raw.is_empty()).then_some(raw.len());
    let fut = tower::ServiceExt::oneshot(
        t.router.clone(),
        request(t, method, uri, Body::from(raw.to_string()), len, true),
    );
    let resp = TEST_ENV.scope(t.env.clone(), fut).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn v7_02_trial_prewrite_storage_507_on_dir_sync_and_cell_lock_delete() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, sbx) = setup_modem("v702-prewrite-507", start.clone()).await;
    m.with(|st| {
        st.lock5g = Some("589,521310,30,41".into());
        st.lock4g = Some("1,66786,100".into());
        st.report_locks = true;
    });
    {
        let mut s = t.app.settings.write().await;
        s.cell_lock_lte = "1,66786,100".into();
        s.cell_lock_nr5g = "589,521310,30,41".into();
    }
    let cellcore_dir = sbx.root().join("etc/cellcore");
    // Post-rename directory sync failure on bands prewrite -> HTTP 507, zero AT writes.
    crate::state::inject_dir_sync_fault(&cellcore_dir, 1);
    let before_writes = m.writes().len();
    let (s, v) = post(&t, "/api/v1/cellular/bands", json!({ "lteBands": ["2"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"], "confirmSeconds": 90 })).await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE, "{v}");
    assert_eq!(v["code"], "rollback_storage", "{v}");
    assert_eq!(m.writes().len(), before_writes, "no radio write allowed on 507");

    // Same on cell-lock DELETE -> HTTP 507, zero AT unlock writes.
    crate::state::inject_dir_sync_fault(&cellcore_dir, 1);
    let (s, v) = send(&t, Method::DELETE, "/api/v1/cellular/cell-lock?rat=lte&confirmSeconds=90", Value::Null).await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE, "{v}");
    assert_eq!(m.writes().len(), before_writes, "no cell unlock allowed on 507");

    // Ensure no leftover pending record from refused prepare.
    assert!(!cellcore_dir.join("pending-revert.json").exists());
}

#[tokio::test]
async fn v7_02_trial_json_validation_and_review_token_409() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, _sbx) = setup_modem("v702-trial-json-tok", start).await;
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let tok1 = v["pendingRevert"]["reviewToken"].as_str().expect("reviewToken present").to_string();
    assert!(!tok1.trim().is_empty());

    // Countdown tick / status query does NOT change reviewToken.
    let (s, st_v) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(st_v["pendingRevert"]["reviewToken"], tok1);

    // Invalid JSON bodies return HTTP 400 without consuming the pending trial.
    for (uri, raw) in [
        ("/api/v1/cellular/revert/confirm", "[]"),
        ("/api/v1/cellular/revert/confirm", "null"),
        ("/api/v1/cellular/revert/confirm", r#"{"unknown":true}"#),
        ("/api/v1/cellular/revert/confirm", r#"{"force":true,"force":false}"#),
        ("/api/v1/cellular/revert/confirm", r#"{"reviewToken":"   "}"#),
        ("/api/v1/cellular/revert/confirm", "{bad"),
        ("/api/v1/cellular/revert/cancel", r#"{"force":true}"#),
        ("/api/v1/cellular/revert/cancel", "[]"),
    ] {
        let (sc, err_v) = send_raw(&t, Method::POST, uri, raw).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "{uri} {raw}: {err_v}");
        assert!(crate::revert::is_pending(&t.app), "trial must stay pending after 400 on {raw}");
    }

    // Wrong reviewToken returns HTTP 409 trial_changed without replaying modem writes.
    let writes_before = m.writes().len();
    let (sc, v409) = post(&t, "/api/v1/cellular/revert/confirm", json!({ "reviewToken": "stale-tok", "force": true })).await;
    assert_eq!((sc, v409["code"].clone()), (StatusCode::CONFLICT, json!("trial_changed")), "{v409}");
    let (sc, v409c) = post(&t, "/api/v1/cellular/revert/cancel", json!({ "reviewToken": "stale-tok" })).await;
    assert_eq!((sc, v409c["code"].clone()), (StatusCode::CONFLICT, json!("trial_changed")), "{v409c}");
    assert_eq!(m.writes().len(), writes_before, "409 must not replay modem commands");

    // Merging a second change updates reviewToken even when ID is unchanged.
    let (s, v2) = post(
        &t,
        "/api/v1/cellular/bands",
        json!({ "lteBands": ["66"], "nsaNr5gBands": ["41"], "nr5gBands": ["41"], "modePref": "LTE", "commitConfirm": true }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v2}");
    let tok2 = v2["pendingRevert"]["reviewToken"].as_str().unwrap().to_string();
    assert_ne!(tok2, tok1, "merge must bump reviewToken");

    // Old reviewToken is rejected; new reviewToken confirms cleanly.
    let (sc, _) = post(&t, "/api/v1/cellular/revert/confirm", json!({ "reviewToken": tok1, "force": true })).await;
    assert_eq!(sc, StatusCode::CONFLICT);
    let (sc, vk) = post(&t, "/api/v1/cellular/revert/confirm", json!({ "reviewToken": tok2, "force": true })).await;
    assert_eq!((sc, vk["confirmed"].clone()), (StatusCode::OK, json!(true)), "{vk}");
}

#[tokio::test]
async fn v7_02_confirm_unlink_507_cleanup_only_and_recovery_blocked() {
    let start = Radio::new("2:4:66", "41", "41:71", "AUTO", 0);
    let (t, m, sbx) = setup_modem("v702-cleanup-blocked", start).await;
    let (s, v) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id1 = v["pendingRevert"]["id"].clone();
    let pending_path = sbx.root().join("etc/cellcore/pending-revert.json");
    let backup_bytes = std::fs::read(&pending_path).unwrap();
    std::fs::remove_file(&pending_path).unwrap();
    // Replace file with directory so unlink via remove_file returns EISDIR/IsADirectory.
    std::fs::create_dir(&pending_path).unwrap();

    let (s, v507) = post(&t, "/api/v1/cellular/revert/confirm", json!({ "force": true })).await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE, "{v507}");
    assert_eq!(v507["code"], "rollback_storage", "{v507}");
    assert_eq!(v507["confirmed"], json!(false), "{v507}");
    assert_eq!(v507["pendingRevert"]["id"], id1);
    assert_eq!(v507["pendingRevert"]["cleanupOnly"], json!(true));

    // New trial must be refused while cleanupOnly=true.
    let (sc, _) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "AUTO", "commitConfirm": true })).await;
    assert_eq!(sc, StatusCode::CONFLICT);

    // Restore journal file and retry cancel without replaying modem writes.
    std::fs::remove_dir(&pending_path).unwrap();
    crate::state::atomic_write(&pending_path, &backup_bytes, 0o600).unwrap();
    let writes_before = m.writes().len();
    let (sc, vc) = post(&t, "/api/v1/cellular/revert/cancel", Value::Null).await;
    assert_eq!(sc, StatusCode::OK, "{vc}");
    assert_eq!(m.writes().len(), writes_before, "cleanupOnly cancel must NOT replay modem writes");
    assert!(!pending_path.exists());

    // Corrupt journal at startup sets recoveryBlocked=true without deleting the file.
    std::fs::write(&pending_path, b"{not valid json").unwrap();
    let loaded = tokio::task::spawn_blocking({
        let app = t.app.clone();
        let env = t.env.clone();
        move || crate::paths::TEST_ENV.sync_scope(env, || crate::revert::load_persisted(&app))
    })
    .await
    .unwrap();
    assert!(!loaded);
    assert!(pending_path.exists(), "corrupt journal must be preserved");
    let (sg, vg) = send(&t, Method::GET, "/api/v1/cellular/revert", Value::Null).await;
    assert_eq!(sg, StatusCode::OK);
    assert_eq!(vg["recoveryBlocked"], json!(true), "{vg}");
    let (sr, _) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "AUTO", "commitConfirm": true })).await;
    assert_eq!(sr, StatusCode::CONFLICT, "blocked while corrupt journal exists");
}

#[tokio::test]
async fn v7_02_mbn_arm_storage_507_aborts_restart_and_initiates_repair() {
    let (t, m, sbx) = setup_modem("v702-mbn-arm-507", Radio::new("2:4:66", "41", "41:71", "AUTO", 0)).await;
    m.with(|st| {
        st.mbns = vec![
            ("Commercial-TMO".into(), true, true),
            ("Commercial-ATT".into(), false, false),
        ];
        st.mbn_autosel = true;
    });
    // prepare() does call #1 (succeeds); arm() does call #2 (fails dir sync -> HTTP 507, NO restart, repair runs).
    crate::state::inject_dir_sync_fault(&sbx.root().join("etc/cellcore"), 2);
    let (s, v) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": "Commercial-ATT", "confirmSeconds": 90 })).await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE, "{v}");
    assert_eq!(v["code"], "rollback_storage", "{v}");
    assert_eq!(v["restarting"], json!(false), "{v}");
    assert!(
        !m.writes().iter().any(|w| w == crate::fakeat::RESTART_CMD),
        "must NOT restart modem when post-write MBN arm fails: {:?}",
        m.writes()
    );
}

#[tokio::test]
async fn v7_02_post_mbn_and_revert_respect_coordinator_fencing() {
    let (t, m, _sbx) = setup_modem("v702-mbn-revert-coord", Radio::new("2:4:66", "41", "41:71", "AUTO", 0)).await;
    m.with(|st| {
        st.mbns = vec![
            ("Commercial-TMO".into(), true, true),
            ("Commercial-ATT".into(), false, false),
        ];
        st.mbn_autosel = true;
    });

    // 1. Non-trial post_mbn refuses with 409 when RestoreFirst / coordinator is held (0 AT writes).
    let before = m.writes().len();
    t.app.coordinator.set_restore_pending(true);
    let (sc, _) = post(&t, "/api/v1/cellular/mbn", json!({ "action": "select", "profileName": "Commercial-ATT" })).await;
    assert_eq!(sc, StatusCode::CONFLICT);
    assert_eq!(m.writes().len(), before);
    t.app.coordinator.set_restore_pending(false);

    // 2. While revert_now_checked runs, Action::Restore + RestoreFirst fences competing writers cleanly.
    let (s, _) = post(&t, "/api/v1/cellular/mode", json!({ "modePref": "LTE", "commitConfirm": true })).await;
    assert_eq!(s, StatusCode::OK);
    m.fail("mode_pref", Fail::Delay(80), None);
    let cancel_fut = post(&t, "/api/v1/cellular/revert/cancel", Value::Null);
    let check_fut = async {
        for _ in 0..20 {
            if t.app.coordinator.restore_pending() {
                assert!(matches!(
                    t.app
                        .coordinator
                        .try_acquire(crate::safety::Action::Route10, false, Duration::from_secs(1)),
                    Err(crate::safety::Refusal::RestoreFirst)
                ));
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let ((sc, _), _) = tokio::join!(cancel_fut, check_fut);
    assert_eq!(sc, StatusCode::OK);
    assert!(!t.app.coordinator.restore_pending());
    assert!(t.app.coordinator.active_owner().is_none());
}
