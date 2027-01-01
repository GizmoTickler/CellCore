//! HTTP endpoints for the observability features. All of them sit behind
//! the normal session + CSRF middleware (merged into the protected router in
//! `http.rs`).

use std::collections::BTreeMap;

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use cellcore_model::{Family, Generation, Verdict};
use serde::Deserialize;

use super::{
    config::{self, Header, WebhookFormat},
    events::EventKind,
    failover, lock, metrics, notify, obs, save_config_async, usage_cycle,
};
use crate::{
    admin::{bad, ok, server},
    dataplane::ul_shaper::{
        ROUTER_MAX_TTL_MS, ROUTER_REFRESH_INTERVAL_MS, RouterFamilyView, RouterObservationInput,
        RouterShapingOwner, RouterSnapshot, record_router_observation, router_snapshot,
        sync_router_reporter_token,
    },
    http::{AuthCtx, HttpCtx},
    tokens::TokenKind,
};

/// `GET /api/v1/metrics` (Prometheus text).
///
/// Merged into the protected router: a browser session, or a `read` or `rw`
/// API token (see `tokens::token_may_access`). The renderer itself is
/// `metrics::render_state` and is shared with the IPC `metrics` op.
pub fn metrics_routes() -> Router<HttpCtx> {
    Router::new().route("/api/v1/metrics", get(get_metrics))
}

pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/assurance", get(crate::assurance::paths))
        .route("/api/v1/assurance/incidents", get(crate::assurance::incidents))
        .route("/api/v1/assurance/router", get(get_assurance_router))
        .route("/api/v1/assurance/observations", post(post_assurance_observations))
        .route("/api/v1/events", get(get_events))
        .route("/api/v1/failover", get(get_failover))
        .route("/api/v1/failover/config", post(post_failover_config))
        .route("/api/v1/failover/role", post(post_failover_role))
        .route("/api/v1/failover/recovery", post(post_failover_recovery))
        .route("/api/v1/network/data-usage/cycle", get(get_cycle))
        .route("/api/v1/network/data-usage/alerts", post(post_usage_alerts))
        .route("/api/v1/notify", get(get_notify).post(post_notify))
        .route("/api/v1/notify/test", post(post_notify_test))
}

fn verdict_label(v: Verdict) -> &'static str {
    match v {
        Verdict::Disconnected => "disconnected",
        Verdict::Unverified => "unverified",
        Verdict::Verified => "verified",
        Verdict::Failed => "failed",
        Verdict::Stale => "stale",
        Verdict::Unsupported => "unsupported",
    }
}

fn router_family_json(v: &RouterFamilyView) -> serde_json::Value {
    serde_json::json!({
        "generation": {
            "boot": v.generation.boot_epoch,
            "sim": v.generation.sim,
            "bearer": v.generation.bearer,
            "mode": v.generation.mode,
        },
        "lastSequence": v.last_sequence,
        "verdict": verdict_label(v.verdict),
        "ageMs": v.age_ms,
        "ttlMs": v.ttl_ms,
        "expiresInMs": v.expires_in_ms,
        "owner": v.owner.as_str(),
        "reasonCodes": [v.unverified_reason],
    })
}

fn router_snapshot_json(snap: &RouterSnapshot, epoch: &str) -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": 1,
        "epoch": epoch,
        "refreshIntervalMs": ROUTER_REFRESH_INTERVAL_MS,
        "maxTtlMs": ROUTER_MAX_TTL_MS,
        "native": snap.native,
        "shapingOwner": snap.shaping_owner.as_str(),
        "routerOwnershipProven": snap.router_ownership_proven,
        "reporterBound": snap.reporter_bound,
        "families": {
            "v4": router_family_json(&snap.v4),
            "v6": router_family_json(&snap.v6),
        },
    })
}

async fn get_assurance_router(State(ctx): State<HttpCtx>) -> Response {
    let Some(epoch) = crate::assurance::current_epoch() else {
        return server("Assurance epoch unavailable");
    };
    sync_router_reporter_token(|id| ctx.app.tokens.is_active(id));
    let snap = router_snapshot();
    ok(router_snapshot_json(&snap, epoch))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RouterGenerationReq {
    boot: u64,
    sim: u64,
    bearer: u64,
    mode: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RouterObservationReq {
    epoch: String,
    generation: RouterGenerationReq,
    sequence: u64,
    family: String,
    vantage: String,
    path: String,
    age_ms: u64,
    ttl_ms: u64,
    owner: String,
    passed: bool,
}

async fn post_assurance_observations(
    State(ctx): State<HttpCtx>,
    Extension(auth): Extension<AuthCtx>,
    body: Bytes,
) -> Response {
    let Some(tok) = auth.token.as_ref().filter(|t| t.kind == TokenKind::Reporter) else {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "status": "error",
                "error": "Downstream assurance observations require a paired reporter token",
            })),
        )
            .into_response();
    };
    let Some(epoch) = crate::assurance::current_epoch() else {
        return server("Assurance epoch unavailable");
    };
    let req: RouterObservationReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad(format!("Invalid observation payload: {e}")),
    };
    let family = match req.family.as_str() {
        "v4" => Family::V4,
        "v6" => Family::V6,
        _ => return bad("Observation family must be \"v4\" or \"v6\""),
    };
    let Some(owner) = RouterShapingOwner::parse(&req.owner) else {
        return bad("Observation owner must be \"router\", \"none\", or \"unknown\"");
    };

    sync_router_reporter_token(|id| ctx.app.tokens.is_active(id));
    let uptime_secs = ctx.app.device_uptime.read().await.uptime_seconds;
    let uptime_ms = if uptime_secs > 0 {
        Some(uptime_secs.saturating_mul(1_000))
    } else {
        Some(crate::ipc::read_proc_uptime_secs().saturating_mul(1_000))
    };

    let input = RouterObservationInput {
        reporter_id: tok.id.clone(),
        epoch_matches: req.epoch == epoch,
        generation: Generation {
            boot_epoch: req.generation.boot,
            sim: req.generation.sim,
            bearer: req.generation.bearer,
            mode: req.generation.mode,
        },
        sequence: req.sequence,
        family,
        vantage_is_downstream: req.vantage == "downstream",
        path_is_cellular: req.path == "cellular",
        age_ms: req.age_ms,
        ttl_ms: req.ttl_ms,
        owner,
        passed: req.passed,
        uptime_ms,
    };

    if let Err(reject) = record_router_observation(&input) {
        let status = if reject.is_conflict() {
            StatusCode::CONFLICT
        } else {
            StatusCode::BAD_REQUEST
        };
        return (
            status,
            Json(serde_json::json!({
                "status": "error",
                "code": reject.code(),
                "error": reject.message(),
            })),
        )
            .into_response();
    }

    let snap = router_snapshot();
    ok(serde_json::json!({
        "status": "ok",
        "epoch": epoch,
        "family": req.family,
        "sequence": req.sequence,
        "router": router_snapshot_json(&snap, epoch),
    }))
}

async fn get_metrics(State(ctx): State<HttpCtx>) -> Response {
    let text = metrics::render_state(&ctx.app).await;
    ([(header::CONTENT_TYPE, metrics::CONTENT_TYPE)], text).into_response()
}

#[derive(Deserialize, Default)]
pub struct EventsQuery {
    since: Option<u64>,
    #[serde(rename = "type")]
    kind: Option<String>,
    limit: Option<usize>,
}

/// Parse a comma-separated type filter; unknown names are an error so a
/// typo does not silently return everything.
pub fn parse_kinds(raw: Option<&str>) -> Result<Vec<EventKind>, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    raw.split(',')
        .map(|s| EventKind::parse(s.trim()).ok_or_else(|| format!("Unknown event type {:?}", s.trim())))
        .collect()
}

async fn get_events(Query(q): Query<EventsQuery>) -> Response {
    let kinds = match parse_kinds(q.kind.as_deref()) {
        Ok(k) => k,
        Err(e) => return bad(e),
    };
    let limit = q.limit.unwrap_or(100).clamp(1, super::events::RING_CAP);
    let (events, counts, stored) = {
        let st = lock(&obs().events);
        (st.query(q.since, &kinds, limit), st.counts.clone(), st.len())
    };
    let counts: BTreeMap<&str, u64> = EventKind::ALL.iter().map(|k| (k.as_str(), counts.get(k).copied().unwrap_or(0))).collect();
    ok(serde_json::json!({
        "events": events,
        "stored": stored,
        "countsSinceStart": counts,
        "types": EventKind::ALL.iter().map(|k| k.as_str()).collect::<Vec<_>>(),
    }))
}

async fn get_failover() -> Response {
    ok(failover::status_json())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailoverRoleReq {
    role: String,
}

async fn post_failover_role(Json(b): Json<FailoverRoleReq>) -> Response {
    let role = match b.role.trim().to_ascii_lowercase().as_str() {
        "active" => Some(failover::Role::Active),
        "standby" => Some(failover::Role::Standby),
        "clear" | "none" | "" => None,
        other => {
            return bad(format!(
                "Invalid role {other:?} (expected active, standby, or clear)"
            ));
        }
    };
    let output = match role {
        Some(r) => failover::set_hint(r),
        None => failover::clear_hint(),
    };
    if role == Some(failover::Role::Active) {
        // Trigger an immediate dataplane liveness check on failover activation so a
        // silent/dead standby session is caught in seconds instead of 125 s.
        crate::dataplane::trigger_immediate_liveness_probe();
    }
    ok(serde_json::json!({
        "status": "ok",
        "result": output.trim(),
        "failover": failover::status_json(),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailoverRecoveryReq {
    action: String,
}

async fn post_failover_recovery(
    State(ctx): State<HttpCtx>,
    Json(b): Json<FailoverRecoveryReq>,
) -> Response {
    let action = b.action.trim().to_ascii_lowercase();
    match crate::ipc::run_external_recovery(&ctx.app, &action).await {
        Ok(output) => ok(serde_json::json!({
            "status": "ok",
            "action": action,
            "output": output.trim(),
        })),
        Err(e) if e.starts_with("Invalid recovery action") => bad(e),
        Err(e) => server(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailoverCfgReq {
    throughput_detect: Option<bool>,
    baseline_bps: Option<u64>,
    sustain_secs: Option<u64>,
    release_secs: Option<u64>,
    hint_ttl_secs: Option<u64>,
    activity_pps: Option<u64>,
    activity_min_bps: Option<u64>,
}

fn in_range(v: Option<u64>, lo: u64, hi: u64, what: &str) -> Result<Option<u64>, String> {
    match v {
        Some(x) if !(lo..=hi).contains(&x) => Err(format!("{what} must be between {lo} and {hi}")),
        other => Ok(other),
    }
}

fn check_standby_floor(bytes: u64) -> Result<(), String> {
    if bytes != 0 && !(1024 * 1024..=1024u64.pow(4)).contains(&bytes) {
        return Err("standbyFloorBytes must be 0 (off) or between 1 MiB and 1 TiB".into());
    }
    Ok(())
}

/// The settings a backup leads to. Without an address in it, a receiver stays as it is here:
/// addresses are only exported together with the other secrets.
pub fn restored_config(cur: &config::ObsConfig, wanted: &config::ObsConfig) -> Result<config::ObsConfig, String> {
    let f = &wanted.failover;
    for (v, lo, hi, what) in [
        (f.baseline_bps, 64_000, 10_000_000_000, "baselineBps"),
        (f.sustain_secs, 10, 3600, "sustainSecs"),
        (f.release_secs, 30, 86_400, "releaseSecs"),
        (f.hint_ttl_secs, 60, 3600, "hintTtlSecs"),
        (f.activity_pps, 0, 1_000_000, "activityPps"),
        (f.activity_min_bps, 0, 10_000_000_000, "activityMinBps"),
    ] {
        in_range(Some(v), lo, hi, what)?;
    }
    check_standby_floor(wanted.usage.standby_floor_bytes)?;
    let mut notify = serde_json::to_value(&wanted.notify).map_err(|e| e.to_string())?;
    if let Some(o) = notify.as_object_mut() {
        for (sink, url) in [("webhook", &wanted.notify.webhook.url), ("ntfy", &wanted.notify.ntfy.url)] {
            if url.is_empty() {
                o.remove(sink);
            }
        }
    }
    let req: NotifyReq = serde_json::from_value(notify).map_err(|e| e.to_string())?;
    Ok(config::ObsConfig {
        failover: wanted.failover.clone(),
        usage: wanted.usage.clone(),
        notify: apply_notify(&cur.notify, req)?,
    })
}

/// What a backup holds of the current settings.
pub fn exported_config(with_secrets: bool) -> config::ObsConfig {
    let mut c = lock(&obs().config).clone();
    if !with_secrets {
        c.notify.webhook = config::WebhookSink::default();
        c.notify.ntfy = config::NtfySink::default();
    }
    c
}

pub async fn restore_from_backup(wanted: &config::ObsConfig) -> Result<(), String> {
    let sms_started = {
        let mut c = lock(&obs().config);
        let next = restored_config(&c, wanted)?;
        let started = next.notify.sms_forward.enabled && !c.notify.sms_forward.enabled;
        *c = next;
        started
    };
    if sms_started {
        notify::sms_forward_enabled_changed(true);
    }
    save_config_async().await
}

async fn post_failover_config(Json(b): Json<FailoverCfgReq>) -> Response {
    let checked = (|| -> Result<_, String> {
        Ok((
            in_range(b.baseline_bps, 64_000, 10_000_000_000, "baselineBps")?,
            in_range(b.sustain_secs, 10, 3600, "sustainSecs")?,
            in_range(b.release_secs, 30, 86_400, "releaseSecs")?,
            in_range(b.hint_ttl_secs, 60, 3600, "hintTtlSecs")?,
            in_range(b.activity_pps, 0, 1_000_000, "activityPps")?,
            in_range(b.activity_min_bps, 0, 10_000_000_000, "activityMinBps")?,
        ))
    })();
    let (base, sustain, release, ttl, pps, min_bps) = match checked {
        Ok(v) => v,
        Err(e) => return bad(e),
    };
    {
        let mut c = lock(&obs().config);
        let f = &mut c.failover;
        if let Some(v) = b.throughput_detect {
            f.throughput_detect = v;
        }
        if let Some(v) = base {
            f.baseline_bps = v;
        }
        if let Some(v) = sustain {
            f.sustain_secs = v;
        }
        if let Some(v) = release {
            f.release_secs = v;
        }
        if let Some(v) = ttl {
            f.hint_ttl_secs = v;
        }
        if let Some(v) = pps {
            f.activity_pps = v;
        }
        if let Some(v) = min_bps {
            f.activity_min_bps = v;
        }
    }
    if let Err(e) = save_config_async().await {
        return server(e);
    }
    ok(failover::status_json())
}

async fn get_cycle(State(ctx): State<HttpCtx>) -> Response {
    let u = ctx.app.data_usage.read().await.clone();
    ok(usage_cycle::cycle_report(&u))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageAlertsReq {
    thresholds_enabled: Option<bool>,
    standby_floor_bytes: Option<u64>,
}

async fn post_usage_alerts(State(ctx): State<HttpCtx>, Json(b): Json<UsageAlertsReq>) -> Response {
    if let Some(Err(e)) = b.standby_floor_bytes.map(check_standby_floor) {
        return bad(e);
    }
    {
        let mut c = lock(&obs().config);
        if let Some(v) = b.thresholds_enabled {
            c.usage.thresholds_enabled = v;
        }
        if let Some(v) = b.standby_floor_bytes {
            c.usage.standby_floor_bytes = v;
        }
    }
    if let Err(e) = save_config_async().await {
        return server(e);
    }
    get_cycle(State(ctx)).await
}

async fn get_notify() -> Response {
    let mut view = lock(&obs().config).public_view();
    let email = notify::read_email_summary();
    if let Some(em) = view["notify"]["email"].as_object_mut() {
        em.insert("recipient".into(), serde_json::json!(email.recipient));
        em.insert("smtpHost".into(), serde_json::json!(email.smtp_host));
        em.insert("smtpPort".into(), serde_json::json!(email.smtp_port));
        em.insert("smtpSender".into(), serde_json::json!(email.smtp_sender));
        em.insert("smtpUser".into(), serde_json::json!(email.smtp_user));
        em.insert("smtpConfigured".into(), serde_json::json!(email.smtp_configured));
        em.insert("programInstalled".into(), serde_json::json!(notify::mail_program_installed()));
    }
    ok(serde_json::json!({
        "config": view["notify"],
        "status": notify::status_json(),
        "types": EventKind::ALL.iter().map(|k| serde_json::json!({
            "type": k.as_str(),
            "default": k.notify_default(),
        })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct QuietReq {
    enabled: Option<bool>,
    start: Option<String>,
    end: Option<String>,
    allow_critical: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderReq {
    name: String,
    /// Absent = keep the stored value for this header name (write-only).
    value: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct WebhookReq {
    enabled: Option<bool>,
    url: Option<String>,
    format: Option<WebhookFormat>,
    headers: Option<Vec<HeaderReq>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct NtfyReq {
    enabled: Option<bool>,
    url: Option<String>,
    /// Absent = keep, "" = clear, value = set (never echoed back).
    token: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SmsReq {
    enabled: Option<bool>,
    interval_secs: Option<u64>,
}

#[derive(Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct EmailReq {
    enabled: Option<bool>,
    recipient: Option<String>,
    smtp_host: Option<String>,
    smtp_port: Option<u16>,
    smtp_sender: Option<String>,
    /// Absent = keep, "" = the sender's address.
    smtp_user: Option<String>,
    smtp_password: Option<String>,
    /// Forget the mail account and its password.
    remove_account: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct NotifyReq {
    enabled: Option<bool>,
    kinds: Option<BTreeMap<String, bool>>,
    dedupe_secs: Option<u64>,
    rate_per_hour: Option<u32>,
    quiet: Option<QuietReq>,
    email: Option<EmailReq>,
    webhook: Option<WebhookReq>,
    ntfy: Option<NtfyReq>,
    sms_forward: Option<SmsReq>,
}

/// Validated pending file writes for inline SMTP/recipient settings.
#[derive(Debug, Default)]
pub struct PendingEmailFiles {
    pub recipient: Option<String>,
    pub msmtprc: Option<String>,
}

pub fn prepare_email_files(e: &EmailReq) -> Result<PendingEmailFiles, String> {
    let mut out = PendingEmailFiles::default();
    if let Some(raw_recip) = e.recipient.as_deref() {
        let trimmed = raw_recip.trim();
        if !trimmed.is_empty() && !crate::handlers::is_plain_email(trimmed) {
            return Err("Invalid email recipient address".into());
        }
        out.recipient = Some(trimmed.to_string());
    }
    let cur = notify::read_email_summary();
    let wants_smtp_write = e.smtp_sender.as_deref().is_some_and(|s| !s.trim().is_empty())
        || e.smtp_password.as_deref().is_some_and(|s| !s.is_empty())
        || (cur.smtp_configured && (e.smtp_host.as_deref().is_some_and(|s| !s.trim().is_empty()) || e.smtp_port.is_some() || e.smtp_user.is_some()));
    if wants_smtp_write {
        let host = e
            .smtp_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cur.smtp_host);
        let port = e.smtp_port.unwrap_or(cur.smtp_port);
        let sender = e
            .smtp_sender
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cur.smtp_sender);
        let password = match e.smtp_password.as_deref() {
            Some(p) if !p.is_empty() => p.to_string(),
            // The stored password belongs to the server it was entered for.
            _ if cur.smtp_configured && (!host.eq_ignore_ascii_case(&cur.smtp_host) || port != cur.smtp_port) => {
                return Err("The SMTP server changed: enter the SMTP password again (the stored one is not sent to another server)".into());
            }
            _ => notify::read_msmtprc_password()
                .ok_or_else(|| "SMTP password is required when configuring SMTP for the first time".to_string())?,
        };
        out.msmtprc = Some(notify::build_msmtprc_custom(host, port, sender, e.smtp_user.as_deref().unwrap_or(&cur.smtp_user), &password)?);
    }
    Ok(out)
}

/// Apply a notify update to a copy of the config; nothing is stored unless
/// the whole request validates.
pub fn apply_notify(cur: &config::NotifyConfig, b: NotifyReq) -> Result<config::NotifyConfig, String> {
    let mut n = cur.clone();
    if let Some(v) = b.enabled {
        n.enabled = v;
    }
    if let Some(k) = b.kinds {
        for (name, on) in k {
            EventKind::parse(&name).ok_or_else(|| format!("Unknown event type {name:?}"))?;
            n.kinds.insert(name, on);
        }
    }
    if let Some(v) = b.dedupe_secs {
        if v > 86_400 {
            return Err("dedupeSecs must be at most 86400".into());
        }
        n.dedupe_secs = v;
    }
    if let Some(v) = b.rate_per_hour {
        if !(1..=120).contains(&v) {
            return Err("ratePerHour must be between 1 and 120".into());
        }
        n.rate_per_hour = v;
    }
    if let Some(q) = b.quiet {
        if let Some(v) = q.enabled {
            n.quiet.enabled = v;
        }
        if let Some(s) = q.start {
            n.quiet.start = config::validate_hhmm(&s)?;
        }
        if let Some(s) = q.end {
            n.quiet.end = config::validate_hhmm(&s)?;
        }
        if let Some(v) = q.allow_critical {
            n.quiet.allow_critical = v;
        }
    }
    if let Some(e) = b.email
        && let Some(v) = e.enabled
    {
        n.email.enabled = v;
    }
    if let Some(w) = b.webhook {
        if let Some(v) = w.enabled {
            n.webhook.enabled = v;
        }
        if let Some(u) = w.url {
            n.webhook.url = if u.trim().is_empty() { String::new() } else { config::validate_url(&u)? };
        }
        if let Some(f) = w.format {
            n.webhook.format = f;
        }
        // Stored header values belong to the server they were entered for.
        let moved = config::origin_changed(&cur.webhook.url, &n.webhook.url);
        if moved && n.webhook.url.is_empty() {
            n.webhook.headers.clear();
        } else if moved
            && let Some(h) = match &w.headers {
                None => cur.webhook.headers.first().map(|h| h.name.as_str()),
                Some(hs) => hs.iter().find(|h| h.value.is_none()).map(|h| h.name.as_str()),
            }
        {
            return Err(format!(
                "The webhook server changed: enter the value of header {h} again (stored values are not sent to another server)"
            ));
        }
        if let Some(hs) = w.headers.filter(|_| !(moved && n.webhook.url.is_empty())) {
            if hs.len() > config::MAX_HEADERS {
                return Err(format!("At most {} headers", config::MAX_HEADERS));
            }
            let mut out: Vec<Header> = Vec::with_capacity(hs.len());
            for h in hs {
                let name = config::validate_header_name(&h.name)?;
                if out.iter().any(|o| o.name.eq_ignore_ascii_case(&name)) {
                    return Err(format!("Header {name} is listed twice"));
                }
                let value = match h.value {
                    Some(v) => config::validate_header_value(&v)?,
                    None => cur
                        .webhook
                        .headers
                        .iter()
                        .find(|o| o.name.eq_ignore_ascii_case(&name))
                        .map(|o| o.value.clone())
                        .ok_or_else(|| format!("Header {name} needs a value"))?,
                };
                out.push(Header { name, value });
            }
            n.webhook.headers = out;
        }
        if n.webhook.enabled && n.webhook.url.is_empty() {
            return Err("Set a webhook URL before enabling it".into());
        }
    }
    if let Some(t) = b.ntfy {
        if let Some(v) = t.enabled {
            n.ntfy.enabled = v;
        }
        if let Some(u) = t.url {
            n.ntfy.url = if u.trim().is_empty() {
                String::new()
            } else {
                let u = config::validate_url(&u)?;
                notify::ntfy_target(&u)?;
                u
            };
        }
        // The stored token belongs to the server it was entered for.
        if config::origin_changed(&cur.ntfy.url, &n.ntfy.url) && t.token.is_none() && !n.ntfy.token.is_empty() {
            if !n.ntfy.url.is_empty() {
                return Err("The ntfy server changed: enter the access token again, or clear it (the stored one is not sent to another server)".into());
            }
            n.ntfy.token.clear();
        }
        if let Some(tok) = t.token {
            n.ntfy.token = if tok.trim().is_empty() { String::new() } else { config::validate_token(&tok)? };
        }
        if n.ntfy.enabled && n.ntfy.url.is_empty() {
            return Err("Set an ntfy topic URL before enabling it".into());
        }
    }
    if let Some(s) = b.sms_forward {
        if let Some(v) = s.enabled {
            n.sms_forward.enabled = v;
        }
        if let Some(i) = s.interval_secs {
            if !(notify::SMS_MIN_INTERVAL_SECS..=86_400).contains(&i) {
                return Err(format!("SMS poll interval must be between {} and 86400 seconds", notify::SMS_MIN_INTERVAL_SECS));
            }
            n.sms_forward.interval_secs = i;
        }
    }
    Ok(n)
}

async fn post_notify(Json(mut b): Json<NotifyReq>) -> Response {
    if let Some(e) = b.email.as_mut().filter(|e| e.remove_account) {
        let p = crate::paths::p(notify::MSMTPRC);
        if let Err(err) = std::fs::remove_file(&p)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return server(format!("The mail account was not removed: {err}"));
        }
        *e = EmailReq { enabled: Some(false), recipient: e.recipient.take(), ..Default::default() };
    }
    let email_files = match b.email.as_ref() {
        Some(e) => match prepare_email_files(e) {
            Ok(f) => f,
            Err(err) => return bad(err),
        },
        None => PendingEmailFiles::default(),
    };
    let cur = lock(&obs().config).notify.clone();
    let next = match apply_notify(&cur, b) {
        Ok(n) => n,
        Err(e) => return bad(e),
    };
    if let Some(cfg_txt) = email_files.msmtprc
        && let Err(e) = crate::state::atomic_write(std::path::Path::new(notify::MSMTPRC), cfg_txt.as_bytes(), 0o600)
    {
        return server(e);
    }
    if let Some(recip) = email_files.recipient {
        if recip.is_empty() {
            let p = crate::paths::p(notify::RECIPIENT_FILE);
            if let Err(e) = std::fs::remove_file(&p)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return server(format!("Failed to clear recipient: {e}"));
            }
        } else if let Err(e) = crate::state::atomic_write(
            std::path::Path::new(notify::RECIPIENT_FILE),
            format!("{recip}\n").as_bytes(),
            0o600,
        ) {
            return server(e);
        }
    }
    if next.sms_forward.enabled && !cur.sms_forward.enabled {
        notify::sms_forward_enabled_changed(true);
    }
    lock(&obs().config).notify = next;
    if let Err(e) = save_config_async().await {
        return server(e);
    }
    get_notify().await
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct TestReq {
    sink: Option<String>,
}

async fn post_notify_test(Json(b): Json<TestReq>) -> Response {
    let only = match b.sink.as_deref() {
        None | Some("") | Some("all") => None,
        Some(s) if notify::SINKS.contains(&s) => Some(s),
        Some(s) => return bad(format!("Unknown sink {s:?}")),
    };
    let res = notify::send_test(only).await;
    let empty = res["results"].as_array().is_none_or(|a| a.is_empty());
    if empty {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "status": "error", "error": "No notification channel is enabled" })),
        )
            .into_response();
    }
    ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(v: serde_json::Value) -> NotifyReq {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn kinds_filter() {
        assert_eq!(parse_kinds(None).unwrap(), vec![]);
        assert_eq!(parse_kinds(Some("handover, ca_change")).unwrap(), vec![EventKind::Handover, EventKind::CaChange]);
        assert!(parse_kinds(Some("handover,bogus")).is_err());
    }

    #[test]
    fn secrets_are_write_only_and_kept_when_omitted() {
        let mut cur = config::NotifyConfig::default();
        cur.webhook.url = "https://H.example:443/old".into();
        cur.ntfy.url = "https://ntfy.sh/old".into();
        cur.webhook.headers.push(Header { name: "Authorization".into(), value: "Bearer s3cret".into() });
        cur.ntfy.token = "tok".into();
        // headers re-sent without values keep theirs; token absent keeps it
        let n = apply_notify(
            &cur,
            req(serde_json::json!({
                "webhook": { "url": "https://h.example/x", "headers": [{ "name": "authorization" }, { "name": "X-Extra", "value": "1" }] },
                "ntfy": { "url": "https://ntfy.sh/t" }
            })),
        )
        .unwrap();
        assert_eq!(n.webhook.headers[0].value, "Bearer s3cret");
        assert_eq!(n.webhook.headers[1].value, "1");
        assert_eq!(n.ntfy.token, "tok");
        // empty string clears
        let n2 = apply_notify(&n, req(serde_json::json!({ "ntfy": { "token": "" } }))).unwrap();
        assert!(n2.ntfy.token.is_empty());
        // a new header without a value is refused
        assert!(apply_notify(&cur, req(serde_json::json!({ "webhook": { "headers": [{ "name": "X-New" }] } }))).is_err());
    }

    #[test]
    fn stored_secrets_never_follow_a_changed_destination() {
        let mut cur = config::NotifyConfig::default();
        cur.webhook.url = "https://h.example/x".into();
        cur.webhook.headers.push(Header { name: "Authorization".into(), value: "Bearer s3cret".into() });
        cur.ntfy.url = "https://ntfy.sh/t".into();
        cur.ntfy.token = "tok".into();
        for url in ["https://evil.example/x", "http://h.example/x", "https://h.example:8443/x", "https://h.example.evil.example/x"] {
            for headers in [None, Some(serde_json::json!([{ "name": "Authorization" }]))] {
                let mut w = serde_json::json!({ "url": url });
                if let Some(h) = headers {
                    w["headers"] = h;
                }
                let e = apply_notify(&cur, req(serde_json::json!({ "webhook": w }))).unwrap_err();
                assert!(e.contains("webhook server changed") && !e.contains("s3cret"), "{url}: {e}");
            }
        }
        for url in ["https://evil.example/t", "https://ntfy.sh:8443/t"] {
            let e = apply_notify(&cur, req(serde_json::json!({ "ntfy": { "url": url } }))).unwrap_err();
            assert!(e.contains("ntfy server changed"), "{url}: {e}");
        }
        // Sent again, or dropped, with the new server: fine.
        let n = apply_notify(
            &cur,
            req(serde_json::json!({
                "webhook": { "url": "https://new.example/x", "headers": [{ "name": "Authorization", "value": "Bearer new" }] },
                "ntfy": { "url": "https://ntfy.example/t", "token": "" }
            })),
        )
        .unwrap();
        assert_eq!(n.webhook.headers[0].value, "Bearer new");
        assert!(n.ntfy.token.is_empty());
        assert!(apply_notify(&cur, req(serde_json::json!({ "webhook": { "url": "https://new.example/x", "headers": [] } }))).is_ok());
        // Clearing the URL first is no way around it: the secrets go with it,
        // and a config left without a URL by an older build is held back too.
        let cleared = apply_notify(
            &cur,
            req(serde_json::json!({ "webhook": { "url": "", "headers": [{ "name": "Authorization" }] }, "ntfy": { "url": "" } })),
        )
        .unwrap();
        assert!(cleared.webhook.headers.is_empty() && cleared.ntfy.token.is_empty());
        cur.webhook.url.clear();
        cur.ntfy.url.clear();
        assert!(apply_notify(&cur, req(serde_json::json!({ "webhook": { "url": "https://evil.example/x" } }))).is_err());
        assert!(apply_notify(&cur, req(serde_json::json!({ "ntfy": { "url": "https://evil.example/t" } }))).is_err());
    }

    #[test]
    fn invalid_input_is_refused_atomically() {
        let cur = config::NotifyConfig::default();
        for bad in [
            serde_json::json!({ "webhook": { "url": "file:///etc/passwd" } }),
            serde_json::json!({ "webhook": { "url": "https://h/x", "headers": [{ "name": "Host", "value": "x" }] } }),
            serde_json::json!({ "webhook": { "url": "https://h/x", "headers": [{ "name": "X", "value": "a\r\nB: c" }] } }),
            serde_json::json!({ "webhook": { "enabled": true } }),
            serde_json::json!({ "ntfy": { "url": "https://ntfy.sh/" } }),
            serde_json::json!({ "ntfy": { "token": "a b" } }),
            serde_json::json!({ "kinds": { "nope": true } }),
            serde_json::json!({ "ratePerHour": 0 }),
            serde_json::json!({ "quiet": { "start": "25:00" } }),
            serde_json::json!({ "smsForward": { "intervalSecs": 5 } }),
            serde_json::json!({ "enabled": true, "webhook": { "url": "https://ok/x", "headers": [{ "name": "A", "value": "1" }, { "name": "a", "value": "2" }] } }),
        ] {
            assert!(apply_notify(&cur, req(bad.clone())).is_err(), "accepted {bad}");
        }
        let good = apply_notify(
            &cur,
            req(serde_json::json!({
                "enabled": true,
                "kinds": { "handover": true },
                "quiet": { "enabled": true, "start": "7:30", "end": "06:00" },
                "webhook": { "enabled": true, "url": "http://192.168.120.10:9093/api/v2/alerts", "format": "alertmanager" },
            })),
        )
        .unwrap();
        assert!(good.enabled && good.webhook.enabled);
        assert_eq!(good.quiet.start, "07:30");
        assert_eq!(good.webhook.format, WebhookFormat::Alertmanager);
    }

    #[test]
    fn inline_email_smtp_config_validates_and_preserves_password() {
        let sbx = crate::paths::TestSandbox::new("notify-email");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            // Invalid recipient rejected
            let bad_recip: EmailReq = serde_json::from_value(serde_json::json!({
                "enabled": true,
                "recipient": "not-an-email"
            }))
            .unwrap();
            assert!(prepare_email_files(&bad_recip).is_err());

            // Injection in SMTP host rejected
            let bad_host: EmailReq = serde_json::from_value(serde_json::json!({
                "smtpHost": "smtp.example.com\npasswordeval id",
                "smtpPort": 587,
                "smtpSender": "alerts@example.com",
                "smtpPassword": "secret"
            }))
            .unwrap();
            assert!(prepare_email_files(&bad_host).is_err());

            // Valid initial config writes msmtprc and recipient
            let init: EmailReq = serde_json::from_value(serde_json::json!({
                "enabled": true,
                "recipient": "ops@example.com",
                "smtpHost": "smtp.fastmail.com",
                "smtpPort": 465,
                "smtpSender": "gateway@example.com",
                "smtpPassword": "app-password-123"
            }))
            .unwrap();
            let files = prepare_email_files(&init).unwrap();
            let cfg_txt = files.msmtprc.unwrap();
            assert!(cfg_txt.contains("host smtp.fastmail.com"));
            assert!(cfg_txt.contains("port 465"));
            assert!(cfg_txt.contains("tls_starttls off"));
            crate::state::atomic_write(std::path::Path::new(notify::MSMTPRC), cfg_txt.as_bytes(), 0o600).unwrap();
            crate::state::atomic_write(
                std::path::Path::new(notify::RECIPIENT_FILE),
                format!("{}\n", files.recipient.unwrap()).as_bytes(),
                0o600,
            )
            .unwrap();

            let summary = notify::read_email_summary();
            assert!(summary.smtp_configured);
            assert_eq!(summary.recipient, "ops@example.com");
            assert_eq!(summary.smtp_host, "smtp.fastmail.com");
            assert_eq!(summary.smtp_port, 465);
            assert_eq!(summary.smtp_sender, "gateway@example.com");

            // Same server, new sender: the stored password is kept
            let same: EmailReq = serde_json::from_value(serde_json::json!({
                "smtpHost": "SMTP.fastmail.com",
                "smtpPort": 465,
                "smtpSender": "other@example.com"
            }))
            .unwrap();
            assert!(prepare_email_files(&same).unwrap().msmtprc.unwrap().contains("password app-password-123"));

            // Another host or port never gets the stored password
            for moved in [
                serde_json::json!({ "smtpHost": "smtp.example.net" }),
                serde_json::json!({ "smtpPort": 2525 }),
                serde_json::json!({ "smtpHost": "smtp.example.net", "smtpPort": 587, "smtpPassword": "" }),
            ] {
                let e = prepare_email_files(&serde_json::from_value(moved).unwrap()).unwrap_err();
                assert!(e.contains("SMTP server changed"), "{e}");
            }
            let update: EmailReq = serde_json::from_value(serde_json::json!({
                "smtpHost": "smtp.example.net",
                "smtpPort": 587,
                "smtpPassword": "app-password-123"
            }))
            .unwrap();
            let updated = prepare_email_files(&update).unwrap().msmtprc.unwrap();
            assert!(updated.contains("host smtp.example.net"));
            assert!(updated.contains("port 587"));
            assert!(updated.contains("password app-password-123"));
            assert!(!updated.contains("tls_starttls off"));
        });
    }
}
