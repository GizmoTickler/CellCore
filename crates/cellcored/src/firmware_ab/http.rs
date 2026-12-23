use std::{
    fs,
    path::PathBuf,
    time::Duration,
};

use axum::{
    Json,
    body::Body,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt as _;
use md5::Digest as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::io::AsyncWriteExt as _;

use crate::http::HttpCtx;

use super::*;

// ---------------------------------------------------------------------------
// HTTP API Handlers
// ---------------------------------------------------------------------------

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "status": "error", "error": msg.into() })),
    )
        .into_response()
}

/// Refuse a flash or slot-switch request: one admin audit entry, then the
/// error response. Every way such a request can be turned down goes through
/// here or [`refused_confirm`], so an attempt always leaves a record.
fn refused(ctx: &HttpCtx, what: &str, status: StatusCode, msg: impl Into<String>) -> Response {
    let msg = msg.into();
    // The message can quote request text: keep it printable and bounded.
    let shown: String = msg.chars().filter(|c| !c.is_control()).take(240).collect();
    crate::admin::audit(ctx, format!("{what} refused: {shown}"));
    err_resp(status, msg)
}

/// [`refused`] for a missing or wrong typed confirmation; `resp` is the 428
/// from `require_confirm`.
fn refused_confirm(ctx: &HttpCtx, what: &str, given: Option<&str>, resp: Response) -> Response {
    let how = if given.is_some_and(|g| !g.trim().is_empty()) { "wrong" } else { "missing" };
    crate::admin::audit(ctx, format!("{what} refused: confirmation phrase {how}"));
    resp
}

pub async fn get_firmware_ab(State(ctx): State<HttpCtx>) -> Response {
    let job = ctx.app.ab_flash.job.read().await.clone();
    match crate::paths::spawn_blocking(move || probe_ab_status(job)).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("probe task failed: {e}")),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectBody {
    pub path: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub allow_project_mismatch: bool,
    #[serde(default)]
    pub allow_no_manifest: bool,
}

pub async fn post_firmware_ab_inspect(Json(body): Json<InspectBody>) -> Response {
    let source = match validate_http_source_path(&body.path) {
        Ok(p) => p,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let scope = match body.scope.as_deref() {
        None => FlashScope::Rootfs,
        Some(s) => match FlashScope::parse(s) {
            Some(sc) => sc,
            None => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    format!("invalid scope '{s}' (expected rootfs, baseband, or full)"),
                );
            }
        },
    };
    let allow_pm = body.allow_project_mismatch;
    let allow_nm = body.allow_no_manifest;
    match crate::paths::spawn_blocking(move || {
        let mut report = inspect_package(&source, scope, allow_pm, allow_nm)?;
        report.package_sha256 = Some(package_sha256(&source)?);
        Ok::<_, String>(report)
    })
    .await
    {
        Ok(Ok(report)) => (StatusCode::OK, Json(report)).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("inspect task failed: {e}")),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlashBody {
    pub path: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "default_true")]
    pub preserve_cellcore: bool,
    #[serde(default = "default_true")]
    pub verify_readback: bool,
    #[serde(default)]
    pub activate_slot: bool,
    #[serde(default)]
    pub reboot: bool,
    #[serde(default)]
    pub allow_project_mismatch: bool,
    #[serde(default)]
    pub allow_no_manifest: bool,
    /// Typed confirmation, see [`flash_confirm_phrase`]. Not needed for a dry run.
    #[serde(default)]
    pub confirm: Option<String>,
    /// Package identity from upload or inspect ([`package_sha256`]). The
    /// flash is refused when the package on disk no longer matches it.
    #[serde(default)]
    pub sha256: Option<String>,
}

fn broadcast_ab_flash_progress(app: &crate::state::AppState, j: &AbJobProgress) {
    app.broadcast_json(&serde_json::json!({
        "channel": "ab_flash",
        "running": j.running,
        "phase": j.phase,
        "currentPartition": j.current_partition,
        "completed": j.completed,
        "total": j.total,
        "ok": j.ok,
        "error": j.error,
    }));
}

fn default_true() -> bool {
    true
}

pub async fn post_firmware_ab_flash(
    State(ctx): State<HttpCtx>,
    Json(body): Json<FlashBody>,
) -> Response {
    let what = if body.dry_run { "firmware flash dry run" } else { "firmware flash" };
    let source = match validate_http_source_path(&body.path) {
        Ok(p) => p,
        Err(e) => return refused(&ctx, what, StatusCode::BAD_REQUEST, e),
    };
    let scope = match body.scope.as_deref() {
        None => FlashScope::Rootfs,
        Some(s) => match FlashScope::parse(s) {
            Some(sc) => sc,
            None => {
                return refused(
                    &ctx,
                    what,
                    StatusCode::BAD_REQUEST,
                    format!("invalid scope '{s}' (expected rootfs, baseband, or full)"),
                );
            }
        },
    };
    if body.reboot && !body.activate_slot {
        return refused(&ctx, what, StatusCode::BAD_REQUEST, "reboot requires activateSlot: true");
    }

    let Ok(guard) = Arc::clone(&ctx.app.ab_flash.op_lock).try_lock_owned() else {
        return refused(&ctx, what, StatusCode::CONFLICT, "An A/B firmware operation is already running");
    };

    let source_inspect = source.clone();
    let allow_pm = body.allow_project_mismatch;
    let allow_nm = body.allow_no_manifest;
    // Fingerprint first, then hash, then plan: a package that changes after
    // this point no longer matches the fingerprint the worker re-checks.
    let (inspect, pkg_sha, fingerprint) = match crate::paths::spawn_blocking(move || {
        let fingerprint = package_fingerprint(&source_inspect)?;
        let sha = package_sha256(&source_inspect)?;
        let report = inspect_package(&source_inspect, scope, allow_pm, allow_nm)?;
        Ok::<_, String>((report, sha, fingerprint))
    })
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return refused(&ctx, what, StatusCode::BAD_REQUEST, e),
        Err(e) => return refused(&ctx, what, StatusCode::INTERNAL_SERVER_ERROR, format!("inspect task failed: {e}")),
    };

    let target_slot = inspect.plan.target_slot;
    let overrides = flash_overrides(scope, allow_pm, allow_nm, body.verify_readback);
    let describe = format!(
        "slot {} scope={} package sha256={} activate={} reboot={} overrides=[{}]",
        target_slot.suffix(),
        scope.as_str(),
        crate::ota::audit_hash(&pkg_sha),
        body.activate_slot,
        body.reboot,
        overrides.join(", ")
    );
    match body.sha256.as_deref().map(str::trim) {
        Some(want) if want.eq_ignore_ascii_case(&pkg_sha) => {}
        Some(_) => {
            crate::admin::audit(&ctx, format!("firmware flash refused (package hash mismatch): {describe}"));
            return err_resp(
                StatusCode::CONFLICT,
                "the firmware package on the device is not the one that was inspected (sha256 mismatch); inspect it again",
            );
        }
        // A dry run writes nothing, so it may be started without the hash.
        None if body.dry_run => {}
        None => {
            crate::admin::audit(&ctx, format!("firmware flash refused (no package hash sent): {describe}"));
            return err_resp(
                StatusCode::PRECONDITION_REQUIRED,
                "sha256 is required: send the package hash returned by upload or inspect",
            );
        }
    }
    if !body.dry_run {
        let phrase = flash_confirm_phrase(target_slot, &overrides);
        let why = if overrides.is_empty() {
            format!("Flashing rewrites slot {}. Type the confirmation phrase to continue.", target_slot.suffix())
        } else {
            format!(
                "This flash of slot {} turns off safety checks or writes bootloader partitions ({}). Type the confirmation phrase to continue.",
                target_slot.suffix(),
                overrides.join(", ")
            )
        };
        if let Err(resp) = crate::admin::require_confirm(body.confirm.as_deref(), &phrase, &why) {
            return refused_confirm(&ctx, &format!("firmware flash of {describe}"), body.confirm.as_deref(), resp);
        }
        crate::admin::audit(&ctx, format!("firmware flash started: {describe}"));
    }

    let total = inspect.plan.partitions.len();
    let started = crate::auth::now_secs();
    let initial_snap = {
        let mut j = ctx.app.ab_flash.job.write().await;
        *j = AbJobProgress {
            running: true,
            dry_run: body.dry_run,
            phase: if body.dry_run { "dry-run".into() } else { "flashing".into() },
            current_partition: None,
            completed: 0,
            total,
            started_at: Some(started),
            finished_at: None,
            ok: None,
            error: None,
            log: vec![format!(
                "[{}] Queued {} ({total} partitions -> slot {})",
                crate::state::format_now_hms(),
                if body.dry_run { "dry-run" } else { "A/B flash" },
                inspect.plan.target_slot.suffix()
            )],
        };
        j.clone()
    };
    broadcast_ab_flash_progress(&ctx.app, &initial_snap);

    let opts = FlashOptions {
        dry_run: body.dry_run,
        preserve_cellcore: body.preserve_cellcore,
        activate_slot: body.activate_slot,
        reboot: body.reboot,
        verify_readback: body.verify_readback,
    };
    let app = ctx.app.clone();
    let plan = inspect.plan.clone();
    let job = async move {
        let _lock = guard;
        let app_cb = app.clone();
        let plan_run = plan.clone();
        let res = crate::paths::spawn_blocking(move || {
            if package_fingerprint(&source)? != fingerprint {
                return Err("the firmware package changed after it was verified; nothing was written".to_string());
            }
            execute_flash(&plan_run, &source, opts, |line, cur, done, tot| {
                let snap = {
                    let mut j = app_cb.ab_flash.job.blocking_write();
                    j.current_partition = cur.map(str::to_string);
                    j.completed = done;
                    j.total = tot;
                    j.log.push(line.to_string());
                    if j.log.len() > MAX_LOG_LINES {
                        let drop_n = j.log.len() - MAX_LOG_LINES;
                        j.log.drain(0..drop_n);
                    }
                    j.clone()
                };
                broadcast_ab_flash_progress(&app_cb, &snap);
            })
        })
        .await;

        let finished = crate::auth::now_secs();
        match res {
            Ok(Ok(st)) => {
                let final_snap = {
                    let mut j = app.ab_flash.job.write().await;
                    j.running = false;
                    j.phase = st.status.clone();
                    j.current_partition = None;
                    j.completed = total;
                    j.finished_at = Some(finished);
                    j.ok = Some(true);
                    j.error = None;
                    j.clone()
                };
                broadcast_ab_flash_progress(&app, &final_snap);
                app.push_daemon_log(format!(
                    "firmware-ab: {}",
                    st.message.as_deref().unwrap_or("completed")
                ));
                if !opts.dry_run && opts.activate_slot && opts.reboot {
                    app.push_daemon_log("firmware-ab: rebooting into activated slot in 1s");
                    crate::telemetry::flush_persistent_state(&app).await;
                    tokio::time::sleep(Duration::from_millis(1000)).await;
                    let _ = crate::proc_exec::run_cmd("sync", &[], Duration::from_secs(10)).await;
                    let _ = crate::proc_exec::run_cmd("/sbin/reboot", &[], Duration::from_secs(10)).await;
                }
            }
            Ok(Err(e)) => {
                let final_snap = {
                    let mut j = app.ab_flash.job.write().await;
                    j.running = false;
                    j.phase = "failed".into();
                    j.finished_at = Some(finished);
                    j.ok = Some(false);
                    j.error = Some(e.clone());
                    j.log.push(format!("[{}] ERROR: {e}", crate::state::format_now_hms()));
                    j.clone()
                };
                broadcast_ab_flash_progress(&app, &final_snap);
                app.push_daemon_log(format!("firmware-ab failed: {e}"));
            }
            Err(e) => {
                let msg = format!("flash worker panicked: {e}");
                let final_snap = {
                    let mut j = app.ab_flash.job.write().await;
                    j.running = false;
                    j.phase = "failed".into();
                    j.finished_at = Some(finished);
                    j.ok = Some(false);
                    j.error = Some(msg);
                    j.clone()
                };
                broadcast_ab_flash_progress(&app, &final_snap);
            }
        }
    };
    // The worker outlives the request; under test it keeps the request's
    // file sandbox so it can never touch the host's paths.
    #[cfg(test)]
    let job = {
        let env = crate::paths::TEST_ENV.try_with(Clone::clone).ok();
        async move {
            match env {
                Some(env) => crate::paths::TEST_ENV.scope(env, job).await,
                None => job.await,
            }
        }
    };
    tokio::spawn(job);

    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "ok": true,
            "started": true,
            "status": if body.dry_run { "dry-run" } else { "flashing" },
            "targetSlot": inspect.plan.target_slot,
            "partitions": total,
            "packageSha256": pkg_sha,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SwitchBody {
    pub slot: Option<String>,
    pub reboot: bool,
    pub force: bool,
    /// Required with `force`, see [`force_switch_confirm_phrase`].
    pub confirm: Option<String>,
}

pub async fn post_firmware_ab_switch(
    State(ctx): State<HttpCtx>,
    Json(body): Json<SwitchBody>,
) -> Response {
    let kind = if body.force { "forced firmware slot switch" } else { "firmware slot switch" };
    let target = match body.slot.as_deref() {
        None => None,
        Some(raw) => match Slot::parse(raw) {
            Some(s) => Some(s),
            None => {
                return refused(
                    &ctx,
                    kind,
                    StatusCode::BAD_REQUEST,
                    format!("invalid slot '{raw}' (expected a, b, _a, or _b)"),
                );
            }
        },
    };
    if body.force {
        // Forcing skips the "last flash of this slot failed" guard, so the
        // caller has to name the slot and type a phrase that names it too.
        let Some(dest) = target else {
            return refused(&ctx, kind, StatusCode::BAD_REQUEST, "force requires an explicit slot");
        };
        if let Err(resp) = crate::admin::require_confirm(
            body.confirm.as_deref(),
            &force_switch_confirm_phrase(dest),
            "Forcing activates a slot even when its last flash failed or did not finish. Type the confirmation phrase to continue.",
        ) {
            return refused_confirm(&ctx, &format!("{kind} to {}", dest.suffix()), body.confirm.as_deref(), resp);
        }
    }
    let Ok(_guard) = ctx.app.ab_flash.op_lock.try_lock() else {
        return refused(&ctx, kind, StatusCode::CONFLICT, "An A/B firmware operation is already running");
    };

    let force = body.force;
    let what = format!(
        "firmware slot switch to {} force={force} reboot={}",
        target.map_or("the other slot", Slot::suffix),
        body.reboot
    );
    match crate::paths::spawn_blocking(move || switch_slot(target, false, force)).await {
        Ok(Ok(st)) => {
            crate::admin::audit(&ctx, format!("{what}: done"));
            ctx.app.push_daemon_log(format!(
                "firmware-ab: {}",
                st.message.as_deref().unwrap_or("slot switched")
            ));
            if body.reboot {
                let app = ctx.app.clone();
                tokio::spawn(async move {
                    crate::telemetry::flush_persistent_state(&app).await;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let _ = crate::proc_exec::run_cmd("sync", &[], Duration::from_secs(10)).await;
                    let _ = crate::proc_exec::run_cmd("/sbin/reboot", &[], Duration::from_secs(10)).await;
                });
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "rebooting": body.reboot,
                    "state": st,
                })),
            )
                .into_response()
        }
        Ok(Err(e)) => {
            crate::admin::audit(&ctx, format!("{what}: refused: {e}"));
            err_resp(StatusCode::CONFLICT, e)
        }
        Err(e) => refused(&ctx, &what, StatusCode::INTERNAL_SERVER_ERROR, format!("switch task failed: {e}")),
    }
}

pub async fn post_firmware_ab_confirm(State(ctx): State<HttpCtx>) -> Response {
    let Ok(_guard) = ctx.app.ab_flash.op_lock.try_lock() else {
        return err_resp(
            StatusCode::CONFLICT,
            "An A/B firmware operation is already running",
        );
    };
    match crate::paths::spawn_blocking(confirm_current_slot).await {
        Ok(Ok(st)) => {
            ctx.app.push_daemon_log(format!(
                "firmware-ab: {}",
                st.message.as_deref().unwrap_or("slot confirmed")
            ));
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "state": st,
                })),
            )
                .into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("confirm task failed: {e}")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedFirmwareFile {
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub mtime_secs: u64,
}

/// Scan `/tmp` and `/usrdata/cache` (non-recursive, capped at 50 entries) for
/// regular `.zip` files >= `min_bytes`, sorted newest first.
pub fn scan_staged_firmware_zips(min_bytes: u64) -> Vec<StagedFirmwareFile> {
    let mut files = Vec::new();
    for dir_virt in ["/tmp", UPLOAD_CACHE_DIR] {
        let dir_real = PathBuf::from(crate::paths::p(dir_virt));
        let Ok(rd) = fs::read_dir(&dir_real) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !name.to_ascii_lowercase().ends_with(".zip") {
                continue;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let size_bytes = meta.len();
            if size_bytes < min_bytes {
                continue;
            }
            let mtime_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            files.push(StagedFirmwareFile {
                path: format!("{dir_virt}/{name}"),
                name,
                size_bytes,
                mtime_secs,
            });
        }
    }
    files.sort_by(|a, b| {
        b.mtime_secs
            .cmp(&a.mtime_secs)
            .then_with(|| a.name.cmp(&b.name))
    });
    files.truncate(MAX_STAGED_ENTRIES);
    files
}

pub async fn get_firmware_ab_staged() -> Response {
    let min_bytes = if cfg!(test) { 1 } else { 1024 * 1024 + 1 };
    match crate::paths::spawn_blocking(move || scan_staged_firmware_zips(min_bytes)).await {
        Ok(files) => (StatusCode::OK, Json(serde_json::json!({ "files": files }))).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("staged scan failed: {e}")),
    }
}

#[derive(Deserialize)]
pub struct StagedQuery {
    name: String,
}

/// Remove an uploaded firmware package. Only from the upload folder, by file name.
pub async fn delete_firmware_ab_staged(State(ctx): State<HttpCtx>, Query(q): Query<StagedQuery>) -> Response {
    let name = match sanitize_upload_filename(Some(&q.name)) {
        Ok(n) => n,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let Ok(_guard) = Arc::clone(&ctx.app.ab_flash.op_lock).try_lock_owned() else {
        return err_resp(StatusCode::CONFLICT, "A firmware operation is running; delete the package when it is done");
    };
    let path = PathBuf::from(crate::paths::p(UPLOAD_CACHE_DIR)).join(&name);
    match crate::paths::spawn_blocking(move || fs::remove_file(&path)).await {
        Ok(Ok(())) => {
            ctx.app.push_daemon_log(format!("firmware-ab: deleted {UPLOAD_CACHE_DIR}/{name}"));
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => err_resp(StatusCode::NOT_FOUND, format!("There is no {name} in {UPLOAD_CACHE_DIR}")),
        Ok(Err(e)) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{name} was not deleted: {e}")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("delete task failed: {e}")),
    }
}

pub fn sanitize_upload_filename(raw: Option<&str>) -> Result<String, String> {
    let name = raw.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("firmware-upload.zip");
    if name.len() > 128 {
        return Err("filename exceeds 128 characters".into());
    }
    if name.starts_with('.') || name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err("invalid firmware filename".into());
    }
    if !name.ends_with(".zip") || name.len() <= 4 {
        return Err("firmware filename must match [A-Za-z0-9._-]+\\.zip".into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("firmware filename must match [A-Za-z0-9._-]+\\.zip".into());
    }
    Ok(name.to_string())
}

pub async fn post_firmware_ab_upload(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Some(ct) = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    {
        let mime = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if !mime.is_empty()
            && !matches!(
                mime.as_str(),
                "application/octet-stream" | "application/zip" | "application/x-zip-compressed"
            )
        {
            return err_resp(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                format!("unsupported Content-Type '{mime}' (expected application/octet-stream or application/zip)"),
            );
        }
    }

    let raw_name = headers
        .get("x-firmware-filename")
        .and_then(|v| v.to_str().ok());
    let filename = match sanitize_upload_filename(raw_name) {
        Ok(n) => n,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };

    let content_length = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    if let Some(cl) = content_length
        && cl > MAX_UPLOAD_ZIP_BYTES
    {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("upload exceeds maximum allowed size ({MAX_UPLOAD_ZIP_BYTES} bytes)"),
        );
    }

    let cache_dir = PathBuf::from(crate::paths::p(UPLOAD_CACHE_DIR));
    if let Err(e) = fs::create_dir_all(&cache_dir) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("create {}: {e}", cache_dir.display()),
        );
    }

    let avail_bytes = match statvfs_avail_bytes("/usrdata").or_else(|| statvfs_avail_bytes(UPLOAD_CACHE_DIR)) {
        Some(b) => b,
        None => {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "unable to verify /usrdata available space",
            );
        }
    };
    let required_start = content_length
        .unwrap_or(0)
        .saturating_add(UPLOAD_MIN_HEADROOM_BYTES);
    if avail_bytes < required_start {
        return err_resp(
            StatusCode::INSUFFICIENT_STORAGE,
            format!(
                "insufficient /usrdata space: {} bytes available, need at least {} bytes (32 MiB headroom)",
                avail_bytes, required_start
            ),
        );
    }

    let tmp_name = format!(".{filename}.upload.{}.{}", std::process::id(), crate::state::mono_ms());
    let tmp_path = cache_dir.join(&tmp_name);
    let final_path = cache_dir.join(&filename);
    let std_file = match crate::state::create_private_tmp(&tmp_path, 0o600) {
        Ok(f) => f,
        Err(e) => {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("create upload temp file: {e}"),
            );
        }
    };
    let mut tmp_guard = RemoveFileGuard(Some(tmp_path.clone()));
    let mut async_file = tokio::fs::File::from_std(std_file);

    let mut stream = body.into_data_stream();
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut magic4 = [0u8; 4];
    let mut magic_checked = false;
    let mut last_space_check: u64 = 0;

    while let Some(next_chunk) = stream.next().await {
        let chunk = match next_chunk {
            Ok(c) => c,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("upload stream error: {e}")),
        };
        if chunk.is_empty() {
            continue;
        }
        if total < 4 {
            let need = (4 - total) as usize;
            let take = need.min(chunk.len());
            magic4[total as usize..total as usize + take].copy_from_slice(&chunk[..take]);
        }
        total = total.saturating_add(chunk.len() as u64);
        if total > MAX_UPLOAD_ZIP_BYTES {
            return err_resp(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("upload exceeded maximum allowed size ({MAX_UPLOAD_ZIP_BYTES} bytes)"),
            );
        }
        if !magic_checked && total >= 4 {
            if &magic4 != b"PK\x03\x04" {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid firmware upload: missing ZIP magic header (PK\\x03\\x04)",
                );
            }
            magic_checked = true;
        }
        if total.saturating_sub(last_space_check) >= 16 * 1024 * 1024 {
            last_space_check = total;
            if statvfs_avail_bytes("/usrdata")
                .or_else(|| statvfs_avail_bytes(UPLOAD_CACHE_DIR))
                .is_none_or(|b| b < UPLOAD_MIN_HEADROOM_BYTES)
            {
                return err_resp(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "aborted upload: /usrdata free space dropped below 32 MiB headroom",
                );
            }
        }
        hasher.update(&chunk);
        if let Err(e) = async_file.write_all(&chunk).await {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("write upload temp file: {e}"),
            );
        }
    }

    if total < 4 || !magic_checked {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid firmware upload: file is empty or missing ZIP magic header",
        );
    }
    if let Err(e) = async_file.flush().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("flush upload: {e}"));
    }
    if let Err(e) = async_file.sync_all().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("sync upload: {e}"));
    }
    drop(async_file);

    let tmp_mv = tmp_path.clone();
    let dst_mv = final_path.clone();
    match crate::paths::spawn_blocking(move || crate::state::atomic_rename_file(&tmp_mv, &dst_mv)).await {
        Ok(Ok(())) => {
            tmp_guard.0 = None;
        }
        Ok(Err(e)) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("install upload: {e}")),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("install task failed: {e}")),
    }

    let sha256 = hex::encode(hasher.finalize());
    let reported_path = format!("{UPLOAD_CACHE_DIR}/{filename}");
    ctx.app.push_daemon_log(format!(
        "firmware-ab: uploaded {reported_path} ({total} bytes, sha256={}…)",
        &sha256[..12]
    ));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "path": reported_path,
            "sizeBytes": total,
            "sha256": sha256,
        })),
    )
        .into_response()
}

