//! Dynamic ConfigFS USB3 gadget personality switcher (`/sys/kernel/config/usb_gadget/g1`).
//!
//! Switches ONLY the USB data-network function slot (`gsi.ecm`, `gsi.mbim`,
//! `gsi.rndis`) while strictly preserving ADB, diagnostic, and serial/AT
//! slots (`ffs.adb`, `ffs.diag`, `gser.*`, `cser.dun.*`) and atomically rolling
//! back the symlink + UDC bind on any error.

use std::{
    fs,
    os::unix::fs as unix_fs,
    path::{Path, PathBuf},
};

use axum::{
    Json, Router,
    extract::State,
    response::Response,
    routing::get,
};
use serde::{Deserialize, Serialize};

use crate::{
    admin::{audit, bad, mutate_lock, ok, server},
    http::HttpCtx,
    state::{AppState, save_json_atomic_async},
};

const GADGET_ROOT: &str = "/sys/kernel/config/usb_gadget/g1";
const SETTINGS_JSON_PATH: &str = "/etc/cellcore/settings.json";

/// Operator-selectable USB3 data-network gadget personalities. `ncm.0` exists on the RM551E
/// but its kernel refuses to attach it: it reserves one interface number where NCM needs two
/// (`cdc_network: can't bind, err -19`).
pub const SWITCHABLE_MODES: [&str; 3] = ["gsi.ecm", "gsi.mbim", "gsi.rndis"];

/// Where the network function goes when none is linked. The vendor's compositions use `f10`.
const NETWORK_SLOT: &str = "f10";

/// All recognized USB network-data functions that occupy the switchable network slot.
const NETWORK_FUNCTIONS: [&str; 7] = [
    "gsi.ecm",
    "gsi.mbim",
    "gsi.rndis",
    "ncm.0",
    "ecm.ecm",
    "rndis.rndis",
    "gsi.rmnet",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbGadgetStatus {
    pub present: bool,
    pub udc: String,
    pub active_functions: Vec<String>,
    pub available_functions: Vec<String>,
    pub active_mode: String,
    pub supported_modes: Vec<String>,
    pub adb_enabled: bool,
    pub preserved_slots: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configured_mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbGadgetModeReq {
    pub mode: String,
}

fn is_network_function(name: &str) -> bool {
    NETWORK_FUNCTIONS.contains(&name)
}

fn is_protected_recovery_function(name: &str) -> bool {
    name == "ffs.adb"
        || name == "ffs.diag"
        || name.starts_with("gser.")
        || name.starts_with("cser.dun.")
        || name.starts_with("diag.")
}

fn symlink_function_name(link_path: &Path) -> Option<String> {
    let target = fs::read_link(link_path).ok()?;
    target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
}

fn read_config_symlinks(cfg_dir: &Path) -> Vec<(PathBuf, PathBuf, String)> {
    let Ok(entries) = fs::read_dir(cfg_dir) else {
        return Vec::new();
    };
    let mut links = Vec::new();
    for ent in entries.flatten() {
        let path = ent.path();
        if let Ok(target) = fs::read_link(&path)
            && let Some(fname) = target.file_name().map(|n| n.to_string_lossy().to_string())
            && !fname.is_empty()
        {
            links.push((path, target, fname));
        }
    }
    links.sort_by(|a, b| a.0.file_name().cmp(&b.0.file_name()));
    links
}

/// Inspect live `/sys/kernel/config/usb_gadget/g1` ConfigFS state (honoring `crate::paths::p`).
pub fn inspect_usb_gadget() -> UsbGadgetStatus {
    let root_s = crate::paths::p(GADGET_ROOT);
    let root = Path::new(&root_s);
    let udc_path = root.join("UDC");
    let present = udc_path.exists();
    let udc = fs::read_to_string(&udc_path)
        .unwrap_or_default()
        .trim()
        .to_string();

    let mut available_functions = Vec::new();
    if let Ok(entries) = fs::read_dir(root.join("functions")) {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if !name.is_empty() && !name.starts_with('.') {
                available_functions.push(name);
            }
        }
    }
    available_functions.sort();

    let symlinks = read_config_symlinks(&root.join("configs/c.1"));
    let active_functions: Vec<String> = symlinks.iter().map(|(_, _, f)| f.clone()).collect();

    let active_mode = active_functions
        .iter()
        .find(|f| is_network_function(f))
        .cloned()
        .unwrap_or_else(|| "unknown".into());

    let supported_modes: Vec<String> = SWITCHABLE_MODES
        .iter()
        .filter(|&&m| available_functions.iter().any(|a| a == m))
        .map(|&m| m.to_string())
        .collect();

    let adb_enabled = active_functions.iter().any(|f| f == "ffs.adb");
    let preserved_slots: Vec<String> = active_functions
        .iter()
        .filter(|f| !is_network_function(f))
        .cloned()
        .collect();

    UsbGadgetStatus {
        present,
        udc,
        active_functions,
        available_functions,
        active_mode,
        supported_modes,
        adb_enabled,
        preserved_slots,
        configured_mode: None,
    }
}

fn switch_usb_gadget_mode_fs_inner<F>(mode: &str, mut write_udc: F) -> Result<UsbGadgetStatus, String>
where
    F: FnMut(&Path, &str) -> Result<(), String>,
{
    let mode = mode.trim();
    if !SWITCHABLE_MODES.contains(&mode) {
        return Err(format!(
            "unsupported USB gadget mode {mode:?}; expected one of {}",
            SWITCHABLE_MODES.join(", ")
        ));
    }
    let root_s = crate::paths::p(GADGET_ROOT);
    let root = Path::new(&root_s);
    let udc_path = root.join("UDC");
    if !udc_path.exists() {
        return Err("USB ConfigFS g1 gadget not present".into());
    }
    let fn_dir = root.join("functions").join(mode);
    if !fn_dir.exists() {
        return Err(format!(
            "USB gadget function {mode} is not available in {}/functions/",
            root.display()
        ));
    }

    let cfg_dir = root.join("configs/c.1");
    let current = read_config_symlinks(&cfg_dir)
        .into_iter()
        .find(|(_, _, fname)| is_network_function(fname) && !is_protected_recovery_function(fname));
    let (slot_path, orig_fn) = match current {
        Some((path, _, fname)) => (path, Some(fname)),
        None => (cfg_dir.join(NETWORK_SLOT), None),
    };
    if orig_fn.is_none() && fs::symlink_metadata(&slot_path).is_ok() {
        return Err(format!("USB gadget slot {NETWORK_SLOT} is used by something else"));
    }

    // Already active: avoid unnecessary UDC unbind/rebind disconnect.
    if orig_fn.as_deref() == Some(mode) {
        return Ok(inspect_usb_gadget());
    }

    let cur_udc = fs::read_to_string(&udc_path)
        .unwrap_or_default()
        .trim()
        .to_string();
    // ConfigFS looks the target up from this process's working directory, so the relative path
    // it shows for a link cannot be used to make one.
    let link = |function: &str| unix_fs::symlink(root.join("functions").join(function), &slot_path);
    let was = orig_fn.as_deref().unwrap_or("no network");
    let undo = |write_udc: &mut F, why: String| -> String {
        let _ = fs::remove_file(&slot_path);
        let relinked = orig_fn.as_deref().map_or(Ok(()), link).map_err(|e| e.to_string());
        let rebound = if cur_udc.is_empty() {
            Ok(())
        } else {
            write_udc(&udc_path, &format!("{cur_udc}\n"))
        };
        match relinked.and(rebound) {
            Ok(()) => format!("{why} (rolled back to {was})"),
            Err(e) => format!("{why}, and going back to {was} failed too: {e}"),
        }
    };

    // 1. Unbind UDC (only if currently bound).
    if !cur_udc.is_empty() {
        write_udc(&udc_path, "\n")
            .map_err(|e| format!("failed to unbind USB UDC before switch: {e}"))?;
    }

    // 2. Replace ONLY the network function symlink (never touch ffs.adb/ffs.diag/gser.*/cser.dun.*).
    let swapped = if orig_fn.is_some() { fs::remove_file(&slot_path) } else { Ok(()) }.and_then(|()| link(mode));
    if let Err(e) = swapped {
        return Err(undo(&mut write_udc, format!("USB mode {mode} could not be set: {e}")));
    }

    // 3. Rebind UDC; on failure put the previous network function back.
    if !cur_udc.is_empty()
        && let Err(e) = write_udc(&udc_path, &format!("{cur_udc}\n"))
    {
        return Err(undo(&mut write_udc, format!("the USB controller did not accept {mode}: {e}")));
    }

    // Sanity check: confirm the slot now points to the requested mode.
    if symlink_function_name(&slot_path).as_deref() != Some(mode) {
        return Err(format!("USB gadget slot verification failed after switching to {mode}"));
    }

    Ok(inspect_usb_gadget())
}

pub fn switch_usb_gadget_mode_fs(mode: &str) -> Result<UsbGadgetStatus, String> {
    switch_usb_gadget_mode_fs_inner(mode, |udc_path, val| {
        fs::write(udc_path, val).map_err(|e| e.to_string())
    })
}

/// Safely switch the active USB3 network gadget personality and persist `usb_gadget_mode`
/// in `DaemonSettings` (`/etc/cellcore/settings.json`).
pub async fn set_usb_gadget_mode(app: &AppState, mode: &str) -> Result<UsbGadgetStatus, String> {
    let mode_owned = mode.trim().to_string();
    let mut status = tokio::task::spawn_blocking(move || switch_usb_gadget_mode_fs(&mode_owned))
        .await
        .map_err(|e| format!("usb gadget switch join error: {e}"))??;

    let snap = {
        let mut s = app.settings.write().await;
        s.usb_gadget_mode = status.active_mode.clone();
        s.clone()
    };
    app.internals.write().await.usb_udc = status.udc.clone();
    save_json_atomic_async(SETTINGS_JSON_PATH, snap, 0o600)
        .await
        .map_err(|e| format!("The USB mode is in use now, but could not be saved: {e}"))?;
    status.configured_mode = Some(status.active_mode.clone());
    Ok(status)
}

pub async fn get_usb_gadget(State(ctx): State<HttpCtx>) -> Response {
    let mut status = tokio::task::spawn_blocking(inspect_usb_gadget)
        .await
        .unwrap_or_default();
    let configured = ctx.app.settings.read().await.usb_gadget_mode.clone();
    if !configured.is_empty() {
        status.configured_mode = Some(configured);
    }
    ok(serde_json::json!({
        "status": "ok",
        "usbGadget": status,
        "present": status.present,
        "udc": status.udc,
        "activeFunctions": status.active_functions,
        "availableFunctions": status.available_functions,
        "activeMode": status.active_mode,
        "supportedModes": status.supported_modes,
        "adbEnabled": status.adb_enabled,
        "preservedSlots": status.preserved_slots,
        "configuredMode": status.configured_mode,
    }))
}

pub async fn put_usb_gadget(
    State(ctx): State<HttpCtx>,
    Json(req): Json<UsbGadgetModeReq>,
) -> Response {
    let mode = req.mode.trim().to_string();
    if !SWITCHABLE_MODES.contains(&mode.as_str()) {
        return bad(format!(
            "mode must be one of {}",
            SWITCHABLE_MODES.join(", ")
        ));
    }
    let _g = mutate_lock().await;
    match set_usb_gadget_mode(&ctx.app, &mode).await {
        Ok(status) => {
            audit(
                &ctx,
                format!(
                    "system: switched USB gadget mode to {} (udc={}, preserved={})",
                    status.active_mode,
                    status.udc,
                    status.preserved_slots.join(",")
                ),
            );
            ok(serde_json::json!({
                "status": "ok",
                "usbGadget": status,
                "activeMode": status.active_mode,
                "udc": status.udc,
                "preservedSlots": status.preserved_slots,
            }))
        }
        Err(e) if e.contains("not available") || e.contains("unsupported") || e.contains("not present") => {
            bad(e)
        }
        Err(e) => server(e),
    }
}

/// Routes for USB gadget inspection and personality switching (`GET`/`PUT /api/v1/system/usb-gadget`).
/// Note: `http/router.rs` already registers `POST /api/v1/system/usb-gadget` (`handlers::post_usb_gadget`);
/// wire `.get(get_usb_gadget).put(put_usb_gadget)` alongside `post` on that route to avoid Axum path overlap.
#[allow(dead_code)]
pub fn routes() -> Router<HttpCtx> {
    Router::new().route(
        "/api/v1/system/usb-gadget",
        get(get_usb_gadget).put(put_usb_gadget),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_fake_configfs(sbx: &crate::paths::TestSandbox) -> PathBuf {
        sbx.write("/sys/kernel/config/usb_gadget/g1/UDC", "a600000.dwc3\n");
        for func in [
            "gsi.ecm",
            "gsi.mbim",
            "gsi.rndis",
            "ncm.0",
            "ffs.adb",
            "ffs.diag",
            "gser.0",
            "cser.dun.0",
        ] {
            std::fs::create_dir_all(
                sbx.root
                    .join(format!("sys/kernel/config/usb_gadget/g1/functions/{func}")),
            )
            .unwrap();
        }
        let cfg = sbx.root.join("sys/kernel/config/usb_gadget/g1/configs/c.1");
        std::fs::create_dir_all(&cfg).unwrap();
        for (slot, func) in [
            ("f1", "gsi.ecm"),
            ("f2", "ffs.diag"),
            ("f3", "gser.0"),
            ("f4", "cser.dun.0"),
            ("f5", "ffs.adb"),
        ] {
            unix_fs::symlink(
                format!("../../../../usb_gadget/g1/functions/{func}"),
                cfg.join(slot),
            )
            .unwrap();
        }
        cfg
    }

    #[test]
    fn inspects_and_atomically_switches_preserving_adb_diag_and_serial_slots() {
        let sbx = crate::paths::TestSandbox::new("usb-gadget-switch");
        let cfg = setup_fake_configfs(&sbx);

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let st0 = inspect_usb_gadget();
            assert!(st0.present);
            assert_eq!(st0.udc, "a600000.dwc3");
            assert_eq!(st0.active_mode, "gsi.ecm");
            assert!(st0.adb_enabled);
            assert_eq!(
                st0.supported_modes,
                vec!["gsi.ecm", "gsi.mbim", "gsi.rndis"]
            );
            assert_eq!(
                st0.preserved_slots,
                vec!["ffs.diag", "gser.0", "cser.dun.0", "ffs.adb"]
            );

            // Switch gsi.ecm -> gsi.mbim
            let st1 = switch_usb_gadget_mode_fs("gsi.mbim").unwrap();
            assert_eq!(st1.active_mode, "gsi.mbim");
            assert_eq!(st1.udc, "a600000.dwc3");
            assert!(st1.adb_enabled);
            assert_eq!(
                st1.preserved_slots,
                vec!["ffs.diag", "gser.0", "cser.dun.0", "ffs.adb"]
            );
            // ConfigFS only takes a full path here, unlike an ordinary folder.
            let functions = sbx.root.join("sys/kernel/config/usb_gadget/g1/functions");
            assert_eq!(fs::read_link(cfg.join("f1")).unwrap(), functions.join("gsi.mbim"));
            // Every preserved recovery/serial symlink is completely untouched.
            for (slot, func) in [
                ("f2", "ffs.diag"),
                ("f3", "gser.0"),
                ("f4", "cser.dun.0"),
                ("f5", "ffs.adb"),
            ] {
                assert_eq!(
                    fs::read_link(cfg.join(slot)).unwrap(),
                    PathBuf::from(format!("../../../../usb_gadget/g1/functions/{func}"))
                );
            }

            // A gadget that lost its network function gets one again.
            fs::remove_file(cfg.join("f1")).unwrap();
            assert_eq!(inspect_usb_gadget().active_mode, "unknown");
            let st2 = switch_usb_gadget_mode_fs("gsi.ecm").unwrap();
            assert_eq!(st2.active_mode, "gsi.ecm");
            assert!(st2.adb_enabled);
            assert_eq!(fs::read_link(cfg.join("f10")).unwrap(), functions.join("gsi.ecm"));

            // Reject unknown or non-switchable mode without touching anything
            assert!(switch_usb_gadget_mode_fs("ncm.0").is_err());
            assert!(switch_usb_gadget_mode_fs("ffs.adb").is_err());
            assert!(switch_usb_gadget_mode_fs("gsi.bogus").is_err());
        });
    }

    #[test]
    fn rolls_back_symlink_and_rebinds_udc_on_rebind_error() {
        let sbx = crate::paths::TestSandbox::new("usb-gadget-rollback");
        let cfg = setup_fake_configfs(&sbx);

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let mut writes: Vec<String> = Vec::new();
            let err = switch_usb_gadget_mode_fs_inner("gsi.rndis", |udc_path, val| {
                writes.push(val.trim().to_string());
                // Fail the first rebind (2nd write: after unbind "") to force rollback!
                if writes.len() == 2 {
                    return Err("EINVAL: simulated kernel UDC rejection".into());
                }
                fs::write(udc_path, val).map_err(|e| e.to_string())
            })
            .unwrap_err();

            assert!(err.contains("rolled back to gsi.ecm"), "{err}");
            // Writes: 1) "" unbind, 2) "a600000.dwc3" (failed), 3) "a600000.dwc3" (rollback rebind)
            assert_eq!(writes, vec!["", "a600000.dwc3", "a600000.dwc3"]);

            let st = inspect_usb_gadget();
            assert_eq!(st.active_mode, "gsi.ecm", "must restore original mode");
            assert_eq!(st.udc, "a600000.dwc3", "must rebind UDC");
            assert!(st.adb_enabled, "ffs.adb must remain intact");
            assert_eq!(
                fs::read_link(cfg.join("f1")).unwrap(),
                sbx.root.join("sys/kernel/config/usb_gadget/g1/functions/gsi.ecm")
            );
        });
    }
}
