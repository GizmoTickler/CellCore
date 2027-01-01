mod auth;
mod bootstrap;
mod cellular;
mod diagnostics;
mod network;
mod radio;
mod system;

use axum::{Json, http::StatusCode, response::{IntoResponse, Response}};

pub(crate) const SETTINGS_JSON_PATH: &str = "/etc/cellcore/settings.json";
pub(super) const TAILSCALE_INIT: &str = "/etc/init.d/tailscale";

pub(super) fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "status": "error", "error": msg.into() }))).into_response()
}

/// The answer when settings are in use but did not reach the flash; `None` when they did.
pub(super) fn not_saved(res: Result<(), String>) -> Option<Response> {
    res.err().map(|e| {
        err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("The change is in use now, but could not be saved and is lost at the next restart: {e}"),
        )
    })
}

/// Write `settings.json`; `Some` is the error to answer with.
pub(super) async fn save_settings(snap: crate::state::DaemonSettings) -> Option<Response> {
    not_saved(crate::state::save_json_atomic_async(SETTINGS_JSON_PATH, snap, 0o600).await)
}

#[allow(unused_imports)]
pub use auth::{LoginReq, PasswordChangeReq, SETUP_STATE_PATH, SetupCompleteReq, SetupState, delete_setup_complete, get_auth_status, post_change_password, post_login, post_logout, post_setup_complete, settle_setup_marker_at_start, setup_required, setup_state};
#[allow(unused_imports)]
pub use bootstrap::{get_bootstrap, get_overview_pulse, get_public_preview};
#[allow(unused_imports)]
pub use cellular::{AtExecReq, DeleteSmsReq, EditImeiReq, IndexQuery, MAX_CONSOLE_AT_TIMEOUT_SECS, MAX_CONSOLE_SCAN_TIMEOUT_SECS, MbnActionReq, PauseProfileReq, ProfileMutateReq, SendSmsReq, delete_profile, delete_sms, get_capabilities, get_modem_secrets, get_profiles, get_sms_inbox, post_mbn, post_modem_at, post_modem_imei, post_modem_refresh, post_profile, post_profile_pause, post_sim_slot, post_sim_slot_state, post_sms_send};
#[allow(unused_imports)]
pub use diagnostics::{LatencyCfgReq, LinkWatchUpdateReq, SpeedtestStartReq, WindowQuery, clean_ping_target, delete_speedtest_history, get_diagnostics_snapshot, get_health, get_latency, get_quecwatch, get_speedtest_history, get_speedtest_servers, post_latency, post_quecwatch, post_speedtest_start, post_speedtest_stop};
#[allow(unused_imports)]
pub use network::{DataUsageConfigReq, NetworkMutateReq, check_partner_speed_limit, delete_data_usage, get_data_usage, get_network_lan, parse_partner_advertised_speeds, post_data_usage, post_network_lan};
#[allow(unused_imports)]
pub use radio::{AlignReq, BandLockReq, BandRat, CellLockReq, CellScanReq, ModeMutateReq, RadioCache, RadioConfig, RadioStep, RatQuery, active_band_rats, band_batch_failure, check_bands_cover_mode, clean_band_list, delete_cell_lock, delete_cell_scan, forget_radio_mode, get_antenna_align, get_bands, get_cell_lock, get_cell_scan, get_mode, get_radio_revert, get_safe_mode, is_known_band, modem_band_set, note_raw_at_command, plan_radio_steps, plan_radio_steps_from, post_antenna_align, post_bands, post_cell_lock, post_cell_scan, post_mode, post_radio_revert_cancel, post_radio_revert_confirm, post_safe_mode_exit, qscan_command_for_mode, reported_bands, validate_lte_lock, validate_nr5g_lock};
pub(crate) use radio::{acquire_operator_radio_lease, rollback_storage_507};
#[allow(unused_imports)]
pub use system::{LogsQuery, MaintenanceReq, OtaReq, SettingsReq, UsbGadgetReq, WEEKDAYS, build_msmtprc, clean_reboot_days, get_logs, get_maintenance, get_ota, get_settings, get_system_internals, is_plain_email, post_maintenance, post_ota, post_ota_bundle, post_reboot, post_reconcile, post_settings, post_usb_gadget};

#[allow(unused_imports)]
pub(crate) use auth::{LOGIN_THROTTLED_GLOBAL_TITLE, LOGIN_THROTTLED_PEER_TITLE};
#[allow(unused_imports)]
pub(crate) use bootstrap::{is_read_token, public_signal_tier};
#[allow(unused_imports)]
pub(crate) use diagnostics::{build_diagnostics_snapshot, registration_row};
#[allow(unused_imports)]
pub(crate) use network::repair_qcmap_wwan_uci_for_existing_xml_profiles;
#[allow(unused_imports)]
pub(crate) use radio::{
    READ_CACHE_TTL, ReadCacheInvalidateGuard, invalidate_modem_read_caches, modem_read_cache_epoch,
    parse_mode_pref, parse_nr5g_disable, qnwlock_is_unlocked, radio_cache, read_radio_fields,
};

#[cfg(test)]
use auth::{SETUP_CACHE_COMPLETE, SETUP_CACHE_REQUIRED, setup_required_from};
#[cfg(test)]
use network::{enrich_mpdn_rules_from_qcmap_lan, resolve_live_lan_ip};
#[cfg(test)]
use std::fs;
#[cfg(test)]
use std::net::SocketAddr;
#[cfg(test)]
use std::path::Path;
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
use axum::extract::ConnectInfo;
#[cfg(test)]
use axum::extract::Query;
#[cfg(test)]
use axum::extract::State;
#[cfg(test)]
use axum::http::HeaderMap;
#[cfg(test)]
use axum::http::HeaderValue;
#[cfg(test)]
use axum::http::header;
#[cfg(test)]
use crate::http::HttpCtx;
#[cfg(test)]
use crate::smd::Priority;

#[cfg(test)]
mod tests;
