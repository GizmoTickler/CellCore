use std::sync::atomic::Ordering;

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;

use crate::{
    admin::{bad, require_confirm, server},
    auth::now_secs,
    http::HttpCtx,
    netlink,
    state::AppState,
};

use super::*;

pub fn routes() -> Router<HttpCtx> {
    Router::new()
        .route("/api/v1/dataplane/status", get(get_status))
        .route("/api/v1/dataplane/profiles", get(get_profiles).post(modem_profiles::post_profile))
        .route("/api/v1/dataplane/profiles/{index}", axum::routing::delete(modem_profiles::delete_profile))
        .route("/api/v1/dataplane/config", post(post_config))
        .route("/api/v1/dataplane/reconnect", post(post_reconnect))
        .route("/api/v1/dataplane/phy-capacity", get(super::phy_capacity::get_phy_capacity))
        .route("/api/v1/dataplane/phy-capacity/stream", get(super::phy_capacity::stream_phy_capacity))
        .route("/api/v1/dataplane/rrc-wake", post(super::phy_capacity::post_rrc_wake))
}


pub(crate) fn validate_unicast_mac(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(format!("invalid MAC address {raw:?} (expected xx:xx:xx:xx:xx:xx)"));
    }
    let mut octets = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        octets[i] = u8::from_str_radix(p, 16).map_err(|_| format!("invalid MAC octet {p:?}"))?;
    }
    if octets == [0; 6] {
        return Err("MAC address cannot be 00:00:00:00:00:00".into());
    }
    if octets == [0xff; 6] {
        return Err("MAC address cannot be broadcast ff:ff:ff:ff:ff:ff".into());
    }
    if (octets[0] & 0x01) != 0 {
        return Err("MAC address must be unicast (multicast bit is set)".into());
    }
    Ok(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    ))
}

pub(crate) fn validate_ippt_dev_type(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    if matches!(norm.as_str(), "eth0" | "eth1" | "usb" | "any") {
        return Ok(norm);
    }
    Err(format!("invalid ipptDevType {raw:?} (expected eth0, eth1, usb, or any)"))
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppliedCfgSig {
    pub(super) iface: String,
    pub(super) mux_id: u8,
    pub(super) ep_type: u32,
    pub(super) ep_iface_id: u32,
    pub(super) profile_index: u8,
    pub(super) ip_family: IpFamily,
    pub(super) route_table: u32,
    pub(super) ippt: bool,
    pub(super) ippt_mac: Option<String>,
    pub(super) ippt_dev_type: String,
    pub(super) ippt_skip_nat: bool,
    pub(super) ippt_vlan: u16,
    pub(super) manage_dns: bool,
    pub(super) ipv6_prefix_sharing: bool,
    pub(super) flow_offload: bool,
    pub(super) preserve_ipa_offload: bool,
    pub(super) dmz_ip: Option<String>,
}

impl From<&DataplaneConfig> for AppliedCfgSig {
    fn from(c: &DataplaneConfig) -> Self {
        Self {
            iface: c.iface.clone(),
            mux_id: c.mux_id,
            ep_type: c.ep_type,
            ep_iface_id: c.ep_iface_id,
            profile_index: c.profile_index,
            ip_family: c.ip_family,
            route_table: c.route_table,
            ippt: c.ippt,
            ippt_mac: c.ippt_mac.clone(),
            ippt_dev_type: c.ippt_dev_type.clone(),
            ippt_skip_nat: c.ippt_skip_nat,
            ippt_vlan: c.ippt_vlan,
            manage_dns: c.manage_dns,
            ipv6_prefix_sharing: c.ipv6_prefix_sharing,
            flow_offload: c.flow_offload,
            // Only part of the signature while flow offload is requested (it gates it).
            preserve_ipa_offload: c.flow_offload && c.preserve_ipa_offload,
            dmz_ip: c.dmz_ip.clone(),
        }
    }
}

/// True when a config change requires tearing down and restarting the active QMI WDS
/// bearer session(s) (APN profile index, IP family, interface, mux ID, or endpoint changed).
/// Identifies the session a configuration starts: the fields
/// [`bearer_restart_needed`] compares.
pub(super) fn bearer_id(c: &DataplaneConfig) -> String {
    format!(
        "{}/{}/{}/{}/{}/{:?}",
        c.iface, c.mux_id, c.ep_type, c.ep_iface_id, c.profile_index, c.ip_family
    )
}

pub(crate) fn bearer_restart_needed(prev: Option<&AppliedCfgSig>, cur: &AppliedCfgSig) -> bool {
    let Some(p) = prev else {
        return false;
    };
    p.profile_index != cur.profile_index
        || p.ip_family != cur.ip_family
        || p.iface != cur.iface
        || p.mux_id != cur.mux_id
        || p.ep_type != cur.ep_type
        || p.ep_iface_id != cur.ep_iface_id
}


/// A watched supervisor refreshes kernel telemetry every pass (15 s; a start
/// attempt can stretch one to ~30 s). Older than this, the request collects it.
pub(super) const STATUS_KERNEL_CACHE_MAX_AGE_SECS: u64 = 45;

pub(super) async fn get_status() -> Response {
    let h = hub();
    let cfg = h.config.read().await.clone();
    let mut snap = DataplaneSnapshot::clone(&*h.snapshot.read().await);
    // The supervisor refreshes kernel telemetry every pass while someone is
    // looking (this request counts); serve that copy. Recompute (sysfs/procfs
    // reads plus a /proc walk) only when the last collection is too old: the
    // first request after an idle stretch, or a stalled supervisor.
    let now_mono = crate::state::mono_ms();
    STATUS_REQUEST_AT_MS.store(now_mono.max(1), Ordering::Relaxed);
    let kernel_at = KERNEL_TELEMETRY_AT_MS.load(Ordering::Relaxed);
    let kernel_stale = kernel_at == 0
        || now_mono.saturating_sub(kernel_at) > STATUS_KERNEL_CACHE_MAX_AGE_SECS * 1000;
    if kernel_stale || now_secs().saturating_sub(snap.updated_at) > STATUS_KERNEL_CACHE_MAX_AGE_SECS {
        let tw = h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()).clone();
        snap.kernel = collect_kernel_telemetry_async(cfg.kernel_tuning, tw, Some(cfg.iface.clone()), None).await;
    }
    snap.ipa_cli_present = Path::new(&crate::paths::p("/usr/bin/ipa")).exists();
    snap.sfe_loaded = is_sfe_loaded();
    snap.lan_ra = lan_ra::status();
    Json(serde_json::json!({
        "status": "ok",
        "config": cfg,
        "snapshot": snap,
    }))
    .into_response()
}

pub fn validate_full_config(next: &DataplaneConfig) -> Result<(), String> {
    netlink::validate_managed_iface(next.iface.trim())?;
    if !(1..=254).contains(&next.mux_id) {
        return Err("muxId must be between 1 and 254".into());
    }
    if !(1..=16).contains(&next.ep_type) {
        return Err("epType must be between 1 and 16".into());
    }
    if !(1..=32).contains(&next.ep_iface_id) {
        return Err("epIfaceId must be between 1 and 32".into());
    }
    if !(1..=24).contains(&next.profile_index) {
        return Err("profileIndex must be between 1 and 24".into());
    }
    netlink::validate_managed_table(next.route_table)?;
    if let Some(mac) = next.ippt_mac.as_deref() {
        validate_unicast_mac(mac)?;
    }
    validate_ippt_dev_type(&next.ippt_dev_type)?;
    if next.ippt_vlan > 4094 {
        return Err("ipptVlan must be between 0 and 4094".into());
    }
    // `ippt` with no `ippt_mac` is valid in every mode: it is how the LAN panel's
    // MAC "auto" (learn the first downstream client) is stored.
    Ok(())
}

/// Synchronize `dataplane.json`'s `ippt` / `ippt_mac` into `network.json`
/// and immediately re-apply `firewall_nft` when enabled.
async fn sync_ippt_to_network_and_firewall(ippt: bool, ippt_mac: Option<&str>) -> Vec<String> {
    let mut warns = Vec::new();
    let want_mac = ippt_mac
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "auto".into());
    let mut net = super::dhcp_lan::load_network_config();
    if net.ippt.enabled != ippt || !net.ippt.mac.trim().eq_ignore_ascii_case(&want_mac) {
        net.ippt.enabled = ippt;
        net.ippt.mac = want_mac;
        if let Ok(Err(e)) =
            crate::paths::spawn_blocking(move || super::dhcp_lan::save_network_config(&net)).await
        {
            warns.push(format!("sync network.json ippt failed: {e}"));
        }
    }
    let fw = super::firewall_nft::load_firewall_config();
    if fw.enabled {
        let mut rt = super::firewall_nft::current_runtime_context();
        rt.ippt_active = ippt;
        if let Err(e) = super::firewall_nft::apply_firewall_atomic(&fw, rt).await {
            warns.push(format!("firewall ippt sync warning: {e}"));
        }
    }
    warns
}

pub async fn apply_config_from_backup(app: &AppState, mut next: DataplaneConfig) -> Result<(), String> {
    next.iface = next.iface.trim().to_string();
    if let Some(mac) = next.ippt_mac.take() {
        let m = mac.trim();
        if !m.is_empty() {
            next.ippt_mac = Some(validate_unicast_mac(m)?);
        }
    }
    next.ippt_dev_type = validate_ippt_dev_type(&next.ippt_dev_type)?;
    validate_full_config(&next)?;

    let h = hub();
    let prev = h.config.read().await.clone();
    let next_to_save = next.clone();
    crate::paths::spawn_blocking(move || save_config(&next_to_save))
        .await
        .map_err(|e| format!("save dataplane config task panicked: {e}"))?
        .map_err(|e| format!("save dataplane config: {e}"))?;
    if next.dmz_ip != prev.dmz_ip {
        super::firewall_nft::set_dmz(next.dmz_ip.clone()).await?;
    }
    if next.kernel_tuning != prev.kernel_tuning || next.iface != prev.iface {
        let iface_s = next.iface.clone();
        let kt = next.kernel_tuning;
        let warns = tokio::task::spawn_blocking(move || apply_kernel_tuning(kt, Some(&iface_s)))
            .await
            .unwrap_or_default();
        *h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()) = warns;
    }
    if next.sfe_fastpath != prev.sfe_fastpath
        || (next.sfe_fastpath
            && (next.preserve_ipa_offload != prev.preserve_ipa_offload || next.ippt != prev.ippt))
    {
        let _ = reconcile_sfe_fastpath_with_guard(
            next.sfe_fastpath,
            !next.sfe_fastpath,
            next.preserve_ipa_offload,
            next.ippt,
        )
        .await;
    }
    *h.config.write().await = next.clone();
    if next.ippt != prev.ippt || next.ippt_mac != prev.ippt_mac {
        let _ = sync_ippt_to_network_and_firewall(next.ippt, next.ippt_mac.as_deref()).await;
    }
    if next.mode == DataplaneMode::Native {
        mark_native_configured(&h);
    }
    h.wake.notify_one();
    app.push_daemon_log(format!(
        "dataplane: config restored (mode={}, iface={}, profile={}, tuning={})",
        next.mode.as_str(),
        next.iface,
        next.profile_index,
        next.kernel_tuning.as_str(),
    ));
    Ok(())
}

pub(super) async fn get_profiles() -> Response {
    let h = hub();
    let snap = h.snapshot.read().await;
    Json(serde_json::json!({
        "status": "ok",
        "source": snap.profiles_source,
        "profiles": snap.profiles,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigReq {
    #[serde(default)]
    pub mode: Option<DataplaneMode>,
    #[serde(default)]
    pub iface: Option<String>,
    #[serde(default)]
    pub mux_id: Option<u8>,
    #[serde(default)]
    pub ep_type: Option<u32>,
    #[serde(default)]
    pub ep_iface_id: Option<u32>,
    #[serde(default)]
    pub profile_index: Option<u8>,
    #[serde(default)]
    pub ip_family: Option<IpFamily>,
    #[serde(default)]
    pub route_table: Option<u32>,
    #[serde(default)]
    pub ippt: Option<bool>,
    #[serde(default)]
    pub ippt_mac: Option<String>,
    #[serde(default)]
    pub ippt_dev_type: Option<String>,
    #[serde(default)]
    pub ippt_skip_nat: Option<bool>,
    #[serde(default)]
    pub ippt_vlan: Option<u16>,
    #[serde(default)]
    pub manage_dns: Option<bool>,
    #[serde(default)]
    pub ipv6_prefix_sharing: Option<bool>,
    #[serde(default)]
    pub preserve_ipa_offload: Option<bool>,
    #[serde(default)]
    pub kernel_tuning: Option<KernelTuningProfile>,
    #[serde(default)]
    pub sfe_fastpath: Option<bool>,
    #[serde(default)]
    pub flow_offload: Option<bool>,
    #[serde(default)]
    pub dmz_ip: Option<String>,
    #[serde(default)]
    pub confirm: Option<String>,
}

pub(super) async fn post_config(
    State(ctx): State<HttpCtx>,
    Json(req): Json<ConfigReq>,
) -> Response {
    let h = hub();
    let _cfg_guard = super::CONFIG_PUBLISH_LOCK.lock().await;
    let prev = h.config.read().await.clone();
    let mut next = prev.clone();
    let iface_updated = req.iface.is_some();
    let explicit_mux = req.mux_id.is_some();

    if let Some(m) = req.mode {
        next.mode = m;
    }
    if let Some(iface) = req.iface {
        let iface = iface.trim().to_string();
        if let Err(e) = netlink::validate_managed_iface(&iface) {
            return bad(e);
        }
        next.iface = iface;
    }
    if let Some(mux) = req.mux_id {
        if !(1..=254).contains(&mux) {
            return bad("muxId must be between 1 and 254");
        }
        next.mux_id = mux;
    }
    if iface_updated && !explicit_mux {
        let links = h.snapshot.read().await.links.clone();
        if let Some(link) = netlink::resolve_rmnet_link(&links, &next.iface, next.mux_id)
            && let Some(m) = link.rmnet_mux_id
            && (1..=254).contains(&m)
        {
            next.mux_id = m as u8;
        }
    }
    if (next.mux_id != prev.mux_id || next.iface != prev.iface)
        && let Some(slice) = super::multipdn::slice_using(next.mux_id, &next.iface)
    {
        return bad(format!("The VLAN slice {slice} uses this mux ID. Give the slice another one first."));
    }
    if let Some(ept) = req.ep_type {
        if !(1..=16).contains(&ept) {
            return bad("epType must be between 1 and 16");
        }
        next.ep_type = ept;
    }
    if let Some(epi) = req.ep_iface_id {
        if !(1..=32).contains(&epi) {
            return bad("epIfaceId must be between 1 and 32");
        }
        next.ep_iface_id = epi;
    }
    if let Some(pidx) = req.profile_index {
        if !(1..=24).contains(&pidx) {
            return bad("profileIndex must be between 1 and 24");
        }
        next.profile_index = pidx;
    }
    if let Some(fam) = req.ip_family {
        next.ip_family = fam;
    }
    if let Some(tbl) = req.route_table {
        if let Err(e) = netlink::validate_managed_table(tbl) {
            return bad(e);
        }
        next.route_table = tbl;
    }
    if let Some(ippt) = req.ippt {
        next.ippt = ippt;
    }
    if let Some(ref mac) = req.ippt_mac {
        let m = mac.trim();
        if m.is_empty() || m.eq_ignore_ascii_case("auto") {
            next.ippt_mac = None;
        } else {
            match validate_unicast_mac(mac) {
                Ok(norm) => next.ippt_mac = Some(norm),
                Err(e) => return bad(e),
            }
        }
    }
    if let Some(ref dt) = req.ippt_dev_type {
        match validate_ippt_dev_type(dt) {
            Ok(norm) => next.ippt_dev_type = norm,
            Err(e) => return bad(e),
        }
    }
    if let Some(sn) = req.ippt_skip_nat {
        next.ippt_skip_nat = sn;
    }
    if let Some(vlan) = req.ippt_vlan {
        if vlan > 4094 {
            return bad("ipptVlan must be between 0 and 4094");
        }
        next.ippt_vlan = vlan;
    }
    if let Some(md) = req.manage_dns {
        next.manage_dns = md;
    }
    if let Some(v6s) = req.ipv6_prefix_sharing {
        next.ipv6_prefix_sharing = v6s;
    }
    if let Some(ipa) = req.preserve_ipa_offload {
        next.preserve_ipa_offload = ipa;
    }
    if let Some(kt) = req.kernel_tuning {
        next.kernel_tuning = kt;
    }
    if let Some(sfe) = req.sfe_fastpath {
        next.sfe_fastpath = sfe;
    }
    if let Some(fo) = req.flow_offload {
        next.flow_offload = fo;
    }
    if let Some(ref dmz) = req.dmz_ip {
        let trimmed = dmz.trim();
        if trimmed.is_empty() {
            next.dmz_ip = None;
        } else {
            let ip = match trimmed.parse::<std::net::Ipv4Addr>() {
                Ok(ip) if !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_loopback() && !ip.is_multicast() => ip,
                _ => return bad(format!("invalid dmzIp {trimmed:?} (expected unicast IPv4 host address)")),
            };
            next.dmz_ip = Some(ip.to_string());
        }
    }

    // Without a MAC the downstream client is learnt ("auto"). That has to be
    // asked for, here or earlier in the LAN panel (stored as ippt without a
    // MAC); a request must not end up there by leaving the MAC out.
    let auto_mac = (prev.ippt && prev.ippt_mac.is_none())
        || req.ippt_mac.as_deref().is_some_and(|m| m.trim().eq_ignore_ascii_case("auto"));
    if next.mode == DataplaneMode::Native && next.ippt && next.ippt_mac.is_none() && !auto_mac {
        return bad("ipptMac is required when enabling IP Passthrough in native mode");
    }

    if next.mode == DataplaneMode::Native && prev.mode != DataplaneMode::Native
        && let Err(r) = require_confirm(
            req.confirm.as_deref(),
            CONFIRM_NATIVE,
            "Switching to native Rust QMI + Netlink mode stops QCMAP/netmgrd and takes direct control of the cellular data bearer while keeping IPA offload enabled.",
        )
    {
        return r;
    }

    if next.dmz_ip != prev.dmz_ip
        && let Err(e) = super::firewall_nft::set_dmz(next.dmz_ip.clone()).await
    {
        return server(format!("the DMZ host was not set: {e}"));
    }

    let next_to_save = next.clone();
    match crate::paths::spawn_blocking(move || save_config(&next_to_save)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return server(format!("save dataplane config: {e}")),
        Err(e) => return server(format!("save dataplane config task panicked: {e}")),
    }
    if next.kernel_tuning != prev.kernel_tuning || (next.iface != prev.iface && next.kernel_tuning == KernelTuningProfile::HighThroughput) {
        let iface_s = next.iface.clone();
        let kt = next.kernel_tuning;
        let warns = tokio::task::spawn_blocking(move || apply_kernel_tuning(kt, Some(&iface_s)))
            .await
            .unwrap_or_default();
        *h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()) = warns;
    }
    let sfe_warns = if next.sfe_fastpath != prev.sfe_fastpath
        || (next.sfe_fastpath
            && (next.preserve_ipa_offload != prev.preserve_ipa_offload || next.ippt != prev.ippt))
    {
        reconcile_sfe_fastpath_with_guard(
            next.sfe_fastpath,
            !next.sfe_fastpath,
            next.preserve_ipa_offload,
            next.ippt,
        )
        .await
    } else {
        Vec::new()
    };
    *h.config.write().await = next.clone();
    super::update_reconnect_context_for_config(&next);
    let ippt_warns = if next.ippt != prev.ippt || next.ippt_mac != prev.ippt_mac {
        sync_ippt_to_network_and_firewall(next.ippt, next.ippt_mac.as_deref()).await
    } else {
        Vec::new()
    };
    if next.mode == DataplaneMode::Native {
        mark_native_configured(&h);
    }
    drop(_cfg_guard);
    h.wake.notify_one();

    ctx.app.push_daemon_log(format!(
        "dataplane: config updated (mode={}, iface={}, profile={}, tuning={}, sfe={})",
        next.mode.as_str(),
        next.iface,
        next.profile_index,
        next.kernel_tuning.as_str(),
        next.sfe_fastpath,
    ));
    ctx.app.audit.event(
        "dataplane",
        "config",
        format!(
            "mode={} iface={} profile={} tuning={} sfe={}",
            next.mode.as_str(),
            next.iface,
            next.profile_index,
            next.kernel_tuning.as_str(),
            next.sfe_fastpath,
        ),
    );

    let mut snap = DataplaneSnapshot::clone(&*h.snapshot.read().await);
    snap.warnings.extend(sfe_warns);
    snap.warnings.extend(ippt_warns);
    let tw = h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()).clone();
    snap.kernel = collect_kernel_telemetry_async(next.kernel_tuning, tw, Some(next.iface.clone()), None).await;
    snap.ipa_cli_present = Path::new(&crate::paths::p("/usr/bin/ipa")).exists();
    snap.sfe_loaded = is_sfe_loaded();
    snap.lan_ra = lan_ra::status();
    Json(serde_json::json!({
        "status": "ok",
        "config": next,
        "snapshot": snap,
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReconnectReq {
    #[serde(default)]
    pub family: Option<String>,
}

pub(super) async fn post_reconnect(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req: ReconnectReq = match crate::vpn::parse_optional_json(&headers, &body) {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    let family = req.family.as_deref().unwrap_or("all").trim();
    if !matches!(family, "all" | "ipv4" | "ipv6") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "status": "error",
                "error": "family must be one of: all, ipv4, ipv6",
            })),
        )
            .into_response();
    }

    let h = hub();
    let cfg = h.config.read().await.clone();
    if cfg.mode == DataplaneMode::Coexist {
        return crate::admin::conflict("In coexist mode the modem's own connection manager runs the session, so CellCore cannot reconnect it");
    }
    let fam = ReconnectFamilies::parse(family);
    let _ = enqueue_native_reconnect_with_progress(fam).await;
    let mode = cfg.mode;
    ctx.app.audit.event(
        "dataplane",
        "reconnect",
        format!("mode={} family={family}", mode.as_str()),
    );
    Json(serde_json::json!({
        "status": "ok",
        "mode": mode,
        "family": family,
        "triggered": true,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sync_ippt_from_dataplane_updates_network_json() {
        let sbx = crate::paths::TestSandbox::new("dataplane-config-ippt-sync");
        sbx.write(
            super::firewall_nft::FIREWALL_CONFIG_PATH,
            r#"{"enabled":false}"#,
        );
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let warns = sync_ippt_to_network_and_firewall(true, Some("02:AA:BB:CC:DD:FF")).await;
                assert!(warns.is_empty(), "{warns:?}");
                let net = super::dhcp_lan::load_network_config();
                assert!(net.ippt.enabled);
                assert_eq!(net.ippt.mac, "02:aa:bb:cc:dd:ff");

                let warns2 = sync_ippt_to_network_and_firewall(false, None).await;
                assert!(warns2.is_empty(), "{warns2:?}");
                let net2 = super::dhcp_lan::load_network_config();
                assert!(!net2.ippt.enabled);
                assert_eq!(net2.ippt.mac, "auto");
            })
            .await;
    }
}
