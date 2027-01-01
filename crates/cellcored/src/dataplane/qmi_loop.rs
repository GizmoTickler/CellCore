use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use tokio::sync::mpsc;

use crate::{
    auth::now_secs,
    netlink,
    qmi::{
        self, QmiError, QmiIndication, SVC_DMS, SVC_NAS, SVC_UIM, SVC_WDA, SVC_WDS, dms, nas,
        qrtr::{QrtrBus, QrtrBusEvent, QrtrServiceClient},
        uim, wda,
        wds::{
            self, PktConnStatus, StartParams, WDS_PKT_SRVC_STATUS_IND, WdsRuntimeSettings,
        },
    },
    state::AppState,
};

use super::*;

pub(super) fn persist_native_handoff_state(nh: &NativeHandles, cfg: &DataplaneConfig, active: bool) {
    let _state_guard = NATIVE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut st = load_persisted_native_state_locked().unwrap_or_default();
    st.native_active = active;
    st.vendor_daemons_stopped = nh.vendor_daemons_stopped;
    st.mwan3_stopped = nh.mwan3_stopped;
    st.iface = nh.last_resolved_iface.clone().or_else(|| Some(cfg.iface.clone()));
    st.route_table = Some(
        nh.last_applied_sig
            .as_ref()
            .map(|s| s.route_table)
            .unwrap_or(cfg.route_table),
    );
    st.created_rmnet_iface = nh.created_rmnet_iface.clone();
    st.saved_resolv = nh.saved_resolv.clone();
    st.ippt_dnsmasq_active = nh.ippt_dnsmasq_active;
    st.ipa_ippt_active = nh.ipa_ippt_active;
    st.ipa_ippt_dev_type = Some(cfg.ippt_dev_type.clone());
    st.ipa_ippt_vlan = cfg.ippt_vlan;
    st.ipa_v6_sharing_active = nh.ipa_v6_sharing_prefix.is_some();
    st.ipa_v6_sharing_prefix = nh.ipa_v6_sharing_prefix.clone();
    st.ippt_armed = nh.ippt_armed.clone();
    let conn_mono = NATIVE_CONNECTED_SINCE.load(Ordering::Acquire);
    st.connected_since_epoch = if active && conn_mono > 0 {
        native_wan_uptime_secs().map(|up| now_secs().saturating_sub(up))
    } else {
        None
    };
    st.bearer_id = Some(super::config::bearer_id(cfg));
    st.last_v4_ip = nh.last_v4_ip.clone().or_else(|| nh.last_applied_v4_ip.clone());
    st.last_v6_ip = nh.last_v6_ip.clone().or_else(|| nh.last_applied_v6_ip.clone());
    if !st.native_active
        && !st.vendor_daemons_stopped
        && !st.mwan3_stopped
        && st.baseline_sysctls.is_empty()
        && st.baseline_irq_affinities.is_empty()
        && st.baseline_ethtool_features.is_empty()
    {
        clear_persisted_native_state_locked();
    } else {
        let _ = save_persisted_native_state_locked(&st);
    }
}


pub(super) struct NativeHandles {
    pub(super) v4_client: Option<Arc<QrtrServiceClient>>,
    pub(super) v6_client: Option<Arc<QrtrServiceClient>>,
    pub(super) v4_handle: Option<u32>,
    pub(super) v6_handle: Option<u32>,
    pub(super) last_v4_ip: Option<String>,
    pub(super) last_v6_ip: Option<String>,
    pub(super) last_v6_key: Option<(String, u8)>,
    /// Preserved across disconnect, reconnect, and SSR so stale WAN conntrack
    /// entries and odhcpd prefixes are always evicted when the bearer returns.
    pub(super) last_applied_v4_ip: Option<String>,
    pub(super) last_applied_v6_ip: Option<String>,
    pub(super) last_applied_v6_key: Option<(String, u8)>,
    pub(super) prev_v6_prefix: Option<Ipv6Addr>,
    /// Last timestamp a pure-Rust RFC 7278 RA was multicast on `br-lan` (Yocto fallback when `odhcpd` is absent).
    pub(super) v4_usable: Option<bool>,
    pub(super) v6_usable: Option<bool>,
    pub(super) v4_probe_failures: u8,
    pub(super) v6_probe_failures: u8,
    /// When the current failure streak of a family began (valid while its failure count is non-zero).
    pub(super) v4_first_failure_ms: u64,
    pub(super) v6_first_failure_ms: u64,
    pub(super) last_liveness_probe_ms: u64,
    pub(super) last_wds_stats_ms: u64,
    pub(super) wds_tx_drops: Option<u32>,
    pub(super) wds_rx_drops: Option<u32>,
    pub(super) wds_tx_overflows: Option<u32>,
    pub(super) wds_rx_overflows: Option<u32>,
    pub(super) last_link_mtu: u32,
    pub(super) last_applied_sig: Option<AppliedCfgSig>,
    pub(super) last_resolved_iface: Option<String>,
    pub(super) applied_dns: Vec<String>,
    pub(super) saved_resolv: Option<SavedResolvSnapshot>,
    pub(super) v6_dns_routes: Vec<Ipv6Addr>,
    pub(super) ippt_host_ip: Option<Ipv4Addr>,
    pub(super) ippt_dnsmasq_active: bool,
    pub(super) ippt_proxy_arp_active: bool,
    pub(super) ipa_ippt_active: bool,
    pub(super) ipa_ippt_mac: Option<String>,
    pub(super) ipa_v6_sharing_prefix: Option<String>,
    pub(super) ippt_armed: Option<ippt_offload::Armed>,
    pub(super) offload_deaf_logged: bool,
    pub(super) created_rmnet_iface: Option<String>,
    pub(super) mwan3_stopped: bool,
    pub(super) native_nat: Option<NativeNatState>,
    pub(super) v4_backoff: ReconnectBackoff,
    pub(super) v6_backoff: ReconnectBackoff,
    pub(super) v4_next_retry_ms: u64,
    pub(super) v6_next_retry_ms: u64,
    pub(super) v4_last_error: Option<String>,
    pub(super) v6_last_error: Option<String>,
    pub(super) netlink_backoff: ReconnectBackoff,
    pub(super) vendor_daemons_stopped: bool,
    /// Bumped whenever a family gets a new WDS session; liveness verdicts carry the
    /// value they were measured against so a stale verdict never hits a new bearer.
    pub(super) v4_session: u64,
    pub(super) v6_session: u64,
    pub(super) v4_zombie_pending: bool,
    pub(super) v6_zombie_pending: bool,
    /// Interface for which fw4 rejected the persistent include (not retried until it changes).
    pub(super) fw4_include_refused_for: Option<String>,
    /// Kernel tuning was last applied for this interface (skip re-running it on reconnects).
    pub(super) last_tuned_iface: Option<String>,
    /// Families whose address/route an external actor removed; re-applied on the next pass.
    pub(super) force_reapply_v4: bool,
    pub(super) force_reapply_v6: bool,
    pub(super) last_drift_reapply_ms: u64,
    /// Monotonic deadline at which a rate-limited drift must be looked at again (0 = none).
    pub(super) drift_recheck_at_ms: u64,
    pub(super) netlink_drift_reapplies: u64,
    /// Monotonic timestamp (ms) when all native WDS sessions last went disconnected (0 = connected or initial).
    pub(super) last_disconnected_ms: u64,
    pub(super) indicated: IndicationStamps,
}

impl NativeHandles {
    pub(super) fn new() -> Self {
        Self {
            v4_client: None,
            v6_client: None,
            v4_handle: None,
            v6_handle: None,
            last_v4_ip: None,
            last_v6_ip: None,
            last_v6_key: None,
            last_applied_v4_ip: None,
            last_applied_v6_ip: None,
            last_applied_v6_key: None,
            prev_v6_prefix: None,
            v4_usable: None,
            v6_usable: None,
            v4_probe_failures: 0,
            v6_probe_failures: 0,
            v4_first_failure_ms: 0,
            v6_first_failure_ms: 0,
            last_liveness_probe_ms: 0,
            last_wds_stats_ms: 0,
            wds_tx_drops: None,
            wds_rx_drops: None,
            wds_tx_overflows: None,
            wds_rx_overflows: None,
            last_link_mtu: 1500,
            last_applied_sig: None,
            last_resolved_iface: None,
            applied_dns: Vec::new(),
            saved_resolv: None,
            v6_dns_routes: Vec::new(),
            ippt_host_ip: None,
            ippt_dnsmasq_active: false,
            ippt_proxy_arp_active: false,
            ipa_ippt_active: false,
            ipa_ippt_mac: None,
            ipa_v6_sharing_prefix: None,
            ippt_armed: None,
            offload_deaf_logged: false,
            created_rmnet_iface: None,
            mwan3_stopped: false,
            native_nat: None,
            v4_backoff: ReconnectBackoff::new(),
            v6_backoff: ReconnectBackoff::new(),
            v4_next_retry_ms: 0,
            v6_next_retry_ms: 0,
            v4_last_error: None,
            v6_last_error: None,
            netlink_backoff: ReconnectBackoff::new(),
            vendor_daemons_stopped: false,
            v4_session: 0,
            v6_session: 0,
            v4_zombie_pending: false,
            v6_zombie_pending: false,
            fw4_include_refused_for: None,
            last_tuned_iface: None,
            force_reapply_v4: false,
            force_reapply_v6: false,
            last_drift_reapply_ms: 0,
            drift_recheck_at_ms: 0,
            netlink_drift_reapplies: 0,
            last_disconnected_ms: 0,
            indicated: IndicationStamps::default(),
        }
    }

    pub(super) fn has_native_state(&self) -> bool {
        self.v4_client.is_some()
            || self.v6_client.is_some()
            || self.last_applied_sig.is_some()
            || self.created_rmnet_iface.is_some()
            || self.native_nat.is_some()
            || self.ippt_dnsmasq_active
    }
}


pub(super) async fn ensure_native_rmnet_link(
    state: &AppState,
    cfg: &DataplaneConfig,
    nh: &mut NativeHandles,
    warnings: &mut Vec<String>,
) {
    if let Some(prev_iface) = nh.created_rmnet_iface.clone()
        && prev_iface != cfg.iface
        && nh.last_resolved_iface.as_deref() != Some(prev_iface.as_str())
    {
        let del_iface = prev_iface.clone();
        if let Ok(Ok(())) =
            tokio::task::spawn_blocking(move || netlink::delete_rmnet_link(&del_iface)).await
        {
            state.push_daemon_log(format!(
                "dataplane: deleted previously created rmnet link {prev_iface}"
            ));
        }
        nh.created_rmnet_iface = None;
    }

    let iface = cfg.iface.clone();
    let mux_id = cfg.mux_id;
    let high_tput = cfg.kernel_tuning == KernelTuningProfile::HighThroughput;
    let can_upgrade_txq = nh.v4_client.is_none() && nh.v6_client.is_none();
    let res = tokio::task::spawn_blocking(move || {
        let links = netlink::list_links()?;
        if let Some(existing) = netlink::resolve_rmnet_link(&links, &iface, mux_id) {
            let tx1_sysfs = crate::paths::p(&format!("/sys/class/net/{}/queues/tx-1", existing.name));
            let needs_txq_upgrade = can_upgrade_txq
                && existing.kind.as_deref() == Some("rmnet")
                && !Path::new(&tx1_sysfs).exists()
                && Path::new(&crate::paths::p(&format!("/sys/class/net/{}/queues/tx-0", existing.name))).exists();
            if !needs_txq_upgrade {
                return Ok::<_, String>(None);
            }
            let _ = netlink::delete_rmnet_link(&existing.name);
        }
        let (link, created) = netlink::create_rmnet_link("rmnet_ipa0", &iface, u16::from(mux_id))?;
        if created && high_tput {
            apply_iface_rps_high_throughput(&link.name);
        }
        Ok(Some((link, created)))
    })
    .await;

    match res {
        Ok(Ok(Some((link, created)))) => {
            if created {
                nh.created_rmnet_iface = Some(link.name.clone());
                state.push_daemon_log(format!(
                    "dataplane: created rmnet link {} (mux_id={}, ifindex={}) on rmnet_ipa0",
                    link.name, cfg.mux_id, link.ifindex
                ));
            }
        }
        Ok(Ok(None)) => {}
        Ok(Err(e)) => warnings.push(format!("create rmnet link {}: {e}", cfg.iface)),
        Err(e) => warnings.push(format!("create rmnet link {} task panicked: {e}", cfg.iface)),
    }
}


pub(super) async fn teardown_ipa_and_routes(
    nh: &mut NativeHandles,
    iface: &str,
    prev: &AppliedCfgSig,
    tear_v4: bool,
    tear_v6: bool,
    warnings: &mut Vec<String>,
) {
    let table = prev.route_table;
    if tear_v4 && nh.ipa_ippt_active {
        let args = build_ipa_ippass_disable_args(&prev.ippt_dev_type, prev.ippt_vlan, iface);
        if let Err(e) = run_ipa_cli(&args).await {
            warnings.push(e);
        }
        nh.ipa_ippt_active = false;
        nh.ipa_ippt_mac = None;
        nh.ippt_armed = None;
    }
    if tear_v4
        && (nh.ippt_dnsmasq_active || Path::new(&crate::paths::p(IPPT_DNSMASQ_CONF_PATH)).exists())
    {
        if let Err(e) = remove_ippt_dnsmasq_conf().await {
            warnings.push(e);
        }
        nh.ippt_dnsmasq_active = false;
    }
    if tear_v4 && nh.ippt_proxy_arp_active {
        let proxy_arp = crate::paths::p("/proc/sys/net/ipv4/conf/br-lan/proxy_arp");
        if Path::new(&proxy_arp).exists() {
            let _ = fs::write(&proxy_arp, b"0\n");
        }
        nh.ippt_proxy_arp_active = false;
    }
    if tear_v6 && nh.ipa_v6_sharing_prefix.take().is_some() {
        let args = build_ipa_v6_sharing_disable_args(iface);
        if let Err(e) = run_ipa_cli(&args).await {
            warnings.push(e);
        }
    }

    let dns_v6 = if tear_v6 {
        std::mem::take(&mut nh.v6_dns_routes)
    } else {
        Vec::new()
    };
    let ippt_v4 = if tear_v4 { nh.ippt_host_ip.take() } else { None };
    if !dns_v6.is_empty() || ippt_v4.is_some() {
        let tear_iface = iface.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(links) = netlink::list_links() {
                if !dns_v6.is_empty()
                    && let Some(link) = links.iter().find(|l| l.name == tear_iface)
                {
                    for dst in dns_v6 {
                        let _ = netlink::del_host_route_v6(&tear_iface, link.ifindex, dst, table);
                    }
                }
                if let Some(ip) = ippt_v4
                    && let Some(br) = links.iter().find(|l| l.name == "br-lan")
                {
                    let _ = netlink::del_passthrough_host_route_v4("br-lan", br.ifindex, ip, table);
                }
            }
        })
        .await;
    }
}


/// Undo IPA, host-route and (optionally) DNS state of the last apply. `keep_nat` leaves
/// NAT, MSS clamp and the forward-accept rule in place: used when the bearer stays up
/// and the same pass re-applies them, so LAN traffic never sees a window without them.
pub(super) async fn teardown_ipa_and_dns(
    nh: &mut NativeHandles,
    cfg: &DataplaneConfig,
    restore_dns: bool,
    keep_nat: bool,
    warnings: &mut Vec<String>,
) {
    if !keep_nat {
        teardown_native_nat(nh, warnings).await;
    }

    let prev = nh
        .last_applied_sig
        .take()
        .unwrap_or_else(|| AppliedCfgSig::from(cfg));
    let iface = nh.last_resolved_iface.take().unwrap_or_else(|| prev.iface.clone());

    teardown_ipa_and_routes(nh, &iface, &prev, true, true, warnings).await;

    if restore_dns {
        nh.applied_dns.clear();
        if let Err(e) = restore_native_dns(&mut nh.saved_resolv).await {
            warnings.push(format!("restore native DNS: {e}"));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WdsStopOutcome {
    ConfirmedDisconnected,
    StopUnconfirmed,
}

#[derive(Clone, PartialEq, Eq)]
struct StopGenerationGuard {
    supervisor_id: u64,
    sim_epoch: u64,
    qrtr_ssr: u64,
    ctx: super::BearerContextSig,
}

impl StopGenerationGuard {
    async fn capture(h: &DataplaneHub, bus: Option<&Arc<QrtrBus>>, supervisor_id: u64) -> Self {
        let cfg = h.config.read().await.clone();
        Self {
            supervisor_id,
            sim_epoch: super::current_sim_epoch(),
            qrtr_ssr: bus.map_or(0, |b| b.snapshot().ssr_count),
            ctx: super::BearerContextSig::from(&cfg),
        }
    }

    async fn is_current(&self, h: &DataplaneHub, bus: Option<&Arc<QrtrBus>>) -> bool {
        if h.shutdown_requested.load(Ordering::Acquire) {
            return false;
        }
        if h.supervisor_gen.load(Ordering::Acquire) != self.supervisor_id {
            return false;
        }
        if super::current_sim_epoch() != self.sim_epoch {
            return false;
        }
        if let Some(b) = bus
            && b.snapshot().ssr_count != self.qrtr_ssr
        {
            return false;
        }
        let cfg = h.config.read().await.clone();
        super::BearerContextSig::from(&cfg) == self.ctx
    }
}

/// Issue `WDS_STOP_NETWORK_INTERFACE` and confirm via `get_pkt_srvc_status` (3s
/// deadline) that the session transitioned to `Disconnected`.
pub(super) async fn stop_wds_verified(cli: &QrtrServiceClient, handle: u32) -> WdsStopOutcome {
    if wds::stop_network_interface(cli, handle).await.is_err() {
        return WdsStopOutcome::StopUnconfirmed;
    }
    match tokio::time::timeout(Duration::from_secs(3), wds::get_pkt_srvc_status(cli)).await {
        Ok(Ok(st)) if st.status == PktConnStatus::Disconnected => WdsStopOutcome::ConfirmedDisconnected,
        _ => WdsStopOutcome::StopUnconfirmed,
    }
}

/// Stop runtime handles with generation checks before each stop, between family
/// stops, and before cleanup, confirming disconnected status within 3s.
async fn teardown_native_handles_verified(
    state: &AppState,
    h: &DataplaneHub,
    bus: Option<&Arc<QrtrBus>>,
    supervisor_id: u64,
    nh: &mut NativeHandles,
    cfg: &DataplaneConfig,
    remove_fw4_include: bool,
) -> bool {
    let gen_snap = StopGenerationGuard::capture(h, bus, supervisor_id).await;
    session_hold::release();
    NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
    NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Release);
    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
    set_wds_family_usable(false, None);
    set_wds_family_usable(true, None);
    nh.v4_usable = None;
    nh.v6_usable = None;
    nh.v4_probe_failures = 0;
    nh.v6_probe_failures = 0;
    nh.last_liveness_probe_ms = 0;
    nh.last_wds_stats_ms = 0;
    nh.wds_tx_drops = None;
    nh.wds_rx_drops = None;
    nh.wds_tx_overflows = None;
    nh.wds_rx_overflows = None;
    nh.prev_v6_prefix = None;
    let iface = nh
        .last_resolved_iface
        .clone()
        .or_else(|| nh.last_applied_sig.as_ref().map(|s| s.iface.clone()))
        .unwrap_or_else(|| cfg.iface.clone());
    let table = nh
        .last_applied_sig
        .as_ref()
        .map(|s| s.route_table)
        .unwrap_or(cfg.route_table);

    let mut warnings = Vec::new();
    teardown_ipa_and_dns(nh, cfg, true, false, &mut warnings).await;
    cleanup_orphaned_native_firewall_rules(&mut warnings, remove_fw4_include).await;
    if remove_fw4_include {
        nh.fw4_include_refused_for = None;
    }
    nh.last_tuned_iface = None;
    nh.v4_zombie_pending = false;
    nh.v6_zombie_pending = false;
    nh.force_reapply_v4 = false;
    nh.force_reapply_v6 = false;
    nh.drift_recheck_at_ms = 0;

    let mut all_confirmed = true;
    let mut abort_cleanup = false;
    if let (Some(cli), Some(hdl)) = (nh.v4_client.as_ref(), nh.v4_handle.take()) {
        if gen_snap.is_current(h, bus).await {
            if stop_wds_verified(cli.as_ref(), hdl).await == WdsStopOutcome::StopUnconfirmed {
                all_confirmed = false;
                state.push_daemon_log("dataplane: WDS v4 stop unconfirmed within 3s");
            }
        } else {
            abort_cleanup = true;
        }
    }
    if !abort_cleanup
        && let (Some(cli), Some(hdl)) = (nh.v6_client.as_ref(), nh.v6_handle.take())
    {
        if gen_snap.is_current(h, bus).await {
            if stop_wds_verified(cli.as_ref(), hdl).await == WdsStopOutcome::StopUnconfirmed {
                all_confirmed = false;
                state.push_daemon_log("dataplane: WDS v6 stop unconfirmed within 3s");
            }
        } else {
            abort_cleanup = true;
        }
    }
    nh.v4_client = None;
    nh.v6_client = None;
    nh.last_v4_ip = None;
    nh.last_v6_ip = None;
    nh.last_v6_key = None;
    nh.last_applied_v4_ip = None;
    nh.last_applied_v6_ip = None;
    nh.last_applied_v6_key = None;
    nh.last_link_mtu = 1500;
    nh.last_applied_sig = None;
    nh.last_resolved_iface = None;
    nh.v4_backoff.reset();
    nh.v6_backoff.reset();
    nh.v4_next_retry_ms = 0;
    nh.v6_next_retry_ms = 0;
    nh.v4_last_error = None;
    nh.v6_last_error = None;
    nh.netlink_backoff.reset();

    if !abort_cleanup && gen_snap.is_current(h, bus).await {
        flush_rmnet_stale_state(iface, table).await;
    }

    if let Some(created_iface) = nh.created_rmnet_iface.take() {
        let del = created_iface.clone();
        let _ = tokio::task::spawn_blocking(move || netlink::delete_rmnet_link(&del)).await;
    }
    all_confirmed
}

/// `remove_fw4_include`: false only when native mode restarts the bearer on the same
/// interface, where the validated include is still correct and is kept.
/// Explicit exit teardown retains its single stop attempt without a new 3s read.
pub(super) async fn teardown_native_handles(
    state: &AppState,
    nh: &mut NativeHandles,
    cfg: &DataplaneConfig,
    remove_fw4_include: bool,
) {
    // Nothing may keep the old session alive behind a deliberate disconnect.
    session_hold::release();
    NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
    NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Release);
    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
    set_wds_family_usable(false, None);
    set_wds_family_usable(true, None);
    nh.v4_usable = None;
    nh.v6_usable = None;
    nh.v4_probe_failures = 0;
    nh.v6_probe_failures = 0;
    nh.last_liveness_probe_ms = 0;
    nh.last_wds_stats_ms = 0;
    nh.wds_tx_drops = None;
    nh.wds_rx_drops = None;
    nh.wds_tx_overflows = None;
    nh.wds_rx_overflows = None;
    nh.prev_v6_prefix = None;
    let iface = nh
        .last_resolved_iface
        .clone()
        .or_else(|| nh.last_applied_sig.as_ref().map(|s| s.iface.clone()))
        .unwrap_or_else(|| cfg.iface.clone());
    let table = nh
        .last_applied_sig
        .as_ref()
        .map(|s| s.route_table)
        .unwrap_or(cfg.route_table);

    let mut warnings = Vec::new();
    teardown_ipa_and_dns(nh, cfg, true, false, &mut warnings).await;
    cleanup_orphaned_native_firewall_rules(&mut warnings, remove_fw4_include).await;
    if remove_fw4_include {
        nh.fw4_include_refused_for = None;
    }
    nh.last_tuned_iface = None;
    nh.v4_zombie_pending = false;
    nh.v6_zombie_pending = false;
    nh.force_reapply_v4 = false;
    nh.force_reapply_v6 = false;
    nh.drift_recheck_at_ms = 0;

    if let (Some(cli), Some(hdl)) = (&nh.v4_client, nh.v4_handle.take()) {
        let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
    }
    if let (Some(cli), Some(hdl)) = (&nh.v6_client, nh.v6_handle.take()) {
        let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
    }
    nh.v4_client = None;
    nh.v6_client = None;
    nh.last_v4_ip = None;
    nh.last_v6_ip = None;
    nh.last_v6_key = None;
    nh.last_applied_v4_ip = None;
    nh.last_applied_v6_ip = None;
    nh.last_applied_v6_key = None;
    nh.last_link_mtu = 1500;
    nh.last_applied_sig = None;
    nh.last_resolved_iface = None;
    nh.v4_backoff.reset();
    nh.v6_backoff.reset();
    nh.v4_next_retry_ms = 0;
    nh.v6_next_retry_ms = 0;
    nh.v4_last_error = None;
    nh.v6_last_error = None;
    nh.netlink_backoff.reset();

    flush_rmnet_stale_state(iface, table).await;

    if let Some(created_iface) = nh.created_rmnet_iface.take() {
        let del = created_iface.clone();
        match tokio::task::spawn_blocking(move || netlink::delete_rmnet_link(&del)).await {
            Ok(Ok(())) => {
                state.push_daemon_log(format!(
                    "dataplane: deleted daemon-created rmnet link {created_iface}"
                ));
            }
            Ok(Err(e)) => {
                state.push_daemon_log(format!(
                    "dataplane: delete rmnet link {created_iface}: {e}"
                ));
            }
            Err(e) => {
                state.push_daemon_log(format!(
                    "dataplane: delete rmnet link {created_iface} panicked: {e}"
                ));
            }
        }
    }
}

pub(super) async fn refresh_netlink_into(snap: &mut DataplaneSnapshot, managed_iface: &str) {
    match dump_netlink_filtered(managed_iface).await {
        Ok((links, addrs, routes)) => {
            snap.links = links;
            snap.addrs = addrs;
            snap.routes = routes;
        }
        Err(e) => snap.warnings.push(format!("netlink probe: {e}")),
    }
}

#[derive(Default)]
pub(super) struct ProbeHandles {
    pub(super) dms: Option<Arc<QrtrServiceClient>>,
    pub(super) uim: Option<Arc<QrtrServiceClient>>,
    pub(super) nas: Option<Arc<QrtrServiceClient>>,
    pub(super) wda: Option<Arc<QrtrServiceClient>>,
    pub(super) wds_probe: Option<Arc<QrtrServiceClient>>,
    pub(super) nas_ind_registered: bool,
    /// Last reported failure per probe, so a lasting one is logged once.
    pub(super) uim_error: Option<String>,
    pub(super) nas_ind_error: Option<String>,
    /// Lines for the daemon log, drained by the supervisor after each probe.
    pub(super) log: Vec<String>,
    pub(super) device_mfr: Option<String>,
    pub(super) device_model: Option<String>,
    pub(super) device_rev: Option<String>,
    pub(super) device_imei: Option<String>,
    pub(super) band_capability: Option<dms::BandCapability>,
    pub(super) wda_format: Option<WdaDataFormat>,
    pub(super) wda_ep: Option<(u32, u32)>,
    pub(super) profiles: Vec<WdsProfileSummary>,
    pub(super) profiles_source: Option<String>,
    pub(super) profiles_fetched_at: u64,
}

impl ProbeHandles {
    pub(super) fn clear_on_ssr(&mut self) {
        self.dms = None;
        self.uim = None;
        self.nas = None;
        self.wda = None;
        self.wds_probe = None;
        self.nas_ind_registered = false;
        self.device_mfr = None;
        self.device_model = None;
        self.device_rev = None;
        self.device_imei = None;
        self.band_capability = None;
        self.wda_format = None;
        self.wda_ep = None;
        self.profiles_fetched_at = 0;
    }
}

pub(super) fn is_transport_err(e: &QmiError) -> bool {
    matches!(e, QmiError::Io(_) | QmiError::Timeout | QmiError::Ssr)
}

pub(super) async fn ensure_probe_client(
    slot: &mut Option<Arc<QrtrServiceClient>>,
    bus: &Arc<QrtrBus>,
    service: u32,
    tag: &'static str,
    ind_tx: &mpsc::Sender<QmiIndication>,
    wait: Duration,
) -> Option<Arc<QrtrServiceClient>> {
    if let Some(c) = slot.as_ref().filter(|c| c.is_alive()) {
        return Some(Arc::clone(c));
    }
    *slot = None;
    if let Ok(c) = bus.open_service(service, tag, ind_tx.clone(), wait).await {
        *slot = Some(Arc::clone(&c));
        return Some(c);
    }
    None
}

/// Log a probe's failure when it starts or changes, and its end, not every pass.
pub(super) fn note_probe_error(
    log: &mut Vec<String>,
    what: &str,
    last: &mut Option<String>,
    now: Option<String>,
) {
    if *last == now {
        return;
    }
    log.push(match &now {
        Some(e) => format!("dataplane: {what} failed: {e}"),
        None => format!("dataplane: {what} works again"),
    });
    *last = now;
}

/// Read-only QMI telemetry for the snapshot. Each service has its own client socket,
/// so the five groups run concurrently: a pass costs the slowest group, not their sum.
pub(super) async fn probe_readonly_qmi(
    bus: &Arc<QrtrBus>,
    ind_tx: &mpsc::Sender<QmiIndication>,
    ph: &mut ProbeHandles,
    snap: &mut DataplaneSnapshot,
    cfg: &DataplaneConfig,
) {
    let wait = Duration::from_secs(2);
    let ProbeHandles {
        dms: ph_dms,
        uim: ph_uim,
        nas: ph_nas,
        wda: ph_wda,
        wds_probe: ph_wds,
        nas_ind_registered,
        uim_error,
        nas_ind_error,
        log,
        device_mfr,
        device_model,
        device_rev,
        device_imei,
        band_capability,
        wda_format,
        wda_ep,
        profiles,
        profiles_source,
        profiles_fetched_at,
    } = ph;
    let want_ep = (cfg.ep_type, cfg.ep_iface_id);
    let need_profiles = super::PROFILES_STALE.swap(false, Ordering::AcqRel) || *profiles_fetched_at == 0 || now_secs().saturating_sub(*profiles_fetched_at) >= 600;
    let need_coexist_wds = cfg.mode == DataplaneMode::Coexist;

    let dms_fut = async {
        let mut have_client = false;
        let mut operating_mode = None;
        if let Some(dms_c) = ensure_probe_client(ph_dms, bus, SVC_DMS, "DMS", ind_tx, wait).await {
            have_client = true;
            if device_mfr.is_none() {
                match dms::get_device_mfr(dms_c.as_ref()).await {
                    Ok(mfr) => *device_mfr = Some(mfr),
                    Err(ref e) if is_transport_err(e) => *ph_dms = None,
                    Err(_) => {}
                }
            }
            if ph_dms.is_some() && device_model.is_none() {
                match dms::get_device_model_id(dms_c.as_ref()).await {
                    Ok(mdl) => *device_model = Some(mdl),
                    Err(ref e) if is_transport_err(e) => *ph_dms = None,
                    Err(_) => {}
                }
            }
            if ph_dms.is_some() && device_rev.is_none() {
                match dms::get_device_rev_id(dms_c.as_ref()).await {
                    Ok(rev) => *device_rev = Some(rev),
                    Err(ref e) if is_transport_err(e) => *ph_dms = None,
                    Err(_) => {}
                }
            }
            if ph_dms.is_some() && device_imei.is_none() {
                match dms::get_device_serial_numbers(dms_c.as_ref()).await {
                    Ok(sn) => *device_imei = sn.imei,
                    Err(ref e) if is_transport_err(e) => *ph_dms = None,
                    Err(_) => {}
                }
            }
            if ph_dms.is_some() && band_capability.is_none() {
                match dms::get_band_capability(dms_c.as_ref()).await {
                    Ok(bc) => *band_capability = Some(bc),
                    Err(ref e) if is_transport_err(e) => *ph_dms = None,
                    Err(_) => {}
                }
            }
            if ph_dms.is_some() {
                match dms::get_operating_mode(dms_c.as_ref()).await {
                    Ok(om) => operating_mode = Some(om.as_str().to_string()),
                    Err(ref e) if is_transport_err(e) => *ph_dms = None,
                    Err(_) => {}
                }
            }
        }
        (have_client, operating_mode)
    };
    let uim_fut = async {
        let mut card = None;
        let mut card_err = uim_error.clone();
        if let Some(uim_c) = ensure_probe_client(ph_uim, bus, SVC_UIM, "UIM", ind_tx, wait).await {
            match uim::get_card_status(uim_c.as_ref()).await {
                Ok(cs) => {
                    card = Some(cs);
                    card_err = None;
                }
                Err(e) => {
                    if is_transport_err(&e) {
                        *ph_uim = None;
                    }
                    card_err = Some(e.to_string());
                }
            }
        }
        (card, card_err)
    };
    let nas_fut = async {
        let mut sys_info = None;
        let mut signal = None;
        let mut bands = None;
        let mut cell_loc = None;
        let mut tx_rx = None;
        let mut serving_plmn = None;
        let mut rrc_state = None;
        let mut cqi_info = None;
        let mut lte_cphy_ca = None;
        let mut ind_err = nas_ind_error.clone();
        let nas_was_none = ph_nas.as_ref().filter(|c| c.is_alive()).is_none();
        if let Some(nas_c) = ensure_probe_client(ph_nas, bus, SVC_NAS, "NAS", ind_tx, wait).await {
            if nas_was_none || !*nas_ind_registered {
                let res = nas::register_sig_indications(nas_c.as_ref(), 1, 1).await;
                // A request that got no answer is tried again on the next pass.
                *nas_ind_registered = !matches!(&res, Err(e) if is_transport_err(e));
                ind_err = match res {
                    Ok(None) => None,
                    Ok(Some(e)) => Some(format!("band/CA updates refused: {e}")),
                    Err(e) => Some(e.to_string()),
                };
            }
            match nas::get_sys_info(nas_c.as_ref()).await {
                Ok(sys) => sys_info = Some(sys),
                Err(ref e) if is_transport_err(e) => {
                    *ph_nas = None;
                    *nas_ind_registered = false;
                }
                Err(_) => {}
            }
            if ph_nas.is_some() {
                let is_reg = sys_info.as_ref().is_some_and(|s| s.registered);
                let lte_ps = sys_info.as_ref().is_some_and(|s| s.lte_ps_attached);
                let radio_if = if sys_info.as_ref().is_some_and(|s| s.rat.contains("NR")) {
                    nas::RADIO_IF_NR5G
                } else {
                    nas::RADIO_IF_LTE
                };
                // Multiplex all independent NAS queries concurrently over QRTR
                // (5-8x shorter supervisor pass; one slow RPC no longer serializes the rest).
                let (sig_r, band_r, loc_r, plmn_r, rrc_r, cqi_r, ca_r, txrx_r) = tokio::join!(
                    nas::get_signal_info(nas_c.as_ref()),
                    nas::get_rf_band_info(nas_c.as_ref()),
                    nas::get_cell_location_info(nas_c.as_ref()),
                    async {
                        if is_reg {
                            nas::get_serving_system_plmn(nas_c.as_ref()).await.ok().flatten()
                        } else {
                            None
                        }
                    },
                    async {
                        if is_reg {
                            nas::get_rrc_state(nas_c.as_ref()).await.ok().flatten()
                        } else {
                            None
                        }
                    },
                    async {
                        if is_reg {
                            nas::get_cqi_info(nas_c.as_ref()).await.ok().flatten()
                        } else {
                            None
                        }
                    },
                    async {
                        if is_reg && lte_ps {
                            nas::get_lte_cphy_ca_info(nas_c.as_ref()).await.ok().flatten()
                        } else {
                            None
                        }
                    },
                    nas::get_tx_rx_info(nas_c.as_ref(), radio_if),
                );
                signal = sig_r.ok();
                bands = band_r.ok();
                cell_loc = loc_r.ok();
                serving_plmn = plmn_r;
                rrc_state = rrc_r;
                cqi_info = cqi_r;
                lte_cphy_ca = ca_r;
                tx_rx = txrx_r.ok();
            }
        }
        (
            sys_info,
            signal,
            bands,
            cell_loc,
            tx_rx,
            serving_plmn,
            rrc_state,
            cqi_info,
            lte_cphy_ca,
            ind_err,
        )
    };
    let wda_fut = async {
        if (wda_format.is_none() || *wda_ep != Some(want_ep))
            && let Some(wda_c) = ensure_probe_client(ph_wda, bus, SVC_WDA, "WDA", ind_tx, wait).await
        {
            match wda::get_data_format(wda_c.as_ref(), Some(want_ep)).await {
                Ok(fmt) => {
                    *wda_format = Some(fmt);
                    *wda_ep = Some(want_ep);
                }
                Err(ref e) if is_transport_err(e) => *ph_wda = None,
                Err(_) => {}
            }
        }
    };
    let wds_fut = async {
        let mut pkt_status = None;
        let mut runtime = None;
        if (need_profiles || need_coexist_wds)
            && let Some(wds_c) = ensure_probe_client(ph_wds, bus, SVC_WDS, "WDS_PROBE", ind_tx, wait).await
        {
            if need_coexist_wds {
                match wds::get_pkt_srvc_status(wds_c.as_ref()).await {
                    Ok(st) => pkt_status = Some(st),
                    Err(ref e) if is_transport_err(e) => *ph_wds = None,
                    Err(_) => {}
                }
                if ph_wds.is_some() {
                    runtime = wds::get_runtime_settings(wds_c.as_ref()).await.ok();
                }
            }
            if need_profiles && ph_wds.is_some() {
                match wds::list_profiles(wds_c.as_ref()).await {
                    Ok(p) => {
                        *profiles = p;
                        *profiles_source = Some("qmi-wds".into());
                        *profiles_fetched_at = now_secs();
                    }
                    Err(ref e) if is_transport_err(e) => {
                        *ph_wds = None;
                        *profiles_source = Some(format!("unavailable: {e}"));
                    }
                    Err(e) => {
                        *profiles_source = Some(format!("unavailable: {e}"));
                        *profiles_fetched_at = now_secs();
                    }
                }
            }
        }
        (pkt_status, runtime)
    };

    let (
        (dms_client, operating_mode),
        (card, card_err),
        (sys_info, signal, bands, cell_loc, tx_rx, serving_plmn, rrc_state, cqi_info, lte_cphy_ca, ind_err),
        (),
        (pkt_status, runtime),
    ) = tokio::join!(dms_fut, uim_fut, nas_fut, wda_fut, wds_fut);

    note_probe_error(log, "SIM card status", uim_error, card_err);
    note_probe_error(log, "signal update registration", nas_ind_error, ind_err);
    if dms_client {
        snap.device_rev = ph.device_rev.clone();
    }
    if operating_mode.is_some() {
        snap.operating_mode = operating_mode;
    }
    if card.is_some() {
        snap.uim = card;
    }
    if sys_info.is_some() {
        snap.nas_sys = sys_info;
    }
    if signal.is_some() {
        snap.nas_signal = signal;
    }
    if let Some(bands) = bands {
        snap.nas_bands = bands;
    }
    snap.nas_rrc_state = rrc_state.clone();
    snap.nas_cqi = cqi_info.clone();
    snap.nas_lte_cphy_ca = lte_cphy_ca.clone();
    snap.wda_format = ph.wda_format.clone();
    if let Some(st) = pkt_status {
        snap.wds_v4.state = if st.status == PktConnStatus::Connected {
            "connected"
        } else {
            "observed"
        };
        snap.wds_v4.pkt_status = Some(st);
    }
    if let Some(rt) = runtime {
        if rt.ipv4_addr.is_some() {
            snap.wds_v4.runtime = Some(rt.clone());
        }
        if rt.ipv6_addr.is_some() {
            snap.wds_v6.runtime = Some(rt);
            snap.wds_v6.state = "observed";
        }
    }
    snap.profiles = ph.profiles.clone();
    snap.profiles_source = ph.profiles_source.clone();
    let updated_ms = crate::state::mono_ms();
    snap.qrtr_radio = build_qrtr_radio_snapshot(
        updated_ms,
        snap.qrtr.available,
        snap.operating_mode.as_deref(),
        snap.uim.as_ref(),
        snap.nas_sys.as_ref(),
        snap.nas_signal.as_ref(),
        &snap.nas_bands,
    );
    // Decode primary band with canonical libqmi QmiNasActiveBand table (e.g. 259 -> "n41").
    let prefer_nr = snap.nas_sys.as_ref().is_some_and(|s| s.nr5g_ps_attached)
        || snap.nas_signal.as_ref().is_some_and(|s| s.nr5g_rsrp_dbm.is_some());
    let primary_band_entry = if prefer_nr {
        snap.nas_bands
            .iter()
            .find(|b| b.radio_if == nas::RADIO_IF_NR5G)
            .or_else(|| snap.nas_bands.first())
    } else {
        snap.nas_bands.first()
    };
    if let Some(b) = primary_band_entry {
        snap.qrtr_radio.band = Some(b.band_label());
    }
    snap.qrtr_radio.rrc_state = rrc_state
        .as_ref()
        .and_then(|r| r.effective(prefer_nr))
        .map(|s| s.as_str().to_string());
    snap.qrtr_radio.cqi = cqi_info.as_ref().and_then(|c| c.primary_cqi(prefer_nr));

    let mut ext = nas::QrtrExtendedRadio {
        updated_at_ms: updated_ms,
        device_mfr: ph.device_mfr.clone(),
        device_model: ph.device_model.clone(),
        device_rev: ph.device_rev.clone(),
        device_imei: ph.device_imei.clone(),
        operator_name: serving_plmn.and_then(|p| p.resolved_operator()),
        supported_lte_bands: ph
            .band_capability
            .as_ref()
            .map(|b| b.lte_bands.clone())
            .unwrap_or_default(),
        supported_nr5g_bands: ph
            .band_capability
            .as_ref()
            .map(|b| b.nr5g_bands.clone())
            .unwrap_or_default(),
        dl_bandwidth_mhz: primary_band_entry.and_then(|b| b.bandwidth_mhz()),
        rrc_state,
        cqi_info,
        lte_cphy_ca,
        ..Default::default()
    };

    if let Some(loc) = cell_loc {
        if let Some(nr) = loc.nr5g.as_ref() {
            snap.qrtr_radio.pci = Some(nr.pci);
            snap.qrtr_radio.arfcn = Some(nr.nr_arfcn);
            snap.qrtr_radio.tac = Some(nr.tac);
            snap.qrtr_radio.cell_id = Some(nr.global_cell_id);
            if snap.qrtr_radio.band.is_none()
                && let Some(b) = nr.band
            {
                snap.qrtr_radio.band = Some(nas::decode_active_band_label(nas::RADIO_IF_NR5G, b));
            }
            if ext.operator_name.is_none() {
                let (mcc, mnc) = nas::decode_bcd_plmn(nr.plmn);
                if let Some(op) = nas::plmn_operator_name(&mcc, &mnc) {
                    ext.operator_name = Some(op.to_string());
                }
            }
            let (gnb_id, sector_id) = nas::decode_nr_nci(nr.global_cell_id, 28);
            ext.gnb_id = Some(gnb_id);
            ext.sector_id = Some(sector_id);
            ext.ssb_index = nr.ssb_index;
            ext.nr5g_neighbors = nr.neighbors.clone();
        }
        if let Some(lte) = loc.lte.as_ref() {
            if snap.qrtr_radio.pci.is_none() {
                snap.qrtr_radio.pci = Some(lte.pci);
                snap.qrtr_radio.arfcn = Some(lte.earfcn);
                snap.qrtr_radio.tac = Some(lte.tac as u32);
                snap.qrtr_radio.cell_id = Some(lte.global_cell_id as u64);
                if snap.qrtr_radio.band.is_none()
                    && let Some(b) = lte.band
                {
                    snap.qrtr_radio.band = Some(nas::decode_active_band_label(nas::RADIO_IF_LTE, b));
                }
            }
            if ext.operator_name.is_none() {
                let (mcc, mnc) = nas::decode_bcd_plmn(lte.plmn);
                if let Some(op) = nas::plmn_operator_name(&mcc, &mnc) {
                    ext.operator_name = Some(op.to_string());
                }
            }
            let (enb_id, sector_id) = nas::decode_lte_eci(lte.global_cell_id);
            ext.enb_id = Some(enb_id);
            if ext.sector_id.is_none() {
                ext.sector_id = Some(u32::from(sector_id));
            }
            ext.timing_advance = lte.timing_advance;
            ext.lte_sccs = lte.sccs.clone();
            ext.lte_intra_neighbors = lte.intra_neighbors.clone();
            ext.lte_inter_neighbors = lte.inter_neighbors.clone();
        }
        ext.cell_location = Some(loc);
    }
    if let Some(tr) = tx_rx {
        snap.qrtr_radio.tx_power_dbm = if tr.in_traffic { tr.tx_power_dbm } else { None };
        ext.rx_chains = tr.rx_chains.clone();
        ext.tx_rx = Some(tr);
    }
    nas::publish_extended_radio(ext);
}

pub(super) async fn resolve_effective_mux_id(cfg: &DataplaneConfig) -> u8 {
    let iface = cfg.iface.clone();
    let fallback = cfg.mux_id;
    tokio::task::spawn_blocking(move || {
        netlink::list_links()
            .ok()
            .and_then(|links| {
                netlink::resolve_rmnet_link(&links, &iface, fallback)
                    .and_then(|l| l.rmnet_mux_id)
                    .and_then(|m| u8::try_from(m).ok())
                    .filter(|&m| m > 0)
            })
            .unwrap_or(fallback)
    })
    .await
    .unwrap_or(fallback)
}

pub(super) async fn bring_up_native_family(
    bus: &Arc<QrtrBus>,
    ind_tx: &mpsc::Sender<QmiIndication>,
    cfg: &DataplaneConfig,
    ip_family: u8,
    tag: &'static str,
    fam_snap: &mut WdsFamilySnapshot,
    warnings: &mut Vec<String>,
) -> Result<(Arc<QrtrServiceClient>, u32, WdsRuntimeSettings), QmiError> {
    let ssr_before = bus.snapshot().ssr_count;
    let mut watch_rx = bus.subscribe();
    let cli = bus
        .open_service(SVC_WDS, tag, ind_tx.clone(), Duration::from_secs(3))
        .await?;
    // Watch WDS service lifetime across discovery -> open -> bind: reject if
    // withdrawn, replaced, or restarted before binding mux data port.
    if bus.snapshot().ssr_count != ssr_before
        || bus.endpoint_for(SVC_WDS).as_ref() != Some(&cli.ep)
        || !cli.is_alive()
    {
        return Err(QmiError::Ssr);
    }
    while let Ok(ev) = watch_rx.try_recv() {
        match ev {
            QrtrBusEvent::Ssr { .. } => return Err(QmiError::Ssr),
            QrtrBusEvent::ServiceRemoved { service, node, port }
                if service == cli.ep.service && node == cli.ep.node && port == cli.ep.port =>
            {
                return Err(QmiError::Ssr);
            }
            QrtrBusEvent::ServiceReplaced { old, new }
                if old == cli.ep || (new.service == cli.ep.service && new != cli.ep) =>
            {
                return Err(QmiError::Ssr);
            }
            _ => {}
        }
    }
    let mux_id = resolve_effective_mux_id(cfg).await;
    match wds::bind_mux_data_port(cli.as_ref(), cfg.ep_type, cfg.ep_iface_id, mux_id).await {
        Ok(()) => {}
        Err(e) if is_transport_err(&e) => return Err(e),
        Err(e) => warnings.push(format!("WDS bind_mux_data_port({tag}, mux={mux_id}): {e}")),
    }
    wds::set_client_ip_family_pref(cli.as_ref(), ip_family).await?;
    let params = StartParams {
        profile_index: cfg.profile_index,
        ip_family,
        ..Default::default()
    };
    let hdl = tokio::time::timeout(
        NATIVE_WDS_START_TIMEOUT,
        wds::start_network_interface(cli.as_ref(), &params),
    )
    .await
    .map_err(|_| QmiError::Timeout)??;
    let pkt = wds::get_pkt_srvc_status(cli.as_ref()).await.ok();
    let rt = wds::get_runtime_settings(cli.as_ref()).await?;
    fam_snap.handle = Some(hdl);
    fam_snap.pkt_status = pkt;
    fam_snap.runtime = Some(rt.clone());
    fam_snap.state = "connected";
    fam_snap.last_error = None;
    Ok((cli, hdl, rt))
}


pub(super) struct AppliedNetlinkState {
    pub(super) resolved_iface: String,
    pub(super) link_mtu: u32,
    pub(super) v4_ip: Option<Ipv4Addr>,
    pub(super) v6_addr_str: Option<String>,
    pub(super) v6_dns: Vec<Ipv6Addr>,
    pub(super) ippt_host_ip: Option<Ipv4Addr>,
    /// The hardware path of passthrough was left as it is.
    pub(super) ippt_kept: bool,
}

pub(super) async fn apply_native_netlink(
    cfg: &DataplaneConfig,
    v4: Option<&WdsRuntimeSettings>,
    v6: Option<&WdsRuntimeSettings>,
    apply_v4: bool,
    apply_v6: bool,
    mtu_changed: bool,
    armed_ip: Option<Ipv4Addr>,
) -> Result<AppliedNetlinkState, String> {
    let iface = cfg.iface.clone();
    let mux_id = cfg.mux_id;
    let table = cfg.route_table;
    // Also while the device is still to be learned: with the address on this side, its replies
    // would end here instead of at the device.
    let do_ippt_route = cfg.ippt;
    let v4 = v4.cloned();
    let v6 = v6.cloned();
    tokio::task::spawn_blocking(move || {
        netlink::validate_managed_iface(&iface)?;
        netlink::validate_managed_table(table)?;
        let links = netlink::list_links()?;
        let link = netlink::resolve_rmnet_link(&links, &iface, mux_id)
            .ok_or_else(|| format!("interface {iface} not present in kernel netlink"))?;
        netlink::validate_managed_iface(&link.name)?;
        let resolved_iface = link.name.clone();
        let ifindex = link.ifindex;
        netlink::set_link_up(&resolved_iface, ifindex, true)?;

        let mtu4 = v4.as_ref().and_then(|r| r.mtu).filter(|m| (1280..=1500).contains(m));
        let mtu6 = v6.as_ref().and_then(|r| r.mtu).filter(|m| (1280..=1500).contains(m));
        let (mtu4, mtu6, link_mtu) = match crate::reconcile::mtu_override() {
            Some(m) => (Some(m), Some(m), m),
            None => (mtu4, mtu6, resolve_dual_stack_link_mtu(mtu4, mtu6)),
        };
        netlink::set_link_mtu(&resolved_iface, ifindex, link_mtu)?;

        let mut out_v4_ip = None;
        let mut out_ippt_host_ip = None;
        let mut out_ippt_kept = false;
        if apply_v4
            && let Some(rt4) = v4.as_ref()
            && let Some(ip_s) = rt4.ipv4_addr.as_deref()
            && let Ok(ip) = ip_s.parse::<Ipv4Addr>()
        {
            out_v4_ip = Some(ip);
            out_ippt_kept = do_ippt_route
                && armed_ip == Some(ip)
                && ippt_offload::only_placeholder(&netlink::list_addrs()?, ifindex);
            if !out_ippt_kept {
                netlink::flush_iface_addrs(&resolved_iface, ifindex, Some(libc::AF_INET as u8))?;
            }
            let lan = links.iter().find(|l| l.name == "br-lan");
            if do_ippt_route {
                // Native IPPT: NEVER assign the passthrough WAN IPv4 onto `rmnet_data*`
                // (which traps return traffic in `table local`). Use a device-only default
                // route out of `rmnet_data*`, a `/32` host route on `br-lan`, and proxy-ARP.
                netlink::replace_default_route_v4(&resolved_iface, ifindex, None, table, None, mtu4)?;
                if let Some(br) = lan {
                    netlink::replace_passthrough_host_route_v4("br-lan", br.ifindex, ip, table)?;
                    out_ippt_host_ip = Some(ip);
                }
                for rel in [
                    "/proc/sys/net/ipv4/ip_forward",
                    "/proc/sys/net/ipv4/conf/br-lan/proxy_arp",
                ] {
                    let real = crate::paths::p(rel);
                    if Path::new(&real).exists() {
                        let _ = fs::write(&real, b"1\n");
                    }
                }
            } else {
                if let Some(br) = lan {
                    // Left over when the device renewed its lease while passthrough was switched off.
                    let _ = netlink::del_passthrough_host_route_v4("br-lan", br.ifindex, ip, table);
                }
                let plen = rt4.ipv4_prefix_len.unwrap_or(32);
                netlink::replace_addr(&resolved_iface, ifindex, IpAddr::V4(ip), plen)?;
                let gw = rt4
                    .ipv4_gateway
                    .as_deref()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                netlink::replace_default_route_v4(&resolved_iface, ifindex, gw, table, None, mtu4)?;
            }
        } else if !apply_v4
            && mtu_changed
            && let Some(rt4) = v4.as_ref()
            && rt4.ipv4_addr.is_some()
        {
            // MTU changed on the sibling family: update v4 route MTU/metric in place
            // without flushing the healthy v4 address or tearing down IPPT.
            let gw = if do_ippt_route {
                None
            } else {
                rt4.ipv4_gateway
                    .as_deref()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
            };
            netlink::replace_default_route_v4(&resolved_iface, ifindex, gw, table, None, mtu4)?;
        }

        let mut out_v6_addr_str = None;
        let mut out_v6_dns = Vec::new();
        if apply_v6
            && let Some(rt6) = v6.as_ref()
            && let Some(ip_s) = rt6.ipv6_addr.as_deref()
            && let Ok(ip) = ip_s.parse::<Ipv6Addr>()
        {
            out_v6_addr_str = Some(ip_s.to_string());
            let plen = rt6.ipv6_prefix_len.unwrap_or(64);
            netlink::flush_iface_addrs(&resolved_iface, ifindex, Some(libc::AF_INET6 as u8))?;
            netlink::replace_addr(&resolved_iface, ifindex, IpAddr::V6(ip), plen)?;
            netlink::replace_default_route_v6(&resolved_iface, ifindex, table, None, mtu6)?;

            for dns_raw in [rt6.ipv6_dns1.as_deref(), rt6.ipv6_dns2.as_deref()].into_iter().flatten() {
                if let Ok(dns_ip) = dns_raw.trim().parse::<Ipv6Addr>()
                    && !dns_ip.is_unspecified()
                    && !out_v6_dns.contains(&dns_ip)
                {
                    netlink::replace_host_route_v6(&resolved_iface, ifindex, dns_ip, table, Some(1024))?;
                    out_v6_dns.push(dns_ip);
                }
            }
        } else if !apply_v6
            && mtu_changed
            && let Some(rt6) = v6.as_ref()
            && rt6.ipv6_addr.is_some()
        {
            // MTU changed on the sibling family: update v6 route MTU/metric in place
            // without flushing the healthy v6 address or tearing down IPA v6 sharing.
            netlink::replace_default_route_v6(&resolved_iface, ifindex, table, None, mtu6)?;
        }
        Ok(AppliedNetlinkState {
            resolved_iface,
            link_mtu,
            v4_ip: out_v4_ip,
            v6_addr_str: out_v6_addr_str,
            v6_dns: out_v6_dns,
            ippt_host_ip: out_ippt_host_ip,
            ippt_kept: out_ippt_kept,
        })
    })
    .await
    .map_err(|e| format!("netlink task panicked: {e}"))?
}

pub(crate) fn bus_event_should_wake(ev: &QrtrBusEvent, need_services: bool) -> bool {
    match ev {
        QrtrBusEvent::Ssr { .. } => true,
        QrtrBusEvent::ServiceAdded(_) => need_services,
        // A core service going away (without a full SSR) invalidates its clients: re-poll now.
        QrtrBusEvent::ServiceRemoved { service, .. } => qmi::qrtr::is_core_modem_service(*service),
        QrtrBusEvent::ServiceReplaced { old, .. } => {
            need_services || qmi::qrtr::is_core_modem_service(old.service)
        }
    }
}

pub(super) fn qrtr_telemetry_from(bsnap: qmi::qrtr::BusSnapshot) -> QrtrTelemetry {
    QrtrTelemetry {
        available: bsnap.available,
        local_node: bsnap.local_node,
        modem_node: bsnap.modem_node,
        ssr_count: bsnap.ssr_count,
        last_ssr_epoch: bsnap.last_ssr_epoch,
        services: bsnap.services,
        error: bsnap.last_error,
    }
}

pub(super) async fn recv_bus_wakeup(
    bus_rx: Option<&mut tokio::sync::broadcast::Receiver<QrtrBusEvent>>,
    bus: Option<&QrtrBus>,
    last_ssr_count: u64,
    need_services: bool,
) -> QrtrBusEvent {
    let Some(rx) = bus_rx else {
        return std::future::pending().await;
    };
    loop {
        match rx.recv().await {
            Ok(ev) if bus_event_should_wake(&ev, need_services) => return ev,
            Ok(_) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                if let Some(b) = bus {
                    let bsnap = b.snapshot();
                    if bsnap.ssr_count > last_ssr_count {
                        return QrtrBusEvent::Ssr {
                            node: bsnap.modem_node,
                            reason: format!("QRTR broadcast lagged ({skipped} events) across SSR"),
                        };
                    }
                }
                continue;
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                return std::future::pending().await;
            }
        }
    }
}


pub(super) async fn flush_rmnet_stale_state(iface: String, table: u32) {
    flush_rmnet_stale_family(iface, table, None).await;
}

/// Immediately strip stale IPv4 or IPv6 addresses and default route on `iface`
/// (or both families when `family` is `None`) via fork-free RTNETLINK.
pub(super) async fn flush_rmnet_stale_family(iface: String, table: u32, family: Option<u8>) {
    let _ = tokio::task::spawn_blocking(move || {
        if netlink::validate_managed_iface(&iface).is_err()
            || netlink::validate_managed_table(table).is_err()
        {
            return;
        }
        if let Ok(links) = netlink::list_links()
            && let Some(link) = links.into_iter().find(|l| l.name == iface)
        {
            let _ = netlink::del_default_routes_family(&iface, link.ifindex, table, family);
            let _ = netlink::flush_iface_addrs(&iface, link.ifindex, family);
        }
    })
    .await;
}

/// Coalesce a burst of QMI indications arriving within `window` into a single batch,
/// waking early if `wake` fires (e.g. config change or clean shutdown).
pub(crate) async fn drain_coalesced_indications(
    rx: &mut mpsc::Receiver<QmiIndication>,
    wake: &Notify,
    window: Duration,
) -> Vec<QmiIndication> {
    let mut batch = Vec::new();
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::select! {
            _ = wake.notified() => break,
            res = tokio::time::timeout(remaining, rx.recv()) => {
                match res {
                    Ok(Some(ind)) => {
                        batch.push(ind);
                        if batch.len() >= 128 {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }
    batch
}


pub(super) fn handle_modem_ssr(
    state: &AppState,
    ph: &mut ProbeHandles,
    nh: &mut NativeHandles,
    node: u32,
    ssr_count: u64,
    reason: &str,
) {
    // The modem restarted: whatever was read from it before may no longer hold.
    evidence::begin(state);
    crate::handlers::forget_radio_mode(state);
    // Nothing may keep the old session alive behind a deliberate disconnect.
    session_hold::release();
    NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
    NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Release);
    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
    set_wds_family_usable(false, None);
    set_wds_family_usable(true, None);
    nh.v4_usable = None;
    nh.v6_usable = None;
    nh.v4_probe_failures = 0;
    nh.v6_probe_failures = 0;
    nh.last_liveness_probe_ms = 0;
    nh.last_wds_stats_ms = 0;
    nh.wds_tx_drops = None;
    nh.wds_rx_drops = None;
    nh.wds_tx_overflows = None;
    nh.wds_rx_overflows = None;
    state.push_daemon_log(format!("dataplane: QRTR SSR #{ssr_count} detected on node {node}: {reason}"));
    crate::obs::emit(
        crate::obs::EventKind::ModemSsr,
        crate::obs::Severity::Critical,
        format!("Modem baseband SSR (#{ssr_count})"),
        serde_json::json!({
            "node": node,
            "ssrCount": ssr_count,
            "reason": reason,
        }),
    );
    ph.clear_on_ssr();
    nh.last_tuned_iface = None;
    nh.v4_zombie_pending = false;
    nh.v6_zombie_pending = false;
    nh.v4_client = None;
    nh.v6_client = None;
    nh.v4_handle = None;
    nh.v6_handle = None;
    nh.last_v4_ip = None;
    nh.last_v6_ip = None;
    nh.last_v6_key = None;
    // Intentionally preserve `last_applied_v4_ip`, `last_applied_v6_ip`, and
    // `last_applied_v6_key` so post-SSR reconnect flushes stale WAN conntrack
    // entries and reloads odhcpd!
    nh.v4_backoff.reset();
    nh.v6_backoff.reset();
    nh.v4_next_retry_ms = 0;
    nh.v6_next_retry_ms = 0;
    nh.v4_last_error = None;
    nh.v6_last_error = None;
    nh.netlink_backoff.reset();
}


pub(super) struct SupervisorRunGuard(Arc<DataplaneHub>);

impl Drop for SupervisorRunGuard {
    fn drop(&mut self) {
        self.0.supervisor_running.store(false, Ordering::Release);
        self.0.done_notify.notify_waiters();
    }
}

/// Apply a single QMI indication to the cached snapshot / native handles.
/// Returns `true` if the supervisor should wake immediately for a full pass
/// (`WDS_PKT_SRVC_STATUS_IND` or an actual `NAS_SYS_INFO_IND` registration transition).
/// While WDS sessions are being started, whether an indication must wait
/// until the start result is known: only WDS indications of a family being
/// started. Everything else is applied at once.
pub(super) fn indication_waits_for_start(ind: &QmiIndication, start_v4: bool, start_v6: bool) -> bool {
    (ind.tag == "WDS_V4" && start_v4) || (ind.tag == "WDS_V6" && start_v6)
}

/// `mono_ms()` of the last NAS indication of each kind (0 = none yet).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct IndicationStamps {
    pub(super) sys_ms: u64,
    pub(super) signal_ms: u64,
    pub(super) bands_ms: u64,
    pub(super) ca_ms: u64,
}

/// The part of the radio state one indication carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IndicatedRadio {
    System,
    Signal,
    /// `cell_changed`: the primary carrier moved to another ARFCN.
    Bands { cell_changed: bool },
}

pub(super) fn primary_band_arfcn(bands: &[nas::RfBandEntry]) -> Option<u32> {
    bands
        .iter()
        .find(|b| b.radio_if == nas::RADIO_IF_NR5G)
        .or_else(|| bands.first())
        .map(|b| b.arfcn)
}

/// Bring `s.qrtr_radio` in line with the `nas_*` value an indication just
/// replaced, and return the timestamp it was given. Only what that indication
/// says changes: PCI, TAC, cell ID, TX power, RRC state and CQI come from full
/// polls and stay, unless the indication shows they belong to another cell.
pub(super) fn apply_indicated_radio(s: &mut DataplaneSnapshot, what: IndicatedRadio) -> u64 {
    let now_ms = crate::state::mono_ms();
    let fresh = build_qrtr_radio_snapshot(
        now_ms,
        s.qrtr.available,
        s.operating_mode.as_deref(),
        s.uim.as_ref(),
        s.nas_sys.as_ref(),
        s.nas_signal.as_ref(),
        &s.nas_bands,
    );
    s.updated_at = now_secs();
    let prev = &s.qrtr_radio;
    let same_service = fresh.registered && prev.registered && fresh.rat == prev.rat;
    let mut next = match what {
        // Lost, regained or on another RAT: nothing known about the old cell holds.
        IndicatedRadio::System if !same_service => fresh,
        // Everything a system or signal indication does not carry.
        IndicatedRadio::System | IndicatedRadio::Signal => QrtrRadioSnapshot {
            pci: prev.pci,
            arfcn: prev.arfcn.or(fresh.arfcn),
            band: prev.band.clone().or(fresh.band),
            bandwidth_raw: prev.bandwidth_raw.or(fresh.bandwidth_raw),
            tac: prev.tac,
            cell_id: prev.cell_id,
            tx_power_dbm: prev.tx_power_dbm,
            rrc_state: prev.rrc_state.clone(),
            cqi: prev.cqi,
            ..fresh
        },
        IndicatedRadio::Bands { .. } => QrtrRadioSnapshot {
            pci: prev.pci,
            tac: prev.tac,
            cell_id: prev.cell_id,
            tx_power_dbm: prev.tx_power_dbm,
            rrc_state: prev.rrc_state.clone(),
            cqi: prev.cqi,
            ..fresh
        },
    };
    if what == (IndicatedRadio::Bands { cell_changed: true }) {
        next.pci = None;
        next.cell_id = None;
    }
    s.qrtr_radio = next;
    now_ms
}

/// Carry over from `stored` what indications brought after `snap` was polled
/// (a pass that starts a session can take 30 s): field by field, so a newer
/// signal report does not drag older system info or bands along.
pub(super) fn keep_newer_indications(
    snap: &mut DataplaneSnapshot,
    stored: &DataplaneSnapshot,
    at: IndicationStamps,
) {
    let polled_ms = snap.qrtr_radio.updated_at_ms;
    if at.sys_ms > polled_ms && stored.nas_sys.is_some() {
        snap.nas_sys = stored.nas_sys.clone();
        apply_indicated_radio(snap, IndicatedRadio::System);
    }
    if at.bands_ms > polled_ms && !stored.nas_bands.is_empty() {
        let cell_changed = primary_band_arfcn(&snap.nas_bands) != primary_band_arfcn(&stored.nas_bands);
        snap.nas_bands = stored.nas_bands.clone();
        apply_indicated_radio(snap, IndicatedRadio::Bands { cell_changed });
    }
    if at.signal_ms > polled_ms && stored.nas_signal.is_some() {
        snap.nas_signal = stored.nas_signal.clone();
        apply_indicated_radio(snap, IndicatedRadio::Signal);
    }
    if at.ca_ms > polled_ms && stored.nas_lte_cphy_ca.is_some() {
        snap.nas_lte_cphy_ca = stored.nas_lte_cphy_ca.clone();
    }
    snap.updated_at = snap.updated_at.max(stored.updated_at);
}

/// Take a dropped family's session settings and kernel addresses out of the
/// snapshot, so what is published with the "bearer lost" event no longer lists
/// the old IP. The kernel itself is flushed right after.
pub(super) fn forget_dropped_bearer(s: &mut DataplaneSnapshot, iface: &str, is_v6: bool, all_down: bool) {
    let mut families = vec![if is_v6 { libc::AF_INET6 as u8 } else { libc::AF_INET as u8 }];
    let wds = if is_v6 { &mut s.wds_v6 } else { &mut s.wds_v4 };
    wds.runtime = None;
    wds.handle = None;
    if all_down {
        families = vec![libc::AF_INET as u8, libc::AF_INET6 as u8];
        s.wds_v4.runtime = None;
        s.wds_v6.runtime = None;
        if s.supervisor_state == "native-connected" {
            s.supervisor_state = "native-disconnected".into();
        }
    }
    if let Some(ifindex) = s.links.iter().find(|l| l.name == iface).map(|l| l.ifindex) {
        s.addrs.retain(|a| a.ifindex != ifindex || !families.contains(&a.family));
        s.routes
            .retain(|r| r.oif != Some(ifindex) || r.dst_len != 0 || !families.contains(&r.family));
    }
}

pub(super) async fn apply_qmi_indication(
    state: &AppState,
    h: &DataplaneHub,
    nh: &mut NativeHandles,
    cfg: &DataplaneConfig,
    ind: QmiIndication,
) -> bool {
    let ind_started = std::time::Instant::now();
    let mut flush_fam: Option<Option<u8>> = None;
    let mut should_wake = false;
    let mut consumer_snapshot: Option<Arc<DataplaneSnapshot>> = None;
    let mut immediate_event: Option<(crate::obs::EventKind, crate::obs::Severity, String, serde_json::Value)> = None;
    {
        let mut guard = h.snapshot.write().await;
        // Copies only if a reader still holds the previous snapshot.
        let s = Arc::make_mut(&mut guard);
        let mut publish = false;
        s.indications_received += 1;
        s.last_indication = Some(format!(
            "{} {:#06x} ({})",
            qmi::service_name(ind.service),
            ind.msg_id,
            ind.tag
        ));
        if ind.service == SVC_NAS && ind.msg_id == nas::NAS_SYS_INFO_IND {
            crate::obs::perf::record_qmi_indication(crate::obs::perf::QmiIndKind::SysInfo);
            let prev_reg = s.nas_sys.as_ref().map(|n| n.registered);
            let parsed = nas::parse_sys_info_tlvs(&ind.tlvs);
            should_wake = prev_reg != Some(parsed.registered);
            // The immediate event is a Warning: one indication may be a blip.
            // The debounced detector (`SnapshotDetector`) raises the Critical
            // "Registration lost" once the loss has lasted.
            if prev_reg == Some(true) && !parsed.registered {
                immediate_event = Some((
                    crate::obs::EventKind::RegistrationLost,
                    crate::obs::Severity::Warning,
                    "Registration lost (QMI NAS indication)".into(),
                    serde_json::json!({ "source": "qmi_ind", "rat": parsed.rat }),
                ));
            } else if prev_reg == Some(false) && parsed.registered {
                immediate_event = Some((
                    crate::obs::EventKind::RegistrationRegained,
                    crate::obs::Severity::Info,
                    format!("Registration regained ({}) (QMI NAS indication)", parsed.rat),
                    serde_json::json!({ "source": "qmi_ind", "rat": parsed.rat }),
                ));
            }
            s.nas_sys = Some(parsed);
            nh.indicated.sys_ms = apply_indicated_radio(s, IndicatedRadio::System);
            publish = true;
        } else if ind.service == SVC_NAS && ind.msg_id == nas::NAS_SIG_INFO_IND {
            crate::obs::perf::record_qmi_indication(crate::obs::perf::QmiIndKind::Signal);
            let parsed = nas::parse_sig_info_ind(&ind.tlvs);
            s.nas_signal = Some(match s.nas_signal.as_ref() {
                Some(prev) => parsed.or(prev),
                None => parsed,
            });
            nh.indicated.signal_ms = apply_indicated_radio(s, IndicatedRadio::Signal);
            publish = true;
        } else if ind.service == SVC_NAS && ind.msg_id == nas::NAS_RF_BAND_INFO_IND {
            crate::obs::perf::record_qmi_indication(crate::obs::perf::QmiIndKind::RfBand);
            // The indication may name only one carrier, so a full pass re-reads the list.
            should_wake = true;
            let parsed = nas::parse_rf_band_info_tlvs(&ind.tlvs);
            if !parsed.is_empty() {
                let moved = primary_band_arfcn(&s.nas_bands) != primary_band_arfcn(&parsed);
                s.nas_bands = parsed;
                nh.indicated.bands_ms =
                    apply_indicated_radio(s, IndicatedRadio::Bands { cell_changed: moved });
                publish = true;
            }
        } else if ind.service == SVC_NAS && ind.msg_id == nas::NAS_LTE_CPHY_CA_IND {
            crate::obs::perf::record_qmi_indication(crate::obs::perf::QmiIndKind::CaInfo);
            if let Some(ca) = nas::parse_lte_cphy_ca_info_tlvs(&ind.tlvs) {
                let mut ext = nas::latest_extended_radio();
                ext.lte_cphy_ca = Some(ca.clone());
                nas::publish_extended_radio(ext);
                s.nas_lte_cphy_ca = Some(ca);
                s.updated_at = crate::auth::now_secs();
                nh.indicated.ca_ms = crate::state::mono_ms();
                publish = true;
            }
        } else if ind.service == SVC_WDS && ind.msg_id == WDS_PKT_SRVC_STATUS_IND {
            crate::obs::perf::record_qmi_indication(crate::obs::perf::QmiIndKind::WdsStatus);
            should_wake = true;
            if let Ok(ps) = wds::parse_pkt_srvc_status_tlvs(&ind.tlvs)
                && (ps.reconfig_required || ps.status == PktConnStatus::Disconnected)
            {
                // An indication from a client that has since been replaced says nothing
                // about the current session and must not tear it down.
                let stale = |cur: &Option<Arc<QrtrServiceClient>>| {
                    cur.as_ref().is_some_and(|c| c.local_port != ind.client_port)
                };
                let mut dropped_family: Option<&str> = None;
                if ind.tag == "WDS_V4" && !stale(&nh.v4_client) {
                    dropped_family = Some("ipv4");
                    nh.v4_client = None;
                    nh.v4_handle = None;
                    nh.last_v4_ip = None;
                    nh.v4_usable = None;
                    nh.v4_probe_failures = 0;
                    set_wds_family_usable(false, None);
                    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                    s.wds_v4.state = "disconnected";
                    s.wds_v4.pkt_status = Some(ps);
                    flush_fam = Some(if is_wds_connected() {
                        Some(libc::AF_INET as u8)
                    } else {
                        NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                        NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Release);
                        nh.last_disconnected_ms = crate::state::mono_ms();
                        None
                    });
                } else if ind.tag == "WDS_V6" && !stale(&nh.v6_client) {
                    dropped_family = Some("ipv6");
                    nh.v6_client = None;
                    nh.v6_handle = None;
                    nh.last_v6_ip = None;
                    nh.last_v6_key = None;
                    nh.v6_usable = None;
                    nh.v6_probe_failures = 0;
                    set_wds_family_usable(true, None);
                    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                    s.wds_v6.state = "disconnected";
                    s.wds_v6.pkt_status = Some(ps);
                    flush_fam = Some(if is_wds_connected() {
                        Some(libc::AF_INET6 as u8)
                    } else {
                        NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                        NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Release);
                        nh.last_disconnected_ms = crate::state::mono_ms();
                        None
                    });
                }
                if let Some(fam_label) = dropped_family {
                    let all_down = !is_wds_connected();
                    let iface = nh.last_resolved_iface.as_deref().unwrap_or(&cfg.iface);
                    forget_dropped_bearer(s, iface, fam_label == "ipv6", all_down);
                    immediate_event = Some((
                        crate::obs::EventKind::BearerChange,
                        if all_down {
                            crate::obs::Severity::Critical
                        } else {
                            crate::obs::Severity::Warning
                        },
                        if all_down {
                            format!("Bearer lost ({fam_label} disconnected, WAN down)")
                        } else {
                            format!("Bearer {fam_label} disconnected")
                        },
                        serde_json::json!({
                            "source": "qmi_wds_ind",
                            "family": fam_label,
                            "wanDown": all_down,
                        }),
                    ));
                    publish = true;
                }
            }
        }
        if publish {
            consumer_snapshot = Some(Arc::clone(&guard));
        }
    }
    if let Some((kind, sev, title, detail)) = immediate_event {
        crate::obs::emit(kind, sev, title, detail);
    }
    if let Some(ref dp_clone) = consumer_snapshot {
        crate::telemetry::apply_indication_to_modem(state, dp_clone).await;
        crate::obs::perf::record_indication_to_consumer_us(
            ind_started.elapsed().as_micros().min(u64::MAX as u128) as u64,
        );
    }
    if cfg.mode == DataplaneMode::Native
        && let Some(fam) = flush_fam
    {
        let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
        let prev_sig = nh
            .last_applied_sig
            .clone()
            .unwrap_or_else(|| AppliedCfgSig::from(cfg));
        let flush_tbl = prev_sig.route_table;
        let tear_v4 = fam.is_none() || fam == Some(libc::AF_INET as u8);
        let tear_v6 = fam.is_none() || fam == Some(libc::AF_INET6 as u8);
        let mut tear_warns = Vec::new();
        teardown_ipa_and_routes(nh, &flush_if, &prev_sig, tear_v4, tear_v6, &mut tear_warns).await;
        if !is_wds_connected() && cfg.manage_dns && nh.saved_resolv.is_some() {
            nh.applied_dns.clear();
            let _ = restore_native_dns(&mut nh.saved_resolv).await;
        }
        flush_rmnet_stale_family(flush_if, flush_tbl, fam).await;
        persist_native_handoff_state(nh, cfg, true);
    }
    should_wake
}


/// What is known about a session held over from the previous process.
pub(super) struct HeldSession {
    since_epoch: Option<u64>,
}

/// The modem reports a new random host part on every query. Within the same
/// prefix the address already in use stays, so the gateway's own connections do.
pub(super) fn keep_applied_v6_address(rt: &mut WdsRuntimeSettings, nh: &NativeHandles) {
    if !ipv6_bearer_changed(Some(rt), nh.last_v6_key.as_ref())
        && let Some(applied) = nh.last_v6_ip.as_ref()
    {
        rt.ipv6_addr = Some(applied.clone());
    }
}

/// The first start attempt beside a held session is over: carry the session
/// time on if the session lasted until now, and let the holder go.
fn finish_session_takeover(state: &AppState, old: HeldSession, all_up: bool) {
    let survived = all_up && session_hold::active().is_some();
    let up_s = old.since_epoch.map_or(0, |t| now_secs().saturating_sub(t));
    if survived {
        NATIVE_UPTIME_CARRIED_MS.store(up_s.saturating_mul(1000), Ordering::Release);
        state.push_daemon_log(format!(
            "dataplane: took over the running cellular session without a reconnect (up {up_s}s)"
        ));
        tokio::spawn(async {
            tokio::time::sleep(session_hold::RELEASE_DELAY).await;
            session_hold::release();
        });
    } else {
        session_hold::release();
        state.push_daemon_log("dataplane: the held cellular session was lost; reconnecting");
    }
}

/// What the LAN is told: the running session's `/64`, once it is applied.
pub(super) fn lan_announcement(
    v6_rt: Option<&WdsRuntimeSettings>,
    nh: &NativeHandles,
) -> Option<lan_ra::Announcement> {
    let prefix_of = |s: &str| s.parse::<Ipv6Addr>().ok().map(|ip| mask_ipv6_prefix(ip, 64));
    let prefix = prefix_of(v6_rt?.ipv6_addr.as_deref()?)?;
    (nh.last_v6_ip.as_deref().and_then(prefix_of) == Some(prefix)).then(|| lan_ra::Announcement {
        prefix,
        rdnss: nh.v6_dns_routes.clone(),
        mtu: nh.last_link_mtu,
    })
}

pub(super) struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn supervisor_loop(state: AppState, h: Arc<DataplaneHub>) {
    evidence::begin(&state);
    let supervisor_id = h.supervisor_gen.fetch_add(1, Ordering::AcqRel).saturating_add(1);
    super::note_sim_epoch_change(state.sim_switched_at_ms.load(Ordering::Acquire).max(1));
    h.reconnect_queue
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_supervisor_id(supervisor_id);
    h.supervisor_running.store(true, Ordering::Release);
    let _run_guard = SupervisorRunGuard(Arc::clone(&h));

    let (ind_tx, mut ind_rx) = mpsc::channel::<QmiIndication>(256);
    let (live_tx, mut live_rx) = mpsc::channel::<LivenessResult>(4);
    let mut live_inflight = false;
    let mut last_ind_drops = qmi::qrtr::indications_dropped_total();
    let mut last_nl_dump: Option<(u64, String)> = None;
    let mut idle_procs: Option<[bool; 3]> = None;
    // Kernel link/address/route events wake the loop; periodic dumps stay as the slow safety net.
    let nl_wake = Arc::new(Notify::new());
    let _nl_monitor = {
        let w = Arc::clone(&nl_wake);
        match netlink::spawn_event_monitor(move || w.notify_one()).await {
            Ok(task) => {
                state.push_daemon_log("dataplane: subscribed to kernel link/address/route events");
                Some(AbortOnDrop(task))
            }
            Err(e) => {
                state.push_daemon_log(format!(
                    "dataplane: kernel netlink events unavailable ({e}); using periodic dumps only"
                ));
                None
            }
        }
    };
    let mut bus: Option<Arc<QrtrBus>> = None;
    let mut bus_rx: Option<tokio::sync::broadcast::Receiver<QrtrBusEvent>> = None;
    let mut nh = NativeHandles::new();
    let mut ph = ProbeHandles::default();
    let mut native_tick: u64 = 0;
    let mut loop_tick: u64 = 0;
    let mut healed_logged_at = None;
    let mut last_ssr_count: u64 = 0;
    let mut pending_phy_reenable = false;
    let mut flushed_unregistered = false;
    let mut need_orphan_fw_cleanup = true;
    let mut stall_detector = liveness::PassiveStallDetector::default();
    let mut stall_check_at: Option<tokio::time::Instant> = None;

    // A session the previous process left behind, held for this one to take over.
    let mut held: Option<HeldSession> = None;

    // On hitless restart or crash-restart, hydrate handoff state from `/var/run/cellcore-native-state.json`
    // so live kernel bearer state, session uptime, and teardown flags carry across daemon restarts.
    if let Some(prev) = load_persisted_native_state()
        && prev.native_active
    {
        nh.vendor_daemons_stopped = prev.vendor_daemons_stopped;
        nh.mwan3_stopped = prev.mwan3_stopped;
        nh.created_rmnet_iface = prev.created_rmnet_iface;
        nh.saved_resolv = prev.saved_resolv;
        nh.ippt_dnsmasq_active = prev.ippt_dnsmasq_active;
        nh.ipa_ippt_active = prev.ipa_ippt_active;
        nh.ipa_ippt_mac = prev.ippt_armed.as_ref().map(|a| a.mac.clone());
        nh.ippt_armed = prev.ippt_armed;
        nh.ipa_v6_sharing_prefix = prev.ipa_v6_sharing_prefix;
        nh.last_resolved_iface = prev.iface;
        nh.last_applied_v4_ip = prev.last_v4_ip;
        nh.last_applied_v6_ip = prev.last_v6_ip;
        // LAN devices may still use this prefix; if the network hands out
        // another one, they are told that it is gone.
        nh.prev_v6_prefix = nh
            .last_applied_v6_ip
            .as_deref()
            .and_then(|ip| ip.parse::<Ipv6Addr>().ok())
            .map(|ip| mask_ipv6_prefix(ip, 64));
        if session_hold::active().is_some() {
            let cfg = h.config.read().await.clone();
            // A build without `bearer_id` cannot have changed it while stopped.
            let same = prev.bearer_id.is_none_or(|id| id == super::config::bearer_id(&cfg));
            if cfg.mode == DataplaneMode::Native && same {
                held = Some(HeldSession { since_epoch: prev.connected_since_epoch });
                // The same session has the same addresses: nothing "changed", so
                // connection tracking of established flows is left alone.
                nh.last_v4_ip = nh.last_applied_v4_ip.clone();
                nh.last_v6_ip = nh.last_applied_v6_ip.clone();
                nh.last_v6_key = nh.last_v6_ip.as_ref().and_then(|ip| {
                    ipv6_bearer_key(&WdsRuntimeSettings { ipv6_addr: Some(ip.clone()), ..Default::default() })
                });
            } else {
                session_hold::release();
            }
        }
    }

    loop {
        super::note_sim_epoch_change(state.sim_switched_at_ms.load(Ordering::Acquire).max(1));
        if h.shutdown_requested.load(Ordering::Acquire) {
            break;
        }
        let pass_started = std::time::Instant::now();
        loop_tick = loop_tick.wrapping_add(1);
        let mut cached_tick_procs: Option<[bool; 3]> = None;
        let cfg = h.config.read().await.clone();
        let passthrough = cfg.mode == DataplaneMode::Native && cfg.ippt;
        evidence::configure(cfg.mode == DataplaneMode::Native, passthrough);
        PASSTHROUGH.store(passthrough, Ordering::Release);
        if passthrough {
            liveness::forget_v4_verdicts(&mut nh);
        }
        if bus.is_none() {
            match qmi::qrtr::shared_bus() {
                Ok(b) => {
                    last_ssr_count = b.snapshot().ssr_count;
                    bus_rx = Some(b.subscribe());
                    bus = Some(b);
                    state.push_daemon_log("dataplane: AF_QIPCRTR shared control bus connected");
                }
                Err(e) => {
                    let mut snap = DataplaneSnapshot {
                        updated_at: now_secs(),
                        mode: cfg.mode,
                        supervisor_state: match e {
                            QmiError::Unsupported(_) => "qrtr-unsupported".into(),
                            _ => "qrtr-unavailable".into(),
                        },
                        qrtr: QrtrTelemetry {
                            available: false,
                            modem_node: qmi::qrtr::configured_modem_node(),
                            error: Some(e.to_string()),
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    snap.ipa_cli_present = Path::new(&crate::paths::p("/usr/bin/ipa")).exists();
                    snap.sfe_loaded = is_sfe_loaded();
                    let tw = h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let pre_scanned = if loop_tick % 4 == 1 { None } else { idle_procs };
                    snap.kernel = collect_kernel_telemetry_async(cfg.kernel_tuning, tw, Some(cfg.iface.clone()), pre_scanned).await;
                    snap.hw_offload_mode = snap.kernel.ipa_offload.hw_offload_mode.clone();
                    snap.eth_hardware_offload_pct = snap.kernel.ipa_offload.eth_hardware_offload_pct;
                    idle_procs = Some([snap.kernel.ipacm_running, snap.kernel.qcmap_running, snap.kernel.netmgrd_running]);
                    refresh_netlink_into(&mut snap, &cfg.iface).await;
                    let (ippt_v4, ippt_dns) = extract_live_ippt_wan(&snap, &cfg.iface);
                    super::dhcp_lan::update_live_ippt_wan(ippt_v4, ippt_dns);
                    snap.netlink_events_active = netlink::event_monitor_active();
                    *h.snapshot.write().await = Arc::new(snap);
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(15)) => continue,
                        _ = h.wake.notified() => continue,
                    }
                }
            }
        }

        let b = bus.as_ref().expect("QRTR bus initialized");
        let bsnap_initial = b.snapshot();
        if bsnap_initial.ssr_count > last_ssr_count {
            last_ssr_count = bsnap_initial.ssr_count;
            handle_modem_ssr(
                &state,
                &mut ph,
                &mut nh,
                bsnap_initial.modem_node,
                last_ssr_count,
                "SSR counter latched",
            );
            if cfg.mode == DataplaneMode::Native {
                let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                flush_rmnet_stale_state(flush_if, flush_tbl).await;
            }
            pending_phy_reenable = true;
        }
        let prev_counts = {
            let s = h.snapshot.read().await;
            (s.indications_received, s.reconnect_attempts, s.netlink_updates, s.last_indication.clone())
        };
        let mut snap = DataplaneSnapshot {
            updated_at: now_secs(),
            mode: cfg.mode,
            qrtr: qrtr_telemetry_from(bsnap_initial),
            indications_received: prev_counts.0,
            reconnect_attempts: prev_counts.1,
            netlink_updates: prev_counts.2,
            last_indication: prev_counts.3,
            ..Default::default()
        };

        probe_readonly_qmi(b, &ind_tx, &mut ph, &mut snap, &cfg).await;
        for line in ph.log.drain(..) {
            state.push_daemon_log(line);
        }
        if pending_phy_reenable && (snap.nas_sys.is_some() || snap.operating_mode.is_some()) {
            pending_phy_reenable = false;
            let st_phy = state.clone();
            tokio::spawn(async move {
                crate::radio_tuning::enable_phy_telemetry_counters(&st_phy).await;
            });
        }

        let ind_drops_at_start = qmi::qrtr::indications_dropped_total();
        if ind_drops_at_start != last_ind_drops {
            // This pass re-polls every WDS/NAS state, which is the resync for what was lost.
            state.push_daemon_log(format!(
                "dataplane: {} QMI indication(s) were dropped on a full queue; state re-polled from the modem",
                ind_drops_at_start.saturating_sub(last_ind_drops)
            ));
            last_ind_drops = ind_drops_at_start;
        }

        let mut next_sleep = if dataplane_watched(&state) {
            Duration::from_secs(15)
        } else {
            Duration::from_secs(60)
        };
        match cfg.mode {
            DataplaneMode::Coexist => {
                // Vendor daemons rarely change: rescan /proc every 4th tick, reuse in between.
                if loop_tick % 4 != 1 {
                    cached_tick_procs = idle_procs;
                }
                native_tick = 0;
                flushed_unregistered = false;
                let native_was_running = !need_orphan_fw_cleanup;
                need_orphan_fw_cleanup = true;
                NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Release);
                NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                set_wds_family_usable(false, None);
                set_wds_family_usable(true, None);
                nh.v4_usable = None;
                nh.v6_usable = None;
                nh.v4_probe_failures = 0;
                nh.v6_probe_failures = 0;
                nh.v4_zombie_pending = false;
                nh.v6_zombie_pending = false;
                nh.wds_tx_drops = None;
                nh.wds_rx_drops = None;
                nh.wds_tx_overflows = None;
                nh.wds_rx_overflows = None;
                if nh.has_native_state() {
                    let _ = teardown_native_handles_verified(
                        &state,
                        &h,
                        bus.as_ref(),
                        supervisor_id,
                        &mut nh,
                        &cfg,
                        true,
                    )
                    .await;
                } else if native_was_running {
                    // Native mode was active but had no bearer left to tear down (e.g. a bearer
                    // restart that kept the include): fw4 must not keep re-creating the rule.
                    remove_native_fw4_include();
                }
                if nh.vendor_daemons_stopped {
                    start_vendor_cm_daemons().await;
                    nh.vendor_daemons_stopped = false;
                }
                lan_ra::stop_now();
                if lan_ra::restore_odhcpd().await {
                    state.push_daemon_log("dataplane: started odhcpd again for coexist mode");
                }
                NATIVE_MODE_ACTIVE.store(false, Ordering::Release);
                if nh.mwan3_stopped {
                    start_mwan3().await;
                    nh.mwan3_stopped = false;
                    state.push_daemon_log("dataplane: restarted mwan3 for coexist mode");
                }
                persist_native_handoff_state(&nh, &cfg, false);
                snap.supervisor_state = "coexist-observing".into();
            }
            DataplaneMode::Native => {
                native_tick = native_tick.wrapping_add(1);
                if need_orphan_fw_cleanup {
                    // Clean up any orphaned iptables/nft rules left across a crash-restart before re-applying.
                    // The fw4 include is kept: native mode is (re)starting, not being left.
                    cleanup_orphaned_native_firewall_rules(&mut snap.warnings, false).await;
                    need_orphan_fw_cleanup = false;
                }

                let cur_sig_pre = AppliedCfgSig::from(&cfg);
                if bearer_restart_needed(nh.last_applied_sig.as_ref(), &cur_sig_pre) {
                    state.push_daemon_log(format!(
                        "dataplane: bearer config changed (profile={}, ip_family={:?}, iface={}); restarting native bearer",
                        cfg.profile_index, cfg.ip_family, cfg.iface
                    ));
                    // Still native: the fw4 include stays unless the interface is changing,
                    // so the restarted bearer does not have to re-validate it.
                    let iface_changing = nh.last_applied_sig.as_ref().is_none_or(|s| s.iface != cfg.iface);
                    let _ = teardown_native_handles_verified(
                        &state,
                        &h,
                        bus.as_ref(),
                        supervisor_id,
                        &mut nh,
                        &cfg,
                        iface_changing,
                    )
                    .await;
                } else {
                    if !cfg.ip_family.wants_v4() && (nh.v4_client.is_some() || nh.last_v4_ip.is_some()) {
                        if let (Some(cli), Some(hdl)) = (&nh.v4_client, nh.v4_handle.take()) {
                            let _ = stop_wds_verified(cli.as_ref(), hdl).await;
                        }
                        nh.v4_client = None;
                        nh.last_v4_ip = None;
                        NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                        let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                        let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                        flush_rmnet_stale_family(flush_if, flush_tbl, Some(libc::AF_INET as u8)).await;
                    }
                    if !cfg.ip_family.wants_v6() && (nh.v6_client.is_some() || nh.last_v6_ip.is_some()) {
                        if let (Some(cli), Some(hdl)) = (&nh.v6_client, nh.v6_handle.take()) {
                            let _ = stop_wds_verified(cli.as_ref(), hdl).await;
                        }
                        nh.v6_client = None;
                        nh.last_v6_ip = None;
                        nh.last_v6_key = None;
                        NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                        let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                        let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                        flush_rmnet_stale_family(flush_if, flush_tbl, Some(libc::AF_INET6 as u8)).await;
                    }
                }

                let run_sim_epoch = super::current_sim_epoch();
                let manual_batch = h
                    .reconnect_queue
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take_next_for_run(supervisor_id, run_sim_epoch, &cfg);
                if let Some((batch_id, fam)) = manual_batch {
                    let gen_guard = StopGenerationGuard::capture(&h, bus.as_ref(), supervisor_id).await;
                    let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                    let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                    let mut stop_ok = true;
                    let mut aborted = false;
                    if fam.v4 {
                        if !gen_guard.is_current(&h, bus.as_ref()).await {
                            aborted = true;
                        } else {
                            if let (Some(cli), Some(hdl)) = (&nh.v4_client, nh.v4_handle.take())
                                && stop_wds_verified(cli.as_ref(), hdl).await == WdsStopOutcome::StopUnconfirmed
                            {
                                stop_ok = false;
                                state.push_daemon_log("dataplane: WDS v4 reconnect stop unconfirmed within 3s");
                            }
                            nh.v4_client = None;
                            nh.last_v4_ip = None;
                            nh.v4_backoff.reset();
                            nh.v4_next_retry_ms = 0;
                            nh.v4_last_error = None;
                            NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                        }
                    }
                    if !aborted && fam.v6 {
                        if !gen_guard.is_current(&h, bus.as_ref()).await {
                            aborted = true;
                        } else {
                            if let (Some(cli), Some(hdl)) = (&nh.v6_client, nh.v6_handle.take())
                                && stop_wds_verified(cli.as_ref(), hdl).await == WdsStopOutcome::StopUnconfirmed
                            {
                                stop_ok = false;
                                state.push_daemon_log("dataplane: WDS v6 reconnect stop unconfirmed within 3s");
                            }
                            nh.v6_client = None;
                            nh.last_v6_ip = None;
                            nh.last_v6_key = None;
                            nh.v6_backoff.reset();
                            nh.v6_next_retry_ms = 0;
                            nh.v6_last_error = None;
                            NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                        }
                    }
                    let flush_fam = match fam.as_str() {
                        "ipv4" => Some(libc::AF_INET as u8),
                        "ipv6" => Some(libc::AF_INET6 as u8),
                        _ => None,
                    };
                    if !is_wds_connected() {
                        NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                        NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Release);
                    }
                    if !aborted && gen_guard.is_current(&h, bus.as_ref()).await {
                        flush_rmnet_stale_family(flush_if, flush_tbl, flush_fam).await;
                        nh.netlink_backoff.reset();
                    }
                    let outcome = if aborted {
                        super::ReconnectProgress::Retired
                    } else if stop_ok {
                        super::ReconnectProgress::Completed
                    } else {
                        super::ReconnectProgress::StopUnconfirmed
                    };
                    h.reconnect_queue
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .finish_running(batch_id, supervisor_id, run_sim_epoch, outcome);
                }

                NATIVE_MODE_ACTIVE.store(true, Ordering::Release);
                if cfg.ipv6_prefix_sharing
                    && !cfg.ippt
                    && native_proc_scan_due(native_tick, true)
                    && lan_ra::replace_odhcpd().await
                {
                    state.push_daemon_log(
                        "dataplane: stopped odhcpd; cellcored announces IPv6 on the LAN in native mode",
                    );
                }
                // The /proc walk (one read per process) only looks for vendor
                // daemons that started behind our back: every pass while they
                // may still be starting, once a minute after that.
                let scanned_procs = match idle_procs {
                    Some(cached) if !native_proc_scan_due(native_tick, true) => cached.to_vec(),
                    _ => crate::paths::spawn_blocking(|| {
                        proc_comms_present(&["ipacm", "QCMAP_ConnectionManager", "netmgrd"])
                    })
                    .await
                    .unwrap_or_else(|_| vec![false, false, false]),
                };
                let (need_vendor_stop, late_vendor) =
                    should_re_stop_vendor_cm(nh.vendor_daemons_stopped, scanned_procs[1], scanned_procs[2]);
                if need_vendor_stop {
                    if late_vendor {
                        state.push_daemon_log(format!(
                            "dataplane: re-stopping late-started vendor CM daemons in native mode (qcmap={}, netmgrd={})",
                            scanned_procs[1], scanned_procs[2]
                        ));
                    }
                    stop_vendor_cm_daemons().await;
                    nh.vendor_daemons_stopped = true;
                } else {
                    cached_tick_procs = Some([scanned_procs[0], scanned_procs[1], scanned_procs[2]]);
                }
                if mwan3_is_active() {
                    let was_stopped = nh.mwan3_stopped;
                    if stop_mwan3_if_active().await {
                        nh.mwan3_stopped = true;
                        state.push_daemon_log(if was_stopped {
                            "dataplane: re-stopped late-started mwan3 in native mode"
                        } else {
                            "dataplane: stopped mwan3 for native routing"
                        });
                    }
                }

                ensure_native_rmnet_link(&state, &cfg, &mut nh, &mut snap.warnings).await;
                persist_native_handoff_state(&nh, &cfg, true);

                let ps_ready = snap.nas_sys.as_ref().is_some_and(|s| s.registered);
                if !ps_ready {
                    NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                    NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Release);
                    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                    if !flushed_unregistered {
                        nh.v4_client = None;
                        nh.v6_client = None;
                        nh.v4_handle = None;
                        nh.v6_handle = None;
                        nh.last_v4_ip = None;
                        nh.last_v6_ip = None;
                        nh.last_v6_key = None;
                        let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                        let prev_sig = nh
                            .last_applied_sig
                            .clone()
                            .unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        let flush_tbl = prev_sig.route_table;
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, true, &mut snap.warnings).await;
                        if cfg.manage_dns && nh.saved_resolv.is_some() {
                            nh.applied_dns.clear();
                            if let Err(e) = restore_native_dns(&mut nh.saved_resolv).await {
                                snap.warnings.push(format!("restore native DNS: {e}"));
                            }
                        }
                        flush_rmnet_stale_state(flush_if, flush_tbl).await;
                        persist_native_handoff_state(&nh, &cfg, true);
                        held = None;
                        session_hold::release();
                        lan_ra::announce(None);
                        flushed_unregistered = true;
                        state.push_daemon_log("dataplane: immediately flushed stale rmnet/IPA/DNS state after PS registration loss");
                    }
                    snap.supervisor_state = "native-waiting-registration".into();
                } else {
                    flushed_unregistered = false;
                    let mut v4_rt = None;
                    let mut v6_rt = None;
                    let mut v4_failed_this_tick = false;
                    let mut v6_failed_this_tick = false;
                    let mut v4_retry_delay: Option<Duration> = None;
                    let mut v6_retry_delay: Option<Duration> = None;
                    let mut netlink_err = false;
                    let mut netlink_delay: Option<Duration> = None;
                    let now_ms = crate::state::mono_ms();
                    let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                    let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);

                    // 0a. A client whose socket has died can never answer again and would
                    //     otherwise block its family forever: treat it as a dropped bearer.
                    if nh.v4_client.as_ref().is_some_and(|c| !c.is_alive()) {
                        nh.v4_client = None;
                        nh.v4_handle = None;
                        nh.last_v4_ip = None;
                        nh.v4_zombie_pending = false;
                        NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                        snap.wds_v4.state = "disconnected";
                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                    }
                    if nh.v6_client.as_ref().is_some_and(|c| !c.is_alive()) {
                        nh.v6_client = None;
                        nh.v6_handle = None;
                        nh.last_v6_ip = None;
                        nh.last_v6_key = None;
                        nh.v6_zombie_pending = false;
                        NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                        snap.wds_v6.state = "disconnected";
                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                    }

                    // 0b. Zombie PDN flagged by the background liveness probe: stop that family's
                    //     session here so step 2 below starts a fresh one in the same pass.
                    if std::mem::take(&mut nh.v4_zombie_pending) && nh.v4_client.is_some() {
                        let fails = nh.v4_probe_failures;
                        state.push_daemon_log(format!(
                            "dataplane: zombie IPv4 PDN detected on {flush_if} ({fails} consecutive probe failures); triggering surgical IPv4 WDS reconnect"
                        ));
                        crate::obs::emit(
                            crate::obs::EventKind::BearerChange,
                            crate::obs::Severity::Warning,
                            format!("Zombie IPv4 PDN detected on {flush_if}; reconnecting IPv4 bearer"),
                            serde_json::json!({
                                "family": "v4",
                                "iface": flush_if,
                                "reason": "zombie_pdn",
                                "failures": fails,
                            }),
                        );
                        if let (Some(cli), Some(hdl)) = (&nh.v4_client, nh.v4_handle.take()) {
                            let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
                        }
                        nh.v4_client = None;
                        nh.last_v4_ip = None;
                        nh.v4_backoff.reset();
                        nh.v4_next_retry_ms = 0;
                        nh.v4_last_error = Some("zombie PDN probe failure".into());
                        nh.v4_usable = None;
                        nh.v4_probe_failures = 0;
                        set_wds_family_usable(false, None);
                        NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                        // Verify the replacement bearer soon instead of a full standby interval later.
                        nh.last_liveness_probe_ms =
                            crate::state::mono_ms().saturating_sub(LIVENESS_PROBE_STANDBY_MS - LIVENESS_PROBE_RETRY_MS);
                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                    }
                    if std::mem::take(&mut nh.v6_zombie_pending) && nh.v6_client.is_some() {
                        let fails = nh.v6_probe_failures;
                        state.push_daemon_log(format!(
                            "dataplane: zombie IPv6 PDN detected on {flush_if} ({fails} consecutive probe failures); triggering surgical IPv6 WDS reconnect"
                        ));
                        crate::obs::emit(
                            crate::obs::EventKind::BearerChange,
                            crate::obs::Severity::Warning,
                            format!("Zombie IPv6 PDN detected on {flush_if}; reconnecting IPv6 bearer"),
                            serde_json::json!({
                                "family": "v6",
                                "iface": flush_if,
                                "reason": "zombie_pdn",
                                "failures": fails,
                            }),
                        );
                        if let (Some(cli), Some(hdl)) = (&nh.v6_client, nh.v6_handle.take()) {
                            let _ = wds::stop_network_interface(cli.as_ref(), hdl).await;
                        }
                        nh.v6_client = None;
                        nh.last_v6_ip = None;
                        nh.last_v6_key = None;
                        nh.v6_backoff.reset();
                        nh.v6_next_retry_ms = 0;
                        nh.v6_last_error = Some("zombie PDN probe failure".into());
                        nh.v6_usable = None;
                        nh.v6_probe_failures = 0;
                        set_wds_family_usable(true, None);
                        NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                        nh.last_liveness_probe_ms =
                            crate::state::mono_ms().saturating_sub(LIVENESS_PROBE_STANDBY_MS - LIVENESS_PROBE_RETRY_MS);
                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                    }

                    // 1. Poll existing live WDS clients; immediately strip stale netlink state on disconnect.
                    if cfg.ip_family.wants_v4()
                        && let Some(cli) = nh.v4_client.clone().filter(|c| c.is_alive())
                    {
                        if let Ok(st) = wds::get_pkt_srvc_status(cli.as_ref()).await {
                            snap.wds_v4.pkt_status = Some(st.clone());
                            if st.status == PktConnStatus::Connected && !st.reconfig_required {
                                match wds::get_runtime_settings(cli.as_ref()).await {
                                    Ok(rt) => {
                                        v4_rt = Some(rt.clone());
                                        snap.wds_v4.runtime = Some(rt);
                                        snap.wds_v4.handle = nh.v4_handle;
                                        snap.wds_v4.state = "connected";
                                        nh.v4_backoff.reset();
                                        nh.v4_next_retry_ms = 0;
                                        nh.v4_last_error = None;
                                        NATIVE_WDS_V4_CONNECTED.store(true, Ordering::Release);
                                    }
                                    Err(e) => {
                                        nh.v4_client = None;
                                        nh.v4_handle = None;
                                        nh.last_v4_ip = None;
                                        NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                                        v4_failed_this_tick = true;
                                        let d = nh.v4_backoff.next_delay();
                                        nh.v4_next_retry_ms = crate::state::mono_ms().saturating_add(d.as_millis() as u64);
                                        v4_retry_delay = Some(d);
                                        let msg = format!("get_runtime_settings: {e}");
                                        nh.v4_last_error = Some(msg.clone());
                                        snap.wds_v4.state = "backoff";
                                        snap.wds_v4.last_error = Some(msg);
                                    }
                                }
                            } else {
                                nh.v4_client = None;
                                nh.v4_handle = None;
                                nh.last_v4_ip = None;
                                NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                                snap.wds_v4.state = "disconnected";
                                let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                                teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                                flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                            }
                        } else {
                            nh.v4_client = None;
                            nh.v4_handle = None;
                            nh.last_v4_ip = None;
                            NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                            snap.wds_v4.state = "disconnected";
                            let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                            teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, true, false, &mut snap.warnings).await;
                            flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET as u8)).await;
                        }
                    }

                    if cfg.ip_family.wants_v6()
                        && let Some(cli) = nh.v6_client.clone().filter(|c| c.is_alive())
                    {
                        if let Ok(st) = wds::get_pkt_srvc_status(cli.as_ref()).await {
                            snap.wds_v6.pkt_status = Some(st.clone());
                            if st.status == PktConnStatus::Connected && !st.reconfig_required {
                                match wds::get_runtime_settings(cli.as_ref()).await {
                                    Ok(mut rt) => {
                                        keep_applied_v6_address(&mut rt, &nh);
                                        v6_rt = Some(rt.clone());
                                        snap.wds_v6.runtime = Some(rt);
                                        snap.wds_v6.handle = nh.v6_handle;
                                        snap.wds_v6.state = "connected";
                                        nh.v6_backoff.reset();
                                        nh.v6_next_retry_ms = 0;
                                        nh.v6_last_error = None;
                                        NATIVE_WDS_V6_CONNECTED.store(true, Ordering::Release);
                                    }
                                    Err(e) => {
                                        nh.v6_client = None;
                                        nh.v6_handle = None;
                                        nh.last_v6_ip = None;
                                        nh.last_v6_key = None;
                                        NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                                        let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                                        teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                                        flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                                        v6_failed_this_tick = true;
                                        let d = nh.v6_backoff.next_delay();
                                        nh.v6_next_retry_ms = crate::state::mono_ms().saturating_add(d.as_millis() as u64);
                                        v6_retry_delay = Some(d);
                                        let msg = format!("get_runtime_settings: {e}");
                                        nh.v6_last_error = Some(msg.clone());
                                        snap.wds_v6.state = "backoff";
                                        snap.wds_v6.last_error = Some(msg);
                                    }
                                }
                            } else {
                                nh.v6_client = None;
                                nh.v6_handle = None;
                                nh.last_v6_ip = None;
                                nh.last_v6_key = None;
                                NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                                snap.wds_v6.state = "disconnected";
                                let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                                teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                                flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                            }
                        } else {
                            nh.v6_client = None;
                            nh.v6_handle = None;
                            nh.last_v6_ip = None;
                            nh.last_v6_key = None;
                            NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                            snap.wds_v6.state = "disconnected";
                            let prev_sig = nh.last_applied_sig.clone().unwrap_or_else(|| AppliedCfgSig::from(&cfg));
                            teardown_ipa_and_routes(&mut nh, &flush_if, &prev_sig, false, true, &mut snap.warnings).await;
                            flush_rmnet_stale_family(flush_if.clone(), flush_tbl, Some(libc::AF_INET6 as u8)).await;
                        }
                    }

                    // 2. Start missing IPv4 and IPv6 WDS sessions CONCURRENTLY (bounded to 30 s each)
                    //    so dual-stack attach never stalls back-to-back for 4 minutes.
                    let start_v4 = cfg.ip_family.wants_v4()
                        && nh.v4_client.is_none()
                        && !v4_failed_this_tick
                        && now_ms >= nh.v4_next_retry_ms;
                    let start_v6 = cfg.ip_family.wants_v6()
                        && nh.v6_client.is_none()
                        && !v6_failed_this_tick
                        && now_ms >= nh.v6_next_retry_ms;
                    if start_v4 {
                        snap.reconnect_attempts += 1;
                    }
                    if start_v6 {
                        snap.reconnect_attempts += 1;
                    }
                    let mut v4_snap_tmp = snap.wds_v4.clone();
                    let mut v6_snap_tmp = snap.wds_v6.clone();
                    let mut v4_warns = Vec::new();
                    let mut v6_warns = Vec::new();
                    // A start attempt can take up to 30 s. Keep reading indications meanwhile.
                    // Those about a family that is not being started (an established session,
                    // NAS registration) are applied at once, so a PDN drop on the other family
                    // strips its stale rmnet state now, not 30 s later. Only the indications of
                    // a family being started wait, until its new client is known.
                    let mut deferred_inds: Vec<QmiIndication> = Vec::new();
                    let mut applied_during_start = false;
                    let mut wake_after_start = false;
                    let (v4_start_res, mut v6_start_res) = {
                        let starts = async { tokio::join!(
                        async {
                            if start_v4 {
                                Some(
                                    bring_up_native_family(
                                        b,
                                        &ind_tx,
                                        &cfg,
                                        4,
                                        "WDS_V4",
                                        &mut v4_snap_tmp,
                                        &mut v4_warns,
                                    )
                                    .await,
                                )
                            } else {
                                None
                            }
                        },
                        async {
                            if start_v6 {
                                Some(
                                    bring_up_native_family(
                                        b,
                                        &ind_tx,
                                        &cfg,
                                        6,
                                        "WDS_V6",
                                        &mut v6_snap_tmp,
                                        &mut v6_warns,
                                    )
                                    .await,
                                )
                            } else {
                                None
                            }
                        },
                    ) };
                        tokio::pin!(starts);
                        loop {
                            tokio::select! {
                                biased;
                                res = &mut starts => break res,
                                Some(ind) = ind_rx.recv(), if deferred_inds.len() < 1024 => {
                                    if indication_waits_for_start(&ind, start_v4, start_v6) {
                                        deferred_inds.push(ind);
                                    } else {
                                        applied_during_start = true;
                                        wake_after_start |= apply_qmi_indication(&state, &h, &mut nh, &cfg, ind).await;
                                    }
                                }
                            }
                        }
                    };
                    if (start_v4 || start_v6)
                        && let Some(old) = held.take()
                    {
                        let all_up = !matches!(v4_start_res, Some(Err(_))) && !matches!(v6_start_res, Some(Err(_)));
                        if let Some(Ok((_, _, rt))) = v6_start_res.as_mut() {
                            keep_applied_v6_address(rt, &nh);
                        }
                        finish_session_takeover(&state, old, all_up);
                    }
                    let after_ms = crate::state::mono_ms();
                    snap.warnings.extend(v4_warns);
                    snap.warnings.extend(v6_warns);

                    if cfg.ip_family.wants_v4() && nh.v4_client.is_none() && !v4_failed_this_tick {
                        if let Some(res) = v4_start_res {
                            snap.wds_v4 = v4_snap_tmp;
                            match res {
                                Ok((c, hdl, rt)) => {
                                    // Discard stale family usability and failure streak BEFORE advertising the new client.
                                    set_wds_family_usable(false, None);
                                    nh.v4_usable = None;
                                    nh.v4_probe_failures = 0;
                                    nh.v4_session = nh.v4_session.wrapping_add(1);
                                    evidence::replace_bearer(cellcore_model::Family::V4);
                                    nh.v4_client = Some(c);
                                    nh.v4_handle = Some(hdl);
                                    nh.v4_backoff.reset();
                                    nh.v4_next_retry_ms = 0;
                                    nh.v4_last_error = None;
                                    NATIVE_WDS_V4_CONNECTED.store(true, Ordering::Release);
                                    v4_rt = Some(rt);
                                }
                                Err(e) => {
                                    NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                                    let d = nh.v4_backoff.next_delay();
                                    nh.v4_next_retry_ms = after_ms.saturating_add(d.as_millis() as u64);
                                    v4_retry_delay = Some(d);
                                    let msg = e.to_string();
                                    nh.v4_last_error = Some(msg.clone());
                                    snap.wds_v4.state = "backoff";
                                    snap.wds_v4.last_error = Some(msg);
                                }
                            }
                        } else {
                            NATIVE_WDS_V4_CONNECTED.store(false, Ordering::Release);
                            let rem_ms = nh.v4_next_retry_ms.saturating_sub(after_ms);
                            v4_retry_delay = Some(Duration::from_millis(rem_ms.max(1000)));
                            snap.wds_v4.state = "backoff";
                            snap.wds_v4.last_error = nh.v4_last_error.clone();
                        }
                    }

                    if cfg.ip_family.wants_v6() && nh.v6_client.is_none() && !v6_failed_this_tick {
                        if let Some(res) = v6_start_res {
                            snap.wds_v6 = v6_snap_tmp;
                            match res {
                                Ok((c, hdl, rt)) => {
                                    // Discard stale family usability and failure streak BEFORE advertising the new client.
                                    set_wds_family_usable(true, None);
                                    nh.v6_usable = None;
                                    nh.v6_probe_failures = 0;
                                    nh.v6_session = nh.v6_session.wrapping_add(1);
                                    evidence::replace_bearer(cellcore_model::Family::V6);
                                    nh.v6_client = Some(c);
                                    nh.v6_handle = Some(hdl);
                                    nh.v6_backoff.reset();
                                    nh.v6_next_retry_ms = 0;
                                    nh.v6_last_error = None;
                                    NATIVE_WDS_V6_CONNECTED.store(true, Ordering::Release);
                                    v6_rt = Some(rt);
                                }
                                Err(e) => {
                                    NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                                    let d = nh.v6_backoff.next_delay();
                                    nh.v6_next_retry_ms = after_ms.saturating_add(d.as_millis() as u64);
                                    v6_retry_delay = Some(d);
                                    let msg = e.to_string();
                                    nh.v6_last_error = Some(msg.clone());
                                    snap.wds_v6.state = "backoff";
                                    snap.wds_v6.last_error = Some(msg);
                                }
                            }
                        } else {
                            NATIVE_WDS_V6_CONNECTED.store(false, Ordering::Release);
                            let rem_ms = nh.v6_next_retry_ms.saturating_sub(after_ms);
                            v6_retry_delay = Some(Duration::from_millis(rem_ms.max(1000)));
                            snap.wds_v6.state = "backoff";
                            snap.wds_v6.last_error = nh.v6_last_error.clone();
                        }
                    }

                    if !deferred_inds.is_empty() || applied_during_start {
                        let mut wake_again = wake_after_start;
                        for ind in deferred_inds {
                            wake_again |= apply_qmi_indication(&state, &h, &mut nh, &cfg, ind).await;
                        }
                        {
                            let stored = h.snapshot.read().await;
                            snap.indications_received = stored.indications_received;
                            snap.last_indication = stored.last_indication.clone();
                        }
                        // A session that dropped while the other family was starting is gone:
                        // do not configure the kernel for it.
                        if nh.v4_client.is_none() && v4_rt.take().is_some() {
                            snap.wds_v4.state = "disconnected";
                            snap.wds_v4.runtime = None;
                            snap.wds_v4.handle = None;
                        }
                        if nh.v6_client.is_none() && v6_rt.take().is_some() {
                            snap.wds_v6.state = "disconnected";
                            snap.wds_v6.runtime = None;
                            snap.wds_v6.handle = None;
                        }
                        if wake_again {
                            h.wake.notify_one();
                        }
                    }

                    NATIVE_WDS_V4_CONNECTED.store(v4_rt.is_some(), Ordering::Release);
                    NATIVE_WDS_V6_CONNECTED.store(v6_rt.is_some(), Ordering::Release);
                    if (v4_rt.is_some() || v6_rt.is_some()) && nh.last_disconnected_ms > 0 {
                        let gap_ms = crate::state::mono_ms().saturating_sub(nh.last_disconnected_ms);
                        crate::obs::perf::record_reconnect_ms(gap_ms);
                        crate::obs::perf::record_wan_gap_ms(gap_ms);
                        nh.last_disconnected_ms = 0;
                    }
                    if v4_rt.is_none() && v6_rt.is_none() && cfg.manage_dns && nh.saved_resolv.is_some() {
                        nh.applied_dns.clear();
                        let _ = restore_native_dns(&mut nh.saved_resolv).await;
                        persist_native_handoff_state(&nh, &cfg, true);
                    }

                    let cur_sig = AppliedCfgSig::from(&cfg);
                    let v4_changed = v4_rt.as_ref().and_then(|r| r.ipv4_addr.clone()) != nh.last_v4_ip;
                    let v6_changed = ipv6_bearer_changed(v6_rt.as_ref(), nh.last_v6_key.as_ref());
                    // A reconfiguration may replace an address without dropping WDS.
                    if v4_changed && nh.last_v4_ip.is_some() {
                        evidence::replace_bearer(cellcore_model::Family::V4);
                    }
                    if v6_changed && nh.last_v6_key.is_some() {
                        evidence::replace_bearer(cellcore_model::Family::V6);
                    }
                    let own_mtu = crate::paths::spawn_blocking(crate::reconcile::mtu_override).await.ok().flatten();
                    let desired_mtu = own_mtu.unwrap_or_else(|| {
                        resolve_dual_stack_link_mtu(
                            v4_rt.as_ref().and_then(|r| r.mtu),
                            v6_rt.as_ref().and_then(|r| r.mtu),
                        )
                    });
                    let mtu_changed = desired_mtu != nh.last_link_mtu;
                    let cfg_changed = nh.last_applied_sig.as_ref() != Some(&cur_sig);
                    // Drift re-applies only the family whose address/route went missing.
                    let force_v4 = std::mem::take(&mut nh.force_reapply_v4);
                    let force_v6 = std::mem::take(&mut nh.force_reapply_v6);
                    let apply_v4 = cfg_changed || v4_changed || (force_v4 && v4_rt.is_some());
                    let apply_v6 = cfg_changed || v6_changed || (force_v6 && v6_rt.is_some());
                    let has_v4 = v4_rt.as_ref().and_then(|r| r.ipv4_addr.as_ref()).is_some();
                    let has_v6 = v6_rt.as_ref().and_then(|r| r.ipv6_addr.as_ref()).is_some();
                    // Keep the `forward` MSS clamp chain active even when `cfg.ippt == true`
                    // (only omit `postrouting masquerade` when `cfg.ippt && cfg.ippt_skip_nat`).
                    let want_masq = has_v4 && !(cfg.ippt && cfg.ippt_skip_nat);
                    let dmz_ip = if !cfg.ippt && has_v4 {
                        match cfg.dmz_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                            Some(raw) => match validate_dmz_ip(raw) {
                                Ok(ip) => Some(ip),
                                Err(e) => {
                                    snap.warnings.push(e);
                                    None
                                }
                            },
                            None => None,
                        }
                    } else {
                        None
                    };
                    if (apply_v4 || apply_v6 || mtu_changed) && (v4_rt.is_some() || v6_rt.is_some()) {
                        if cfg_changed && nh.last_applied_sig.is_some() {
                            // The bearer stays up and NAT is re-applied below in one transaction
                            // (new masquerade/flowtable setting included): do not remove it first.
                            let keep_nat = (has_v4 || has_v6) && native_nat_refresh_is_atomic();
                            teardown_ipa_and_dns(&mut nh, &cfg, !cfg.manage_dns, keep_nat, &mut snap.warnings).await;
                        } else if (apply_v4 || apply_v6)
                            && let Some(prev) = nh.last_applied_sig.as_ref().cloned()
                        {
                            let tear_iface = nh.last_resolved_iface.clone().unwrap_or_else(|| prev.iface.clone());
                            teardown_ipa_and_routes(
                                &mut nh,
                                &tear_iface,
                                &prev,
                                apply_v4,
                                apply_v6,
                                &mut snap.warnings,
                            )
                            .await;
                        }
                        // Firewall first: masquerade, the MSS clamp and the forward-accept rule are
                        // in place before the default route makes the bearer reachable from the LAN.
                        let want_flow = effective_flow_offload(&cfg, &mut snap.warnings);
                        let mut nat_applied = false;
                        if has_v4 || has_v6 {
                            let (pre_if, pre_mux) = (cfg.iface.clone(), cfg.mux_id);
                            let pre_resolved = tokio::task::spawn_blocking(move || {
                                netlink::list_links().ok().and_then(|links| {
                                    netlink::resolve_rmnet_link(&links, &pre_if, pre_mux).map(|l| l.name.clone())
                                })
                            })
                            .await
                            .ok()
                            .flatten();
                            if let Some(pre_iface) = pre_resolved {
                                apply_native_nat(
                                    &mut nh,
                                    &pre_iface,
                                    want_masq,
                                    desired_mtu,
                                    want_flow,
                                    dmz_ip,
                                    &mut snap.warnings,
                                )
                                .await;
                                nat_applied = true;
                            }
                        }
                        match apply_native_netlink(
                            &cfg,
                            v4_rt.as_ref(),
                            v6_rt.as_ref(),
                            apply_v4,
                            apply_v6,
                            mtu_changed,
                            nh.ippt_armed.as_ref().map(|a| a.ip),
                        )
                        .await
                        {
                            Ok(applied) => {
                                let prev_v4_for_ct = nh.last_applied_v4_ip.clone();
                                let prev_v6_key_for_ct = nh.last_applied_v6_key.clone();
                                let prev_v6_ip_for_ct = nh.last_applied_v6_ip.clone();
                                snap.netlink_updates += 1;
                                let resolved_iface = applied.resolved_iface.clone();
                                nh.last_link_mtu = applied.link_mtu;
                                if apply_v4 {
                                    let new_v4 = applied.v4_ip.map(|ip| ip.to_string());
                                    nh.last_v4_ip = new_v4.clone();
                                    if new_v4.is_some() {
                                        nh.last_applied_v4_ip = new_v4;
                                    }
                                    if !applied.ippt_kept {
                                        nh.ippt_armed = None;
                                    }
                                    nh.ippt_host_ip = applied.ippt_host_ip;
                                    nh.ippt_proxy_arp_active = applied.ippt_host_ip.is_some();
                                }
                                if apply_v6 {
                                    let new_v6_key = v6_rt.as_ref().and_then(ipv6_bearer_key);
                                    nh.last_v6_ip = applied.v6_addr_str.clone();
                                    nh.last_v6_key = new_v6_key.clone();
                                    if applied.v6_addr_str.is_some() {
                                        nh.last_applied_v6_ip = applied.v6_addr_str.clone();
                                    }
                                    if new_v6_key.is_some() {
                                        nh.last_applied_v6_key = new_v6_key;
                                    }
                                    nh.v6_dns_routes = applied.v6_dns;
                                    if let Some(v6_s) = applied.v6_addr_str.as_deref()
                                        && let Ok(v6_addr) = v6_s.parse::<Ipv6Addr>()
                                        && !v6_addr.is_unspecified()
                                        && !v6_addr.is_loopback()
                                        && !v6_addr.is_multicast()
                                        && !v6_addr.is_unicast_link_local()
                                    {
                                        let new_prefix = mask_ipv6_prefix(v6_addr, 64);
                                        if let Some(old_prefix) = nh.prev_v6_prefix
                                            && old_prefix != new_prefix
                                        {
                                            state.push_daemon_log(format!(
                                                "dataplane: native IPv6 prefix rotated {old_prefix}/64 -> {new_prefix}/64; broadcasting RFC 9096 deprecation RAs on br-lan"
                                            ));
                                            let st_ra = state.clone();
                                            tokio::spawn(async move {
                                                if let Err(e) = send_rfc9096_deprecate_ra_on_lan(old_prefix).await {
                                                    st_ra.push_daemon_log(format!(
                                                        "dataplane: RFC 9096 deprecation RA skipped/failed for {old_prefix}/64: {e}"
                                                    ));
                                                }
                                            });
                                        }
                                        nh.prev_v6_prefix = Some(new_prefix);
                                    }
                                }
                                nh.last_applied_sig = Some(cur_sig);
                                nh.last_resolved_iface = Some(resolved_iface.clone());

                                let _ = flush_stale_wan_conntrack_and_reload_odhcpd(
                                    prev_v4_for_ct.as_deref(),
                                    v4_changed && applied.v4_ip.is_some(),
                                    prev_v6_key_for_ct.as_ref(),
                                    prev_v6_ip_for_ct.as_deref(),
                                    v6_changed && applied.v6_addr_str.is_some(),
                                )
                                .await;

                                // Tuning is per interface, not per bearer: a reconnect on the same
                                // interface keeps it (the 60 s drift check re-applies anything lost).
                                if cfg.kernel_tuning != KernelTuningProfile::HighThroughput {
                                    nh.last_tuned_iface = None;
                                } else if nh.last_tuned_iface.as_deref() != Some(resolved_iface.as_str()) {
                                    let tune_if = resolved_iface.clone();
                                    let warns = tokio::task::spawn_blocking(move || {
                                        apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some(&tune_if))
                                    })
                                    .await
                                    .unwrap_or_default();
                                    *h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()) = warns;
                                    nh.last_tuned_iface = Some(resolved_iface.clone());
                                }

                                let ippt_mac = cfg.ippt_mac.clone().or_else(super::dhcp_lan::learned_ippt_mac);
                                if apply_v4
                                    && cfg.ippt
                                    && let Some(mac) = ippt_mac.as_deref()
                                {
                                    if let Some(v4_ip) = applied.v4_ip {
                                        let gw = v4_rt
                                            .as_ref()
                                            .and_then(|r| r.ipv4_gateway.as_deref())
                                            .and_then(|s| s.parse::<Ipv4Addr>().ok());
                                        match write_ippt_dnsmasq_conf(mac, v4_ip, gw).await {
                                            Ok(()) => nh.ippt_dnsmasq_active = true,
                                            Err(e) => snap.warnings.push(format!("IPPT dnsmasq config: {e}")),
                                        }
                                    }
                                } else if !cfg.ippt
                                    && (nh.ippt_dnsmasq_active
                                        || Path::new(&crate::paths::p(IPPT_DNSMASQ_CONF_PATH)).exists())
                                {
                                    if let Err(e) = remove_ippt_dnsmasq_conf().await {
                                        snap.warnings.push(e);
                                    }
                                    nh.ippt_dnsmasq_active = false;
                                }

                                if apply_v6
                                    && cfg.ipv6_prefix_sharing
                                    && let Some(v6_s) = applied.v6_addr_str.as_deref()
                                    && let Some(prefix64) = ipv6_upper64_prefix(v6_s)
                                    && nh.ipa_v6_sharing_prefix.as_deref() != Some(prefix64.as_str())
                                {
                                    match super::ipa::share_v6_prefix(&prefix64, &resolved_iface).await {
                                        Ok(true) => nh.ipa_v6_sharing_prefix = Some(prefix64),
                                        Ok(false) => {}
                                        Err(e) => snap.warnings.push(e),
                                    }
                                }

                                // Keep embedded RFC 2131 Dynamic-MAC IPPT server synced with live cellular WAN IPv4/DNS.
                                {
                                    let wan_v4 = v4_rt
                                        .as_ref()
                                        .and_then(|r| r.ipv4_addr.as_deref())
                                        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
                                    let wan_dns: Vec<std::net::Ipv4Addr> =
                                        collect_runtime_dns(v4_rt.as_ref(), v6_rt.as_ref())
                                            .into_iter()
                                            .filter_map(|s| s.parse::<std::net::Ipv4Addr>().ok())
                                            .collect();
                                    super::dhcp_lan::update_live_ippt_wan(wan_v4, wan_dns);
                                }

                                if cfg.manage_dns {
                                    let mut dns = collect_runtime_dns(v4_rt.as_ref(), v6_rt.as_ref());
                                    if cfg.ippt {
                                        // The gateway has no IPv4 of its own then: servers it can
                                        // reach come first, or every lookup waits for the others.
                                        dns.sort_by_key(|s| !s.contains(':'));
                                    }
                                    if cfg_changed || dns != nh.applied_dns {
                                        match apply_native_dns(&mut nh.saved_resolv, &dns).await {
                                            Ok(true) => nh.applied_dns = dns,
                                            Ok(false) => {
                                                let _ = restore_native_dns(&mut nh.saved_resolv).await;
                                                nh.applied_dns.clear();
                                            }
                                            Err(e) => snap.warnings.push(format!("native DNS: {e}")),
                                        }
                                    }
                                }

                                // Normally done above, before the route. Repeat only if it could not
                                // run there (link not resolvable yet), the kernel resolved a
                                // different interface/MTU, or the first attempt failed.
                                if (has_v4 || has_v6)
                                    && (!nat_applied
                                        || nh.native_nat.as_ref().is_none_or(|st| {
                                            st.iface != resolved_iface
                                                || st.link_mtu != applied.link_mtu.clamp(1280, 1500)
                                                || st.dmz_ip != dmz_ip
                                        }))
                                {
                                    apply_native_nat(
                                        &mut nh,
                                        &resolved_iface,
                                        want_masq,
                                        applied.link_mtu,
                                        want_flow,
                                        dmz_ip,
                                        &mut snap.warnings,
                                    )
                                    .await;
                                }
                                // The bearer forwards now; only here is the fw4 include written
                                // and validated (`fw4 check` can take seconds).
                                sync_native_fw4_include(&mut nh, &mut snap.warnings).await;
                                persist_native_handoff_state(&nh, &cfg, true);
                                nh.netlink_backoff.reset();
                            }
                            Err(e) => {
                                netlink_err = true;
                                netlink_delay = Some(nh.netlink_backoff.next_delay());
                                snap.warnings.push(format!("native netlink config: {e}"));
                            }
                        }
                    } else if v4_rt.is_some() || v6_rt.is_some() {
                        nh.netlink_backoff.reset();
                        let forced_heal = FORCE_FW_HEAL.swap(false, Ordering::AcqRel);
                        // Self-heal firewall rules immediately on fw4 reload notification or ~every 60s.
                        if (forced_heal || native_tick.is_multiple_of(4))
                            && let Some(active_iface) = nh.last_resolved_iface.clone()
                        {
                            let last_mtu = nh.last_link_mtu;
                            let want_flow = effective_flow_offload(&cfg, &mut snap.warnings);
                            if heal_native_firewall_if_needed(
                                &mut nh,
                                &active_iface,
                                want_masq,
                                last_mtu,
                                want_flow,
                                dmz_ip,
                                &mut snap.warnings,
                            )
                            .await
                            {
                                state.push_daemon_log("dataplane: healed missing fw4/nft/iptables native rules");
                            }
                        }
                    }

                    // Also when the device is learned only now, or is another one.
                    if cfg.ippt
                        && let Some(rt4) = v4_rt.as_ref()
                        && let Some(ip) = rt4.ipv4_addr.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok())
                        && let Some(iface) = nh.last_resolved_iface.clone()
                        && let Some(mac) = cfg.ippt_mac.clone().or_else(super::dhcp_lan::learned_ippt_mac)
                    {
                        let want = ippt_offload::Armed { ip, mac };
                        if nh.ippt_armed.as_ref() != Some(&want) {
                            let mtu = own_mtu.or(rt4.mtu).filter(|m| (1280..=1500).contains(m));
                            let path = ippt_offload::Path { iface, table: cfg.route_table, mtu };
                            match ippt_offload::arm(&cfg, &path, &want).await {
                                Ok(true) => {
                                    nh.ipa_ippt_active = true;
                                    nh.ipa_ippt_mac = Some(want.mac.clone());
                                    state.push_daemon_log("dataplane: passthrough handed to the modem's packet hardware");
                                }
                                Ok(false) => snap.warnings.push("/usr/bin/ipa not found; passthrough runs through the processor".into()),
                                Err(e) => snap.warnings.push(format!("passthrough runs through the processor: {e}")),
                            }
                            // Once per session and device, whatever came of it.
                            nh.ippt_armed = Some(want);
                            persist_native_handoff_state(&nh, &cfg, true);
                        }
                    }

                    if v4_rt.is_none() {
                        nh.v4_usable = None;
                        nh.v4_probe_failures = 0;
                        set_wds_family_usable(false, None);
                    }
                    if v6_rt.is_none() {
                        nh.v6_usable = None;
                        nh.v6_probe_failures = 0;
                        set_wds_family_usable(true, None);
                    }
                    if !cfg.ipv6_prefix_sharing || cfg.ippt {
                        lan_ra::stop_now();
                    } else {
                        lan_ra::announce(lan_announcement(v6_rt.as_ref(), &nh).map(|a| {
                            match super::dhcp_lan::configured_dns_v6() {
                                Some(own) => lan_ra::Announcement { rdnss: own, ..a },
                                None => a,
                            }
                        }));
                    }

                    // 3. Poll QMI WDS hardware packet statistics (drops/overflows) every 30 s.
                    let stats_now_ms = crate::state::mono_ms();
                    if let Some(cli) = nh
                        .v4_client
                        .as_ref()
                        .or(nh.v6_client.as_ref())
                        .filter(|c| c.is_alive())
                    {
                        if nh.last_wds_stats_ms == 0
                            || stats_now_ms.saturating_sub(nh.last_wds_stats_ms) >= WDS_STATS_POLL_INTERVAL_MS
                        {
                            nh.last_wds_stats_ms = stats_now_ms;
                            if let Ok(pstats) = wds::get_pkt_statistics(cli.as_ref()).await {
                                nh.wds_tx_drops = pstats.tx_dropped;
                                nh.wds_rx_drops = pstats.rx_dropped;
                                nh.wds_tx_overflows = pstats.tx_overflows;
                                nh.wds_rx_overflows = pstats.rx_overflows;
                            }
                        }
                    } else {
                        nh.last_wds_stats_ms = 0;
                        nh.wds_tx_drops = None;
                        nh.wds_rx_drops = None;
                        nh.wds_tx_overflows = None;
                        nh.wds_rx_overflows = None;
                    }

                    // 4. Zombie-PDN detection runs off this loop: the wait below schedules a
                    //    background probe round and step 0b acts on its verdict.
                    let (healthy, sleep_dur, sup_state) = evaluate_native_bearer_health(
                        v4_rt.is_some(),
                        v6_rt.is_some(),
                        netlink_err,
                        v4_retry_delay,
                        v6_retry_delay,
                        netlink_delay,
                    );
                    if healthy {
                        let _ = NATIVE_CONNECTED_SINCE.compare_exchange(
                            0,
                            crate::state::mono_ms(),
                            Ordering::Release,
                            Ordering::Relaxed,
                        );
                    } else if v4_rt.is_none() && v6_rt.is_none() {
                        NATIVE_CONNECTED_SINCE.store(0, Ordering::Release);
                        NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Release);
                    }
                    next_sleep = if healthy && !dataplane_watched(&state) && sleep_dur <= Duration::from_secs(15) {
                        Duration::from_secs(60)
                    } else {
                        sleep_dur
                    };
                    snap.supervisor_state = sup_state;
                }
            }
        }

        // Self-heal drifted high-throughput sysctls (incl. late S98postboot.init cpu_gov/autosleep)
        // regardless of whether the cellular bearer is attached yet (~every 60s).
        let active_iface = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
        if cfg.kernel_tuning == KernelTuningProfile::HighThroughput && loop_tick.is_multiple_of(4) {
            let iface_chk = active_iface.clone();
            let healed = tokio::task::spawn_blocking(move || {
                if kernel_tuning_drifted(&iface_chk) {
                    Some(apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some(&iface_chk)))
                } else {
                    None
                }
            })
            .await
            .unwrap_or(None);
            if let Some(warns) = healed {
                *h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()) = warns;
                // The vendor's interrupt balancer moves things under load: once an hour is enough.
                if healed_logged_at.is_none_or(|t: std::time::Instant| t.elapsed() >= Duration::from_secs(3600)) {
                    healed_logged_at = Some(std::time::Instant::now());
                    state.push_daemon_log("dataplane: healed drifted high-throughput sysctls");
                }
            }
        }

        if take_legacy_nft_cleanup_pending() {
            let (dropped_ip, dropped_ip6) =
                cleanup_redundant_legacy_filter_tables(&mut snap.warnings).await;
            if dropped_ip || dropped_ip6 {
                state.push_daemon_log(format!(
                    "dataplane: removed redundant legacy nft filter tables (ip={dropped_ip}, ip6={dropped_ip6})"
                ));
            }
            if cfg.kernel_tuning == KernelTuningProfile::HighThroughput {
                let pruned = prune_legacy_fw4_alg_helpers(&mut snap.warnings).await;
                if pruned > 0 {
                    state.push_daemon_log(format!(
                        "dataplane: pruned {pruned} unused legacy fw4 ALG ct helper rule(s)"
                    ));
                }
            }
        }

        if cfg.sfe_fastpath && loop_tick.is_multiple_of(4) && !is_sfe_loaded() {
            snap.warnings.extend(
                reconcile_sfe_fastpath_with_guard(
                    true,
                    false,
                    cfg.preserve_ipa_offload,
                    cfg.ippt,
                )
                .await,
            );
        }

        snap.ipa_cli_present = Path::new(&crate::paths::p("/usr/bin/ipa")).exists();
        snap.sfe_loaded = is_sfe_loaded();
        snap.applied_dns = nh.applied_dns.clone();
        snap.active_ippt_mac = nh.ipa_ippt_mac.clone();
        snap.ipa_ippt_active = nh.ipa_ippt_active;
        snap.ipa_v6_sharing_prefix = nh.ipa_v6_sharing_prefix.clone();
        snap.v4_usable = nh.v4_usable;
        snap.v6_usable = nh.v6_usable;
        snap.v4_probe_failures = nh.v4_probe_failures;
        snap.v6_probe_failures = nh.v6_probe_failures;
        snap.wds_tx_drops = nh.wds_tx_drops;
        snap.wds_rx_drops = nh.wds_rx_drops;
        snap.wds_tx_overflows = nh.wds_tx_overflows;
        snap.wds_rx_overflows = nh.wds_rx_overflows;
        let tw = h.tuning_warnings.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let have_kernel = KERNEL_TELEMETRY_AT_MS.load(Ordering::Relaxed) != 0;
        // Without the process flags of this pass the collection would walk
        // /proc itself, so it runs then as well.
        if cached_tick_procs.is_none()
            || kernel_telemetry_due(loop_tick, dataplane_watched(&state), have_kernel)
        {
            snap.kernel =
                collect_kernel_telemetry_async(cfg.kernel_tuning, tw, Some(active_iface), cached_tick_procs).await;
            KERNEL_TELEMETRY_AT_MS.store(crate::state::mono_ms().max(1), Ordering::Relaxed);
        } else {
            // Nobody is looking: keep the last collection, with this pass's
            // process flags and tuning warnings.
            let mut kernel = h.snapshot.read().await.kernel.clone();
            if let Some(p) = cached_tick_procs {
                kernel.ipacm_running = p[0];
                kernel.qcmap_running = p[1];
                kernel.netmgrd_running = p[2];
            }
            kernel.active_tuning = cfg.kernel_tuning;
            kernel.tuning_warnings = tw;
            snap.kernel = kernel;
        }
        snap.hw_offload_mode = snap.kernel.ipa_offload.hw_offload_mode.clone();
        snap.eth_hardware_offload_pct = snap.kernel.ipa_offload.eth_hardware_offload_pct;
        set_hw_offload_active(!matches!(snap.hw_offload_mode.as_str(), "" | "software" | "none"));
        idle_procs = Some([snap.kernel.ipacm_running, snap.kernel.qcmap_running, snap.kernel.netmgrd_running]);
        if cfg.preserve_ipa_offload && !snap.kernel.ipa_dev_present {
            snap.warnings.push("/dev/ipa device not present".into());
        }
        if snap.kernel.ipa_offload.commands_unread {
            let w = "The modem's hardware offload no longer takes commands. Traffic may run through the processor and be slower until the gateway restarts.";
            if !std::mem::replace(&mut nh.offload_deaf_logged, true) {
                state.push_daemon_log(format!("dataplane: {w}"));
            }
            snap.warnings.push(w.into());
        }
        // Full dumps are the safety net. While the kernel reports changes as events, dump
        // only when something changed, and otherwise once every 4th pass (~60 s).
        let nl_events = netlink::event_monitor_active();
        let nl_gen = netlink::event_generation();
        let dump_current = last_nl_dump
            .as_ref()
            .is_some_and(|(g, iface)| *g == nl_gen && *iface == cfg.iface);
        if !nl_events || !dump_current || loop_tick.is_multiple_of(4) {
            refresh_netlink_into(&mut snap, &cfg.iface).await;
            last_nl_dump = Some((nl_gen, cfg.iface.clone()));
            if cfg.mode == DataplaneMode::Native {
                // In Native IPPT mode, the passthrough WAN IPv4 is intentionally NOT assigned
                // to `rmnet_data*` (to avoid `table local` trapping). Temporarily suppress
                // `last_v4_ip` during `native_drift_needs_reapply` so it does not false-trigger.
                let ippt_saved_v4 = if cfg.ippt && cfg.ippt_mac.is_some() {
                    nh.last_v4_ip.take()
                } else {
                    None
                };
                let drift_res = native_drift_needs_reapply(
                    &mut nh,
                    &snap.links,
                    &snap.addrs,
                    &snap.routes,
                    crate::state::mono_ms(),
                );
                if ippt_saved_v4.is_some() {
                    nh.last_v4_ip = ippt_saved_v4;
                }
                match drift_res {
                    DriftCheck::Reapply(reason) => {
                        state.push_daemon_log(format!(
                            "dataplane: {reason}; re-applying native link configuration"
                        ));
                        h.wake.notify_one();
                    }
                    // Not repaired yet: this dump must not count as current.
                    DriftCheck::Deferred => last_nl_dump = None,
                    DriftCheck::Clean => {}
                }
            } else {
                nh.drift_recheck_at_ms = 0;
            }
        } else {
            let stored = h.snapshot.read().await;
            snap.links = stored.links.clone();
            snap.addrs = stored.addrs.clone();
            snap.routes = stored.routes.clone();
        }
        snap.netlink_events_active = nl_events;
        snap.netlink_drift_reapplies = nh.netlink_drift_reapplies;
        snap.flow_offload_active = nh.native_nat.as_ref().is_some_and(|st| st.flow_offload);
        let ind_drops_now = qmi::qrtr::indications_dropped_total();
        snap.indications_dropped = ind_drops_now;
        if ind_drops_now != ind_drops_at_start {
            // Lost while this pass was already past its polls: run another one straight away.
            h.wake.notify_one();
        }
        snap.qrtr = qrtr_telemetry_from(b.snapshot());
        let ippt_iface = nh.last_resolved_iface.as_deref().unwrap_or(&cfg.iface);
        let (ippt_v4, ippt_dns) = extract_live_ippt_wan(&snap, ippt_iface);
        super::dhcp_lan::update_live_ippt_wan(ippt_v4, ippt_dns);
        let need_services = snap.qrtr.services.is_empty();
        {
            // Preserve fresher NAS state applied by an asynchronous indication
            // that arrived during a long session-start pass (fixes overwrite bug).
            let mut stored = h.snapshot.write().await;
            keep_newer_indications(&mut snap, &stored, nh.indicated);
            *stored = Arc::new(snap);
        }
        crate::obs::perf::record_supervisor_pass_us(
            pass_started.elapsed().as_micros().min(u64::MAX as u128) as u64,
        );
        super::phy_capacity::notify_phy_capacity_changed();

        super::note_sim_epoch_change(state.sim_switched_at_ms.load(Ordering::Acquire).max(1));
        if h.shutdown_requested.load(Ordering::Acquire) {
            break;
        }

        let sleep_deadline = tokio::time::Instant::now() + next_sleep;
        loop {
            if cfg.mode == DataplaneMode::Native
                && !live_inflight
                && is_wds_connected()
                && IMMEDIATE_LIVENESS_PROBE.swap(false, Ordering::AcqRel)
                && !crate::speedtest::is_self_traffic_active()
            {
                nh.last_liveness_probe_ms = crate::state::mono_ms();
                let probe_iface = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                spawn_liveness_probe(&nh, probe_iface, live_tx.clone());
                live_inflight = true;
            }
            let probe_wait = if cfg.mode == DataplaneMode::Native && !live_inflight {
                liveness_probe_due_in(&nh, crate::state::mono_ms())
            } else {
                None
            };
            let stall_eligible =
                cfg.mode == DataplaneMode::Native && !live_inflight && is_wds_connected();
            if !stall_eligible {
                stall_detector.reset();
            }
            stall_check_at =
                liveness::next_stall_check(stall_check_at, stall_eligible, tokio::time::Instant::now());
            let drift_wait = if cfg.mode == DataplaneMode::Native {
                drift_recheck_due_in(nh.drift_recheck_at_ms, crate::state::mono_ms())
            } else {
                None
            };
            tokio::select! {
                _ = tokio::time::sleep_until(sleep_deadline) => break,
                _ = h.wake.notified() => break,
                _ = async {
                    match stall_check_at {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {
                    stall_check_at = None;
                    if !crate::speedtest::is_self_traffic_active() {
                        let probe_iface = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                        if let Some((tx, rx)) = liveness::read_iface_pkt_counters(&probe_iface)
                            && stall_detector.observe(tx, rx, crate::state::mono_ms())
                        {
                            crate::obs::perf::record_passive_stall_probe();
                            nh.last_liveness_probe_ms = crate::state::mono_ms();
                            spawn_liveness_probe(&nh, probe_iface, live_tx.clone());
                            live_inflight = true;
                        }
                    }
                }
                _ = async {
                    match probe_wait {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending().await,
                    }
                } => {
                    nh.last_liveness_probe_ms = crate::state::mono_ms();
                    // Our own speed test saturates the bearer; a probe then says nothing.
                    if !crate::speedtest::is_self_traffic_active() {
                        let probe_iface = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                        spawn_liveness_probe(&nh, probe_iface, live_tx.clone());
                        live_inflight = true;
                    }
                }
                Some(res) = live_rx.recv() => {
                    live_inflight = false;
                    let zombie = fold_liveness_result(
                        &mut nh,
                        &res,
                        crate::state::mono_ms(),
                        crate::obs::failover::is_active(),
                    );
                    {
                        let mut guard = h.snapshot.write().await;
                        let stored = Arc::make_mut(&mut guard);
                        stored.v4_usable = nh.v4_usable;
                        stored.v6_usable = nh.v6_usable;
                        stored.v4_probe_failures = nh.v4_probe_failures;
                        stored.v6_probe_failures = nh.v6_probe_failures;
                    }
                    if zombie {
                        break;
                    }
                }
                kernel_event = async {
                    tokio::select! {
                        _ = nl_wake.notified() => true,
                        // A drift that was rate-limited is looked at again when the limit expires.
                        _ = async {
                            match drift_wait {
                                Some(d) => tokio::time::sleep(d).await,
                                None => std::future::pending().await,
                            }
                        } => false,
                    }
                } => {
                    if kernel_event {
                        // Let a burst (address + routes of one change) settle, then look once.
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                    nh.drift_recheck_at_ms = 0;
                    let nl_gen = netlink::event_generation();
                    if let Ok((links, addrs, routes)) = dump_netlink_filtered(&cfg.iface).await {
                        last_nl_dump = Some((nl_gen, cfg.iface.clone()));
                        let drift = if cfg.mode == DataplaneMode::Native {
                            let ippt_saved_v4 = if cfg.ippt && cfg.ippt_mac.is_some() {
                                nh.last_v4_ip.take()
                            } else {
                                None
                            };
                            let res = native_drift_needs_reapply(
                                &mut nh,
                                &links,
                                &addrs,
                                &routes,
                                crate::state::mono_ms(),
                            );
                            if ippt_saved_v4.is_some() {
                                nh.last_v4_ip = ippt_saved_v4;
                            }
                            res
                        } else {
                            DriftCheck::Clean
                        };
                        if drift == DriftCheck::Deferred {
                            last_nl_dump = None;
                        }
                        {
                            let mut guard = h.snapshot.write().await;
                            let stored = Arc::make_mut(&mut guard);
                            stored.links = links;
                            stored.addrs = addrs;
                            stored.routes = routes;
                            stored.netlink_drift_reapplies = nh.netlink_drift_reapplies;
                        }
                        if let DriftCheck::Reapply(reason) = drift {
                            state.push_daemon_log(format!(
                                "dataplane: {reason}; re-applying native link configuration"
                            ));
                            break;
                        }
                    }
                }
                Some(ind) = ind_rx.recv() => {
                    // Process first indication immediately (so WDS PDN drop strips stale rmnet state in <1 ms).
                    // Routine informational NAS_SYS_INFO_IND updates where registration state did not change
                    // update the cached snapshot in place without waking a full heavy supervisor pass.
                    let mut wake_now = apply_qmi_indication(&state, &h, &mut nh, &cfg, ind).await;
                    if wake_now {
                        let burst = drain_coalesced_indications(&mut ind_rx, &h.wake, QMI_IND_DEBOUNCE_WINDOW).await;
                        for extra in burst {
                            let _ = apply_qmi_indication(&state, &h, &mut nh, &cfg, extra).await;
                        }
                        break;
                    }
                    while let Ok(extra) = ind_rx.try_recv() {
                        if apply_qmi_indication(&state, &h, &mut nh, &cfg, extra).await {
                            wake_now = true;
                        }
                    }
                    if wake_now {
                        break;
                    }
                }
                ev = recv_bus_wakeup(bus_rx.as_mut(), Some(b.as_ref()), last_ssr_count, need_services) => {
                    if let QrtrBusEvent::Ssr { node, reason } = ev {
                        let cur_ssr = b.snapshot().ssr_count;
                        if cur_ssr > last_ssr_count {
                            last_ssr_count = cur_ssr;
                            handle_modem_ssr(&state, &mut ph, &mut nh, node, last_ssr_count, &reason);
                            if cfg.mode == DataplaneMode::Native {
                                let flush_if = nh.last_resolved_iface.clone().unwrap_or_else(|| cfg.iface.clone());
                                let flush_tbl = nh.last_applied_sig.as_ref().map(|s| s.route_table).unwrap_or(cfg.route_table);
                                flush_rmnet_stale_state(flush_if, flush_tbl).await;
                            }
                            pending_phy_reenable = true;
                        }
                    }
                    break;
                }
            }
        }
    }

    // Hitless shutdown on daemon restart/upgrade in Native mode: preserve live kernel
    // rmnet link, IPs, routes, NAT, IPA offload, DNS, and session uptime so forwarding
    // continues uninterrupted while the replacement cellcored process starts and re-binds.
    // Full teardown + vendor QCMAP/netmgrd restore runs on explicit uninstall (`prerm` marker)
    // or when leaving Native mode.
    let cfg = h.config.read().await.clone();
    let teardown_marker = crate::paths::p(HITLESS_TEARDOWN_MARKER);
    let force_teardown = Path::new(&teardown_marker).exists();
    let was_native = cfg.mode == DataplaneMode::Native
        || NATIVE_MODE_ACTIVE.load(Ordering::Acquire)
        || nh.has_native_state()
        || nh.vendor_daemons_stopped
        || nh.mwan3_stopped;
    if was_native && cfg.mode == DataplaneMode::Native && !force_teardown {
        state.push_daemon_log(
            "dataplane: shutdown keeps the live bearer's link, addresses, routes, NAT and IPA offload in place",
        );
        persist_native_handoff_state(&nh, &cfg, true);
        // While `nh` still owns the session sockets.
        if is_wds_connected() {
            let started = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::task::spawn_blocking(session_hold::start_for_self),
            )
            .await;
            state.push_daemon_log(if matches!(started, Ok(Ok(true))) {
                "dataplane: cellular session held for the next daemon"
            } else {
                "dataplane: could not hold the cellular session; the next daemon reconnects"
            });
        }
    } else if was_native {
        state.push_daemon_log("dataplane: tearing down native mode cleanly on shutdown");
        lan_ra::withdraw_for_exit().await;
        lan_ra::restore_odhcpd().await;
        teardown_native_handles(&state, &mut nh, &cfg, true).await;
        let iface_opt = Some(cfg.iface.clone());
        let _ = tokio::task::spawn_blocking(move || {
            apply_kernel_tuning(KernelTuningProfile::Default, iface_opt.as_deref())
        })
        .await;
        if nh.vendor_daemons_stopped || cfg.mode == DataplaneMode::Native {
            start_vendor_cm_daemons().await;
            nh.vendor_daemons_stopped = false;
        }
        if nh.mwan3_stopped {
            start_mwan3().await;
            nh.mwan3_stopped = false;
        }
        NATIVE_MODE_ACTIVE.store(false, Ordering::Release);
        clear_persisted_native_state();
        let _ = std::fs::remove_file(&teardown_marker);
    }
}

// ── Live IPPT WAN extraction (Native & Coexist modes) ───────────────────────

fn is_usable_wan_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_link_local() && !ip.is_multicast()
}

fn push_usable_ipv4_dns(wan_dns: &mut Vec<Ipv4Addr>, raw: &str) {
    if let Ok(ip) = raw.trim().parse::<Ipv4Addr>()
        && is_usable_wan_ipv4(ip)
        && !wan_dns.contains(&ip)
    {
        wan_dns.push(ip);
    }
}

pub(crate) fn extract_live_ippt_wan_with_resolv(
    snap: &DataplaneSnapshot,
    preferred_iface: &str,
    resolv_texts: &[&str],
) -> (Option<Ipv4Addr>, Vec<Ipv4Addr>) {
    let mut wan_v4 = snap
        .wds_v4
        .runtime
        .as_ref()
        .and_then(|r| r.ipv4_addr.as_deref())
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .filter(|&ip| is_usable_wan_ipv4(ip));

    if wan_v4.is_none() {
        let mut rmnet_links: Vec<&netlink::NetlinkLink> = snap
            .links
            .iter()
            .filter(|l| l.name.starts_with("rmnet_data"))
            .collect();
        rmnet_links.sort_by(|a, b| {
            let a_pref = a.name == preferred_iface;
            let b_pref = b.name == preferred_iface;
            b_pref.cmp(&a_pref).then_with(|| a.name.cmp(&b.name))
        });
        for link in rmnet_links {
            if let Some(ip) = snap
                .addrs
                .iter()
                .filter(|a| a.ifindex == link.ifindex && a.family == libc::AF_INET as u8)
                .filter_map(|a| a.address.parse::<Ipv4Addr>().ok())
                .find(|&ip| is_usable_wan_ipv4(ip))
            {
                wan_v4 = Some(ip);
                break;
            }
        }
    }

    let mut wan_dns: Vec<Ipv4Addr> = Vec::new();
    for raw in collect_runtime_dns(snap.wds_v4.runtime.as_ref(), snap.wds_v6.runtime.as_ref()) {
        push_usable_ipv4_dns(&mut wan_dns, &raw);
    }
    if wan_dns.is_empty() {
        for raw in &snap.applied_dns {
            push_usable_ipv4_dns(&mut wan_dns, raw);
        }
    }
    if wan_dns.is_empty() {
        for text in resolv_texts {
            for raw in super::dhcp_lan::parse_resolv_conf_dns(text) {
                push_usable_ipv4_dns(&mut wan_dns, &raw);
            }
            if !wan_dns.is_empty() {
                break;
            }
        }
    }
    (wan_v4, wan_dns)
}

pub(crate) fn extract_live_ippt_wan(
    snap: &DataplaneSnapshot,
    preferred_iface: &str,
) -> (Option<Ipv4Addr>, Vec<Ipv4Addr>) {
    let auto_resolv = fs::read_to_string(crate::paths::p("/tmp/resolv.conf.d/resolv.conf.auto")).ok();
    let etc_resolv = fs::read_to_string(crate::paths::p("/etc/resolv.conf")).ok();
    let mut texts: Vec<&str> = Vec::new();
    if let Some(ref s) = auto_resolv {
        texts.push(s.as_str());
    }
    if let Some(ref s) = etc_resolv {
        texts.push(s.as_str());
    }
    extract_live_ippt_wan_with_resolv(snap, preferred_iface, &texts)
}

#[cfg(test)]
mod ippt_wan_tests {
    use super::*;

    #[test]
    fn extracts_ippt_wan_from_wds_runtime_in_native_mode() {
        let mut snap = DataplaneSnapshot {
            mode: DataplaneMode::Native,
            ..Default::default()
        };
        snap.wds_v4.runtime = Some(WdsRuntimeSettings {
            ipv4_addr: Some("192.0.0.2".into()),
            ipv4_dns1: Some("1.1.1.1".into()),
            ipv4_dns2: Some("8.8.8.8".into()),
            ..Default::default()
        });
        let (v4, dns) = extract_live_ippt_wan_with_resolv(&snap, "rmnet_data0", &[]);
        assert_eq!(v4, Some(Ipv4Addr::new(192, 0, 0, 2)));
        assert_eq!(dns, vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]);
    }

    #[test]
    fn extracts_ippt_wan_from_kernel_rmnet_and_resolv_in_coexist_mode() {
        let snap = DataplaneSnapshot {
            mode: DataplaneMode::Coexist,
            links: vec![
                netlink::NetlinkLink {
                    ifindex: 7,
                    name: "rmnet_data1".into(),
                    up: true,
                    lower_up: true,
                    mtu: 1420,
                    kind: Some("rmnet".into()),
                    rmnet_mux_id: Some(2),
                    master_index: None,
                },
                netlink::NetlinkLink {
                    ifindex: 6,
                    name: "rmnet_data0".into(),
                    up: true,
                    lower_up: true,
                    mtu: 1500,
                    kind: Some("rmnet".into()),
                    rmnet_mux_id: Some(1),
                    master_index: None,
                },
            ],
            addrs: vec![netlink::NetlinkAddr {
                ifindex: 7,
                family: libc::AF_INET as u8,
                address: "100.64.20.11".into(),
                prefix_len: 32,
                scope: 0,
            }],
            ..Default::default()
        };
        let resolv = "nameserver 127.0.0.1\nnameserver 9.9.9.9\nnameserver 2606:4700:4700::1111\n";
        let (v4, dns) = extract_live_ippt_wan_with_resolv(&snap, "rmnet_data0", &[resolv]);
        assert_eq!(v4, Some(Ipv4Addr::new(100, 64, 20, 11)));
        assert_eq!(dns, vec![Ipv4Addr::new(9, 9, 9, 9)]);
    }
}

// ── REST Handlers ───────────────────────────────────────────────────────────
