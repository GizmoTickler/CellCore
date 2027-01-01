use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use crate::{
    auth::now_secs,
    parsers::{
        MimoSignalData, ServingCellInfo, clean_at_lines, mask_secret_id, merge_nr5g_mimo_layers,
        overlay_native_bearer, parse_3gpp_rel, parse_active_wwan, parse_carrier_aggregation,
        parse_mimo_signal, parse_nr5g_mimo_info, parse_qspn_operator, parse_scalar_at_value,
        parse_serving_cell, parse_temp_sensors, parse_time_advance_for_rat, read_sysfs_thermals,
    },
    smd::{AtResponse, Priority},
    state::{AppState, SignalHistoryPoint, format_now_hms, mono_ms},
};

use super::*;

pub(super) static COMPOUND_RF_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

pub fn reset_compound_rf_cache() {
    COMPOUND_RF_UNSUPPORTED.store(false, Ordering::Relaxed);
    ALIGN_BEAM_ID_UNSUPPORTED.store(false, Ordering::Relaxed);
    super::alignment::ALIGN_COMPOUND_PHY_UNSUPPORTED.store(false, Ordering::Relaxed);
}

/// Maximum age (seconds) of a QRTR `DataplaneSnapshot` for it to replace
/// redundant `/dev/smd11` AT polling (must exceed the 60 s idle QMI safety poll).
pub(crate) const QRTR_FRESH_WINDOW_SECS: u64 = 90;
/// Maximum age (milliseconds) of a `QrtrRadioSnapshot` for `AF_QIPCRTR` QMI
/// to remain the primary source of truth even when a WebSocket UI viewer is attached.
pub(crate) const QRTR_PRIMARY_FRESH_WINDOW_MS: u64 = 5_000;

/// True when native `AF_QIPCRTR` QMI telemetry is available, updated within
/// [`QRTR_FRESH_WINDOW_SECS`], and carries live NAS system or signal data.
pub(crate) fn qrtr_snapshot_is_fresh_at(
    dp: &crate::dataplane::DataplaneSnapshot,
    now_epoch_secs: u64,
) -> bool {
    dp.qrtr.available
        && dp.updated_at > 0
        && now_epoch_secs.saturating_sub(dp.updated_at) <= QRTR_FRESH_WINDOW_SECS
        && (dp.nas_sys.is_some() || dp.nas_signal.is_some())
}

pub(crate) fn qrtr_snapshot_is_fresh(dp: &crate::dataplane::DataplaneSnapshot) -> bool {
    qrtr_snapshot_is_fresh_at(dp, now_secs())
}

/// True when `QrtrRadioSnapshot` was updated within [`QRTR_PRIMARY_FRESH_WINDOW_MS`] (`< 5 s`)
/// and carries live NAS telemetry, allowing QMI to serve as the primary source of truth
/// even when `watched == true` (`0` AT commands/min for core RF/CA/4x4-MIMO polling).
pub(crate) fn qrtr_radio_is_primary_fresh_at(
    dp: &crate::dataplane::DataplaneSnapshot,
    now_mono_ms: u64,
    now_epoch_secs: u64,
) -> bool {
    if !dp.qrtr.available || (dp.nas_sys.is_none() && dp.nas_signal.is_none()) {
        return false;
    }
    if dp.qrtr_radio.updated_at_ms > 0
        && now_mono_ms.saturating_sub(dp.qrtr_radio.updated_at_ms) <= QRTR_PRIMARY_FRESH_WINDOW_MS
    {
        return true;
    }
    dp.updated_at > 0 && now_epoch_secs.saturating_sub(dp.updated_at) <= 5
}

/// True when a WebSocket viewer is connected or a metrics/UI/PHY scrape arrived
/// within the last 60 seconds.
pub(crate) fn has_active_watcher(state: &AppState) -> bool {
    state.ws_tx.receiver_count() > 0
}

/// Gate Quectel-proprietary `AT+QNWCFG` PHY queries on active watchers when
/// native QRTR QMI telemetry is already fresh.
pub(crate) fn should_poll_proprietary_phy(watched: bool, qrtr_fresh: bool) -> bool {
    watched || !qrtr_fresh
}

/// Strip `/dev/smd11` AT commands that duplicate fresh QRTR QMI `DMS`/`UIM`/`WDS`
/// state (eliminating `at_fwd` kernel `dmesg` spam and unnecessary serial I/O).
pub(crate) fn strip_qrtr_redundant_commands(cmds: &mut Vec<(String, Duration)>) {
    cmds.retain(|(c, _)| {
        !matches!(
            c.as_str(),
            "AT+CFUN?" | "AT+QUIMSLOT?" | "AT+CPIN?" | "AT+CGCONTRDP" | "AT+QMAP=\"WWAN\""
        )
    });
}

pub(super) fn cfun_from_qrtr_operating_mode(op: Option<&str>, fallback: Option<i32>) -> Option<i32> {
    match op.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("online") => Some(1),
        Some("low-power" | "lpm") => Some(0),
        Some("offline") => Some(4),
        _ => fallback,
    }
}

/// Strictly parse `+CFUN: <n>` without fabricating online defaults on failure,
/// `ERROR` replies, or duplicate contradictory lines.
pub(crate) fn parse_cfun_reply(body: &str) -> Option<i32> {
    let mut found: Option<i32> = None;
    for raw in body.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let up = trimmed.to_ascii_uppercase();
        if up == "ERROR"
            || up.starts_with("+CME ERROR")
            || up.starts_with("+CMS ERROR")
            || up == "COMMAND NOT SUPPORT"
        {
            return None;
        }
        if let Some(rest) = trimmed
            .strip_prefix("+CFUN:")
            .or_else(|| trimmed.strip_prefix("+cfun:"))
        {
            let tok = rest.trim().split(',').next()?.trim().trim_matches('"');
            let val = tok.parse::<i32>().ok().filter(|v| (0..=7).contains(v))?;
            if found.is_some() {
                return None;
            }
            found = Some(val);
        }
    }
    found
}

fn is_usable_bearer_ipv4(raw: &str) -> bool {
    raw.trim()
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_link_local() && !ip.is_multicast())
}

fn is_usable_bearer_ipv6(raw: &str) -> bool {
    raw.trim()
        .parse::<std::net::Ipv6Addr>()
        .is_ok_and(|ip| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
        })
}

/// Synthesize live cellular bearer state from `wds_v4`/`wds_v6` runtime settings
/// merged with live kernel `rmnet_data*` addresses/routes in BOTH `Native` and
/// `Coexist` modes (zero AT commands).
pub(crate) fn synthesize_qrtr_bearers(
    dp: &crate::dataplane::DataplaneSnapshot,
) -> Option<Vec<crate::parsers::WwanBearerInfo>> {
    let r4 = dp.wds_v4.runtime.as_ref();
    let r6 = dp.wds_v6.runtime.as_ref();

    // Find the best kernel `rmnet_data*` interface carrying an active global address.
    let mut rmnet_links: Vec<&crate::netlink::NetlinkLink> = dp
        .links
        .iter()
        .filter(|l| l.name.starts_with("rmnet_data"))
        .collect();
    rmnet_links.sort_by(|a, b| a.name.cmp(&b.name));

    let mut kern_iface: Option<String> = None;
    let mut kern_ifindex: Option<i32> = None;
    let mut kern_v4: Option<String> = None;
    let mut kern_v6: Option<(String, u8)> = None;

    for link in &rmnet_links {
        let v4 = dp
            .addrs
            .iter()
            .find(|a| a.ifindex == link.ifindex && a.family == libc::AF_INET as u8 && is_usable_bearer_ipv4(&a.address))
            .map(|a| a.address.clone());
        let v6 = dp
            .addrs
            .iter()
            .find(|a| a.ifindex == link.ifindex && a.family == libc::AF_INET6 as u8 && is_usable_bearer_ipv6(&a.address))
            .map(|a| (a.address.clone(), a.prefix_len));
        if v4.is_some() || v6.is_some() {
            if kern_iface.is_none() {
                kern_iface = Some(link.name.clone());
                kern_ifindex = Some(link.ifindex);
            }
            if kern_v4.is_none() {
                kern_v4 = v4;
            }
            if kern_v6.is_none() {
                kern_v6 = v6;
            }
            if kern_v4.is_some() && kern_v6.is_some() {
                break;
            }
        }
    }

    let kern_gw_v4 = kern_ifindex.and_then(|idx| {
        dp.routes
            .iter()
            .find(|r| r.family == libc::AF_INET as u8 && r.dst_len == 0 && r.oif == Some(idx))
            .and_then(|r| r.gateway.clone())
    });
    let kern_gw_v6 = kern_ifindex.and_then(|idx| {
        dp.routes
            .iter()
            .find(|r| r.family == libc::AF_INET6 as u8 && r.dst_len == 0 && r.oif == Some(idx))
            .and_then(|r| r.gateway.clone())
    });

    let ipv4 = r4
        .and_then(|r| r.ipv4_addr.clone())
        .filter(|s| is_usable_bearer_ipv4(s))
        .or(kern_v4);
    let ipv6 = r6
        .and_then(|r| r.ipv6_addr.clone())
        .filter(|s| is_usable_bearer_ipv6(s))
        .or_else(|| kern_v6.as_ref().map(|(a, _)| a.clone()));
    let ipv6_prefix_length = r6
        .and_then(|r| r.ipv6_prefix_len)
        .or_else(|| kern_v6.as_ref().map(|(_, p)| *p));

    let v4_dns_applied: Vec<String> = dp
        .applied_dns
        .iter()
        .filter(|s| is_usable_bearer_ipv4(s))
        .cloned()
        .collect();
    let v6_dns_applied: Vec<String> = dp
        .applied_dns
        .iter()
        .filter(|s| is_usable_bearer_ipv6(s))
        .cloned()
        .collect();

    let connected = dp.wds_v4.state == "connected"
        || dp.wds_v6.state == "connected"
        || dp.supervisor_state == "native-connected"
        || ipv4.is_some()
        || ipv6.is_some();

    if !connected && ipv4.is_none() && ipv6.is_none() {
        // Down for certain (not registered, or the native sessions say so):
        // an empty list replaces the old bearers. Otherwise unknown.
        let native_down = dp.mode == crate::dataplane::DataplaneMode::Native
            && [dp.wds_v4.state, dp.wds_v6.state]
                .iter()
                .any(|s| matches!(*s, "disconnected" | "backoff"));
        let unregistered = dp.nas_sys.as_ref().is_some_and(|s| !s.registered);
        return (native_down || unregistered).then(Vec::new);
    }

    let iface = kern_iface
        .or_else(|| rmnet_links.first().map(|l| l.name.clone()))
        .unwrap_or_else(|| "rmnet_data0".into());

    let overlay = crate::dataplane::NativeBearerOverlay {
        iface,
        profile_index: 1,
        connected,
        ipv4,
        ipv4_gateway: r4.and_then(|r| r.ipv4_gateway.clone()).or(kern_gw_v4),
        ipv4_dns1: r4
            .and_then(|r| r.ipv4_dns1.clone())
            .or_else(|| v4_dns_applied.first().cloned()),
        ipv4_dns2: r4
            .and_then(|r| r.ipv4_dns2.clone())
            .or_else(|| v4_dns_applied.get(1).cloned()),
        ipv6,
        ipv6_gateway: r6.and_then(|r| r.ipv6_gateway.clone()).or(kern_gw_v6),
        ipv6_dns1: r6
            .and_then(|r| r.ipv6_dns1.clone())
            .or_else(|| v6_dns_applied.first().cloned()),
        ipv6_dns2: r6
            .and_then(|r| r.ipv6_dns2.clone())
            .or_else(|| v6_dns_applied.get(1).cloned()),
        ipv6_prefix_length,
    };
    let mut bearers = Vec::new();
    overlay_native_bearer(&mut bearers, overlay);
    Some(bearers)
}

/// Minimum interval between steady-state event-driven vendor-HAL CA queries
/// (`AT+QCAINFO` / `AT+GTCCINFO?`) while actively in `RRC_CONNECTED` traffic.
pub(crate) const HAL_CA_QUERY_MIN_INTERVAL_MS: u64 = 10_000;

/// How often to ask for the carriers while none are known for the serving
/// cell. QMI reports only the primary NR carrier, so without asking a restarted
/// daemon would report one carrier until somebody opened the console.
pub(crate) const HAL_CA_UNKNOWN_INTERVAL_MS: u64 = 600_000;

/// One query after a start or a change of cell, then at most one every ten
/// minutes until the modem names more than one carrier; none once it has.
pub(crate) fn should_learn_carriers(registered: bool, ca_known: bool, last_query_ms: u64, now_ms: u64) -> bool {
    registered
        && !ca_known
        && (last_query_ms == 0 || now_ms.saturating_sub(last_query_ms) >= HAL_CA_UNKNOWN_INTERVAL_MS)
}

/// Pure decision predicate for event-driven vendor-HAL CA discovery on the QRTR-primary path.
///
/// Guarantees `0` AT commands during idle, standby (`IDLE_CAMPED` / `in_traffic == false`),
/// or unregistered/no-SIM states.
pub(crate) fn should_run_event_driven_ca_query(
    registered: bool,
    rrc_connected: bool,
    prev_rrc_connected: bool,
    speedtest_running: bool,
    last_query_ms: u64,
    now_ms: u64,
) -> bool {
    if !registered {
        return false;
    }
    if !rrc_connected && !speedtest_running {
        return false;
    }
    if rrc_connected && !prev_rrc_connected {
        return last_query_ms == 0 || now_ms.saturating_sub(last_query_ms) >= 1_000;
    }
    last_query_ms == 0 || now_ms.saturating_sub(last_query_ms) >= HAL_CA_QUERY_MIN_INTERVAL_MS
}

/// Combine verified QMI `0x005A` (`tx_rx.in_traffic`), optional `0x00D2` (`nas_rrc_state`),
/// and existing `serving.state` so `0x00D2` can never suppress `in_traffic == true` or
/// override `in_traffic == false`.
pub(crate) fn resolve_qrtr_rrc_connected(
    tx_rx_in_traffic: Option<bool>,
    nas_rrc_eff: Option<crate::qmi::nas::NasRrcState>,
    serving_state_connected: bool,
) -> bool {
    let nas_rrc_connected = nas_rrc_eff.map(|r| r == crate::qmi::nas::NasRrcState::Connected);
    match tx_rx_in_traffic {
        Some(true) => true,
        Some(false) => false,
        None => nas_rrc_connected.unwrap_or(serving_state_connected),
    }
}

/// Evaluate an event-driven vendor-HAL CA poll tick and return `(should_query, next_rrc_connected)`.
///
/// Only advances `last_rrc_connected` to `true` when `should_run_event_driven_ca_query`
/// actually fires (or when multi-CC `carriers_len > 1` is already populated), so a
/// `< 1,000 ms` cooldown never swallows a rising-edge `IDLE -> CONNECTED` CA probe.
pub(crate) fn evaluate_event_driven_ca_step(
    registered: bool,
    rrc_connected: bool,
    prev_rrc_connected: bool,
    carriers_len: usize,
    speedtest_running: bool,
    last_query_ms: u64,
    now_ms: u64,
) -> (bool, bool) {
    let run_query = should_run_event_driven_ca_query(
        registered,
        rrc_connected,
        prev_rrc_connected,
        speedtest_running,
        last_query_ms,
        now_ms,
    );
    let next_rrc_connected = if !rrc_connected {
        false
    } else if run_query || carriers_len > 1 {
        true
    } else {
        prev_rrc_connected
    };
    (run_query, next_rrc_connected)
}

fn pcc_matches_envelope(
    env: &crate::state::VerifiedCaEnvelope,
    cur_band: &str,
    cur_arfcn: Option<i64>,
    cur_pci: Option<i32>,
) -> bool {
    let Some(arfcn) = cur_arfcn.filter(|&a| a > 0) else {
        return cur_pci.is_none() || env.pcc_pci.is_none() || env.pcc_pci == cur_pci;
    };
    if env.pcc_arfcn != arfcn {
        return false;
    }
    if !cur_band.is_empty() && cur_band != "-" && !env.pcc_band.eq_ignore_ascii_case(cur_band) {
        return false;
    }
    if let (Some(a), Some(b)) = (env.pcc_pci, cur_pci)
        && a != b
    {
        return false;
    }
    true
}

pub(crate) fn record_verified_ca_envelope(
    modem: &mut crate::state::ModemSnapshot,
    carriers: &[crate::parsers::CarrierComponent],
) {
    if carriers.len() <= 1 {
        return;
    }
    let Some(pcc) = carriers
        .iter()
        .find(|c| c.role.eq_ignore_ascii_case("PCC"))
        .or_else(|| carriers.first())
    else {
        return;
    };
    if pcc.arfcn <= 0 || pcc.band.trim().is_empty() || pcc.band == "-" {
        return;
    }
    modem.verified_ca = Some(crate::state::VerifiedCaEnvelope {
        pcc_band: pcc.band.clone(),
        pcc_arfcn: pcc.arfcn,
        pcc_pci: pcc.pci.or_else(|| modem.serving.as_ref().and_then(|s| s.pci)),
        carriers: carriers.to_vec(),
    });
}

fn apply_standby_scc_states(
    carriers: &mut [crate::parsers::CarrierComponent],
    rrc_connected: bool,
) {
    let target_state = if rrc_connected { 2 } else { 1 };
    for c in carriers.iter_mut() {
        if !c.role.eq_ignore_ascii_case("PCC") && c.pcell_state != Some(0) {
            c.pcell_state = Some(target_state);
        }
    }
}

/// Issue a single event-driven vendor-HAL carrier aggregation query
/// (`AT+QCAINFO` on Quectel, `AT+GTCCINFO?` on Fibocom, no-op on generic QMI)
/// and cache the verified multi-CC envelope in `state.modem`.
pub(crate) async fn query_vendor_hal_ca(
    state: &AppState,
    priority: Priority,
) -> Option<Vec<crate::parsers::CarrierComponent>> {
    let ext = crate::qmi::nas::latest_extended_radio();
    let (mfr, model) = {
        let m = state.modem.read().await;
        (
            ext.device_mfr
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| m.identity.manufacturer.clone()),
            ext.device_model
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| m.identity.model.clone()),
        )
    };
    let hal = crate::hal::select_vendor_hal(&mfr, &model);
    let cmd = hal.ca_query_command()?;
    state.last_hal_ca_query_ms.store(mono_ms(), Ordering::Release);
    let resp = state
        .smd
        .exec(cmd, priority, Duration::from_secs(3))
        .await
        .ok()
        .filter(|r| r.ok)?;
    let mut parsed = hal.parse_ca_response(&resp.body);
    if parsed.is_empty() {
        return None;
    }

    let mut modem = state.modem.write().await;
    // Preserve any existing per-carrier DL/UL MIMO layer annotations.
    for cc in &mut parsed {
        if let Some(prev) = modem.carriers.iter().find(|p| {
            p.arfcn == cc.arfcn && (p.pci == cc.pci || p.pci.is_none() || cc.pci.is_none())
        }) {
            if cc.dl_mimo_layers.is_none() {
                cc.dl_mimo_layers = prev.dl_mimo_layers;
            }
            if cc.ul_mimo_layers.is_none() {
                cc.ul_mimo_layers = prev.ul_mimo_layers;
            }
        }
    }
    if parsed.len() > 1 {
        record_verified_ca_envelope(&mut modem, &parsed);
        modem.carriers = parsed.clone();
    } else if modem.carriers.is_empty() {
        modem.carriers = parsed.clone();
    } else if let Some(pcc) = parsed.first() {
        // Only replace single-CC if the serving PCC actually changed.
        let same_pcc = modem.verified_ca.as_ref().is_some_and(|env| {
            pcc_matches_envelope(env, &pcc.band, Some(pcc.arfcn), pcc.pci)
        });
        if !same_pcc {
            modem.verified_ca = None;
            modem.carriers = parsed.clone();
        }
    }
    Some(parsed)
}

/// Overlay fresh QRTR QMI NAS/DMS telemetry (including 4x4 MIMO `rx_chains`,
/// CA `sccs`, serving cell identity, decoded bands/bandwidth, TX power, and
/// timing advance) onto `ModemSnapshot` with zero AT commands.
#[cfg(test)]
pub(crate) fn apply_qrtr_snapshot_to_modem(
    modem: &mut crate::state::ModemSnapshot,
    dp: &crate::dataplane::DataplaneSnapshot,
) {
    let ext = crate::qmi::nas::latest_extended_radio();
    apply_qrtr_snapshot_to_modem_with_ext(modem, dp, &ext);
}

pub(crate) fn apply_qrtr_snapshot_to_modem_with_ext(
    modem: &mut crate::state::ModemSnapshot,
    dp: &crate::dataplane::DataplaneSnapshot,
    ext: &crate::qmi::nas::QrtrExtendedRadio,
) {
    use crate::qmi::nas::{
        RADIO_IF_LTE, RADIO_IF_NR5G, decode_active_band_label, decode_bcd_plmn,
        decode_dl_bandwidth_mhz,
    };

    modem.updated_at = now_secs();
    modem.updated_mono_ms = mono_ms();
    modem.answering = Some(true);
    if let Some(cfun) = cfun_from_qrtr_operating_mode(dp.operating_mode.as_deref(), None) {
        modem.identity.cfun = cfun;
    }
    if modem.identity.manufacturer.is_empty()
        && let Some(mfr) = ext.device_mfr.as_deref().filter(|s| !s.is_empty())
    {
        modem.identity.manufacturer = mfr.to_string();
    }
    if modem.identity.model.is_empty()
        && let Some(mdl) = ext.device_model.as_deref().filter(|s| !s.is_empty())
    {
        modem.identity.model = mdl.to_string();
    }
    if modem.identity.revision.is_empty()
        && let Some(rev) = ext
            .device_rev
            .as_deref()
            .or(dp.device_rev.as_deref())
            .filter(|s| !s.is_empty())
    {
        modem.identity.revision = rev.to_string();
    }

    let prefer_nr_sys = dp.nas_sys.as_ref().is_some_and(|s| s.nr5g_ps_attached)
        || modem
            .serving
            .as_ref()
            .is_some_and(|s| s.rat.starts_with("NR5G"));
    let nas_rrc_eff = ext
        .rrc_state
        .as_ref()
        .or(dp.nas_rrc_state.as_ref())
        .and_then(|r| r.effective(prefer_nr_sys));
    let tx_rx_in_traffic = ext.tx_rx.as_ref().map(|tr| tr.in_traffic);
    let serving_state_connected = modem
        .serving
        .as_ref()
        .is_some_and(|s| s.state.eq_ignore_ascii_case("CONNECT"));
    let rrc_connected =
        resolve_qrtr_rrc_connected(tx_rx_in_traffic, nas_rrc_eff, serving_state_connected);

    if let Some(sys) = dp.nas_sys.as_ref()
        && sys.registered
        && sys.rat != "none"
    {
        let sc = modem.serving.get_or_insert_with(ServingCellInfo::default);
        if tx_rx_in_traffic.is_some() || nas_rrc_eff.is_some() {
            sc.state = if rrc_connected { "CONNECT" } else { "NOCONN" }.into();
        } else if sc.state.is_empty() || sc.state.eq_ignore_ascii_case("SEARCH") {
            sc.state = "NOCONN".into();
        }
        sc.rat = match sys.rat {
            "NR5G-NSA+SA" => "NR5G-SA".into(),
            other => other.into(),
        };
    }

    // Populate serving cell identity, canonical band, bandwidth, and TX power.
    if let Some(sc) = modem.serving.as_mut() {
        let prefer_nr = sc.rat.starts_with("NR5G");
        let primary_band = if prefer_nr {
            dp.nas_bands
                .iter()
                .find(|b| b.radio_if == RADIO_IF_NR5G)
                .or_else(|| dp.nas_bands.first())
        } else {
            dp.nas_bands
                .iter()
                .find(|b| b.radio_if == RADIO_IF_LTE)
                .or_else(|| dp.nas_bands.first())
        };
        if let Some(b) = primary_band {
            sc.band = b.band_label();
            if sc.arfcn.is_none() || b.arfcn > 0 {
                sc.arfcn = Some(i64::from(b.arfcn));
            }
            if let Some(bw) = b.bandwidth_mhz() {
                sc.dl_bandwidth_mhz = Some(bw);
            }
        } else if let Some(band_str) = dp.qrtr_radio.band.as_deref().filter(|s| !s.is_empty()) {
            sc.band = band_str.to_string();
        }
        if sc.dl_bandwidth_mhz.is_none() {
            sc.dl_bandwidth_mhz = ext
                .dl_bandwidth_mhz
                .or_else(|| dp.qrtr_radio.bandwidth_raw.and_then(decode_dl_bandwidth_mhz));
        }

        if let Some(loc) = ext.cell_location.as_ref() {
            if prefer_nr
                && let Some(nr) = loc.nr5g.as_ref()
            {
                let (mcc, mnc) = decode_bcd_plmn(nr.plmn);
                if !mcc.is_empty() {
                    sc.mcc = mcc;
                    sc.mnc = mnc;
                }
                sc.pci = Some(i32::from(nr.pci));
                sc.arfcn = Some(i64::from(nr.nr_arfcn));
                sc.tac = format!("{:06X}", nr.tac);
                sc.cell_id = format!("{:X}", nr.global_cell_id);
                if sc.band.is_empty()
                    && let Some(b) = nr.band
                {
                    sc.band = decode_active_band_label(RADIO_IF_NR5G, b);
                }
                if let Some(v) = nr.rsrp_dbm {
                    sc.rsrp = Some(f64::from(v));
                }
                if let Some(v) = nr.rsrq_db {
                    sc.rsrq = Some(f64::from(v));
                }
                if let Some(v) = nr.sinr_db {
                    sc.sinr = Some(f64::from(v));
                }
            } else if let Some(lte) = loc.lte.as_ref() {
                let (mcc, mnc) = decode_bcd_plmn(lte.plmn);
                if !mcc.is_empty() {
                    sc.mcc = mcc;
                    sc.mnc = mnc;
                }
                sc.pci = Some(i32::from(lte.pci));
                sc.arfcn = Some(i64::from(lte.earfcn));
                sc.tac = format!("{:04X}", lte.tac);
                sc.cell_id = format!("{:X}", lte.global_cell_id);
                if sc.band.is_empty()
                    && let Some(b) = lte.band
                {
                    sc.band = decode_active_band_label(RADIO_IF_LTE, b);
                }
                if let Some(nr) = loc.nr5g.as_ref() {
                    sc.nsa_nr5g_pci = Some(i32::from(nr.pci));
                    sc.nsa_nr5g_arfcn = Some(i64::from(nr.nr_arfcn));
                    if let Some(b) = nr.band {
                        sc.nsa_nr5g_band = Some(decode_active_band_label(RADIO_IF_NR5G, b));
                    }
                }
            }
        } else {
            if let Some(pci) = dp.qrtr_radio.pci {
                sc.pci = Some(i32::from(pci));
            }
            if let Some(arfcn) = dp.qrtr_radio.arfcn {
                sc.arfcn = Some(i64::from(arfcn));
            }
            if let Some(tac) = dp.qrtr_radio.tac {
                sc.tac = format!("{tac:X}");
            }
            if let Some(cid) = dp.qrtr_radio.cell_id {
                sc.cell_id = format!("{cid:X}");
            }
        }

        if let Some(tr) = ext.tx_rx.as_ref() {
            if tr.in_traffic {
                sc.tx_power = dp
                    .qrtr_radio
                    .tx_power_dbm
                    .or(tr.tx_power_dbm)
                    .map(f64::from);
            } else {
                // RRC idle: explicitly clear stale TX power so UI never shows frozen dBm.
                sc.tx_power = None;
            }
        } else if let Some(tx) = dp.qrtr_radio.tx_power_dbm {
            sc.tx_power = Some(f64::from(tx));
        }
    }

    // Populate carrier operator name directly from QRTR NAS serving system / PLMN
    // lookup (zero AT+QSPN required).
    if let Some(op) = ext.operator_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        modem.operator = op.to_string();
    } else if let Some(sc) = modem.serving.as_ref().filter(|s| !s.mcc.is_empty()) {
        if let Some(name) = crate::qmi::nas::plmn_operator_name(&sc.mcc, &sc.mnc) {
            modem.operator = name.to_string();
        } else if modem.operator.is_empty()
            || modem.operator.eq_ignore_ascii_case("Searching")
            || modem.operator.starts_with("PLMN ")
        {
            modem.operator = format!("PLMN {}-{}", sc.mcc, sc.mnc);
        }
    } else if dp.nas_sys.as_ref().is_some_and(|s| !s.registered) {
        modem.operator = "Searching".into();
    }

    // Update bearers from WDS runtime settings + live kernel rmnet_data* addresses
    // in BOTH Native and Coexist modes.
    if let Some(bearers) = synthesize_qrtr_bearers(dp) {
        modem.bearers = bearers;
    }

    if let Some(sig) = dp.nas_signal.as_ref()
        && let Some(sc) = modem.serving.as_mut()
    {
        if sc.rat == "NR5G-SA" {
            if let Some(v) = sig.nr5g_rsrp_dbm.filter(|&v| (-139..0).contains(&v)) {
                sc.rsrp = Some(f64::from(v));
            }
            if let Some(v) = sig.nr5g_rsrq_db.filter(|&v| (-40..=5).contains(&v)) {
                sc.rsrq = Some(f64::from(v));
            }
            if let Some(v) = sig.nr5g_snr_db.filter(|&v| (-30.0..=60.0).contains(&v)) {
                sc.sinr = Some(f64::from(v));
            }
        } else if sc.rat.starts_with("LTE") || sc.rat == "NR5G-NSA" {
            if let Some(v) = sig.lte_rsrp_dbm.filter(|&v| (-139..0).contains(&v)) {
                sc.rsrp = Some(f64::from(v));
            }
            if let Some(v) = sig.lte_rsrq_db.filter(|&v| (-40..=5).contains(&v)) {
                sc.rsrq = Some(f64::from(v));
            }
            if let Some(v) = sig.lte_snr_db.filter(|&v| (-30.0..=60.0).contains(&v)) {
                sc.sinr = Some(f64::from(v));
            }
            if let Some(v) = sig.nr5g_rsrp_dbm.filter(|&v| (-139..0).contains(&v)) {
                sc.nsa_nr5g_rsrp = Some(f64::from(v));
            }
            if let Some(v) = sig.nr5g_rsrq_db.filter(|&v| (-40..=5).contains(&v)) {
                sc.nsa_nr5g_rsrq = Some(f64::from(v));
            }
            if let Some(v) = sig.nr5g_snr_db.filter(|&v| (-30.0..=60.0).contains(&v)) {
                sc.nsa_nr5g_sinr = Some(f64::from(v));
            }
        }
    }

    // Thread 4x4 MIMO per-antenna rx_chains[0..4] into MimoSignalData.
    if ext.rx_chains.iter().any(|c| c.as_ref().is_some_and(|x| x.tuned)) {
        let mut rsrp = Vec::with_capacity(4);
        let mut rsrq = Vec::with_capacity(4);
        let mut sinr = Vec::with_capacity(4);
        for slot in &ext.rx_chains {
            if let Some(ch) = slot.as_ref().filter(|x| x.tuned) {
                rsrp.push(ch.rsrp_dbm.map(f64::from));
                rsrq.push(ch.rsrq_db.map(f64::from));
                sinr.push(ch.sinr_db.map(f64::from));
            } else {
                rsrp.push(None);
                rsrq.push(None);
                sinr.push(None);
            }
        }
        modem.mimo = MimoSignalData {
            rsrp,
            rsrq,
            sinr,
            rat: ext.tx_rx.as_ref().map(|t| {
                if t.radio_if == RADIO_IF_NR5G {
                    "NR5G".to_string()
                } else {
                    "LTE".to_string()
                }
            }),
        };
    }

    // Thread PCC + aggregated LTE/NR secondary carriers (sccs + lte_cphy_ca + multi-CC nas_bands),
    // preserving a verified multi-CC envelope across 1-entry QMI refreshes and RRC_IDLE standby
    // on the same serving PCC while immediately clearing stale SCCs on PCC handover or offline.
    let is_unregistered = dp.nas_sys.as_ref().is_some_and(|s| !s.registered) || modem.identity.cfun != 1;
    if is_unregistered {
        modem.verified_ca = None;
        modem.carriers.clear();
    } else {
        // Seed verified_ca from any existing multi-CC carrier list (e.g., populated via AT+QCAINFO).
        if modem.carriers.len() > 1
            && modem
                .verified_ca
                .as_ref()
                .is_none_or(|v| v.carriers.len() < modem.carriers.len())
        {
            let existing = modem.carriers.clone();
            record_verified_ca_envelope(modem, &existing);
        }

        let prefer_nr = modem
            .serving
            .as_ref()
            .is_some_and(|s| s.rat.starts_with("NR5G"))
            || prefer_nr_sys;
        let primary_qmi_band = if prefer_nr {
            dp.nas_bands
                .iter()
                .find(|b| b.radio_if == RADIO_IF_NR5G)
                .or_else(|| dp.nas_bands.first())
        } else {
            dp.nas_bands
                .iter()
                .find(|b| b.radio_if == RADIO_IF_LTE)
                .or_else(|| dp.nas_bands.first())
        };
        let cur_pcc_band = primary_qmi_band
            .map(|b| b.band_label())
            .or_else(|| modem.serving.as_ref().map(|s| s.band.clone()))
            .unwrap_or_default();
        let cur_pcc_arfcn = primary_qmi_band
            .map(|b| i64::from(b.arfcn))
            .filter(|&a| a > 0)
            .or_else(|| modem.serving.as_ref().and_then(|s| s.arfcn));
        let cur_pcc_pci = modem.serving.as_ref().and_then(|s| s.pci);

        // Immediately clear cached SCCs if the serving PCC (ARFCN, band, or PCI) changed.
        if let Some(env) = modem.verified_ca.as_ref()
            && !pcc_matches_envelope(env, &cur_pcc_band, cur_pcc_arfcn, cur_pcc_pci)
        {
            modem.verified_ca = None;
            modem.carriers.clear();
        }

        let lte_cphy = ext.lte_cphy_ca.as_ref().or(dp.nas_lte_cphy_ca.as_ref());
        let mut qmi_carriers = Vec::new();
        for (idx, b) in dp.nas_bands.iter().enumerate() {
            qmi_carriers.push(crate::parsers::CarrierComponent {
                role: if idx == 0 { "PCC".into() } else { "SCC".into() },
                arfcn: i64::from(b.arfcn),
                bandwidth_code: b.bandwidth_raw.unwrap_or(0) as i32,
                bandwidth_mhz: b.bandwidth_mhz(),
                band: b.band_label(),
                pci: if idx == 0 { cur_pcc_pci } else { None },
                pcell_state: Some(if idx == 0 || rrc_connected { 2 } else { 1 }),
                ul_configured: idx == 0,
                ..Default::default()
            });
        }
        if let Some(cphy) = lte_cphy {
            for scc in &cphy.scells {
                let dup = qmi_carriers
                    .iter()
                    .any(|c| c.arfcn == i64::from(scc.earfcn) && c.pci == Some(i32::from(scc.pci)));
                if !dup {
                    qmi_carriers.push(crate::parsers::CarrierComponent {
                        role: "SCC".into(),
                        arfcn: i64::from(scc.earfcn),
                        bandwidth_code: 0,
                        bandwidth_mhz: scc.dl_bandwidth_mhz,
                        band: decode_active_band_label(RADIO_IF_LTE, scc.band),
                        pci: Some(i32::from(scc.pci)),
                        pcell_state: Some(i32::from(scc.state)),
                        ul_configured: false,
                        ..Default::default()
                    });
                }
            }
        }
        for scc in &ext.lte_sccs {
            let dup = qmi_carriers
                .iter()
                .any(|c| c.arfcn == i64::from(scc.earfcn) && c.pci == Some(i32::from(scc.pci)));
            if !dup {
                qmi_carriers.push(crate::parsers::CarrierComponent {
                    role: "SCC".into(),
                    arfcn: i64::from(scc.earfcn),
                    bandwidth_code: 0,
                    bandwidth_mhz: None,
                    band: decode_active_band_label(RADIO_IF_LTE, scc.band),
                    pci: Some(i32::from(scc.pci)),
                    pcell_state: Some(i32::from(scc.state)),
                    ul_configured: false,
                    ..Default::default()
                });
            }
        }

        if let Some(env) = modem.verified_ca.clone() {
            if qmi_carriers.len() > env.carriers.len() {
                apply_standby_scc_states(&mut qmi_carriers, rrc_connected);
                record_verified_ca_envelope(modem, &qmi_carriers);
                modem.carriers = qmi_carriers;
            } else {
                // Retain verified multi-CC envelope on the same serving PCC; mark SCCs as
                // standby-configured (Some(1)) in IDLE_CAMPED vs activated (Some(2)) in CONNECTED.
                let mut merged = env.carriers;
                if let (Some(pcc_dst), Some(pcc_src)) = (merged.first_mut(), qmi_carriers.first()) {
                    if pcc_dst.bandwidth_mhz.is_none() {
                        pcc_dst.bandwidth_mhz = pcc_src.bandwidth_mhz;
                    }
                    if pcc_dst.pci.is_none() {
                        pcc_dst.pci = pcc_src.pci;
                    }
                }
                for extra in qmi_carriers.into_iter().skip(1) {
                    let dup = merged.iter().any(|c| {
                        c.arfcn == extra.arfcn
                            && (c.pci == extra.pci || c.pci.is_none() || extra.pci.is_none())
                    });
                    if !dup {
                        merged.push(extra);
                    }
                }
                apply_standby_scc_states(&mut merged, rrc_connected);
                modem.carriers = merged;
            }
        } else if !qmi_carriers.is_empty() {
            if qmi_carriers.len() > 1 {
                record_verified_ca_envelope(modem, &qmi_carriers);
            }
            modem.carriers = qmi_carriers;
        }
    }

    // Thread Timing Advance into TimeAdvanceInfo.
    if let Some(ta) = ext.timing_advance {
        let ta_i64 = i64::from(ta);
        let meters = ta_i64.saturating_mul(78);
        modem.time_advance.lte_ta = Some(ta_i64);
        modem.time_advance.lte_meters = Some(meters);
        if modem.time_advance.active_meters.is_none() {
            modem.time_advance.active_meters = Some(meters);
        }
    }
}


/// Whether the one-line fast tier (`AT+QENG="servingcell";+QCAINFO;+QRSRP;+QRSRQ;+QSINR`)
/// may be tried: not after it failed on this connection while the separate
/// commands answered (`AppState::fast_compound_failed_open` holds the AT
/// device open count at that moment; a reopen makes it eligible again).
pub(crate) fn fast_compound_allowed(state: &AppState) -> bool {
    let failed_at = state.fast_compound_failed_open.load(Ordering::Relaxed);
    failed_at == 0 || failed_at != state.smd.stats().port_opens.load(Ordering::Relaxed)
}


// ---------------------------------------------------------------------------
// RF polling cadence and tiers
// ---------------------------------------------------------------------------

/// RF tick period while a WebSocket client is attached. Only the fast tier
/// (serving cell, carriers, per-chain signal) runs at this rate. This is the
/// only place the watched cadence is set (the RF loop reads it, nothing else
/// assumes it). 1 s is not yet validated on a unit with a SIM: tune it here.
pub(super) const RF_PERIOD_WATCHED: Duration = Duration::from_secs(1);
/// RF tick period with no client attached (history points, event detectors,
/// dead-man and Prometheus still need fresh signal data).
pub(super) const RF_PERIOD_IDLE: Duration = Duration::from_secs(15);
/// RF tick period while a speed test owns the link.
pub(super) const RF_PERIOD_SPEEDTEST: Duration = Duration::from_secs(5);
/// How often the slow tier (CFUN, MIMO layers, bearer addresses, timing
/// advance, SIM slot) is polled with a client attached / with none. A change
/// of serving cell, RAT, PLMN or carrier set triggers it at once.
/// Watched used 15 s until 3.0.1; measured on the SIM unit that put the AT
/// rate with a viewer at ~116/min. A serving-cell/RAT/PLMN/carrier change
/// still forces a full poll at once, so the slow tier can wait as long as idle.
pub(super) const RF_SLOW_TIER_WATCHED: Duration = Duration::from_secs(30);
pub(super) const RF_SLOW_TIER_IDLE: Duration = Duration::from_secs(30);
/// Minimum spacing between two snapshot refreshes started by the RF loop
/// (a WebSocket reconnect storm, or a loop tick right after an interactive
/// refresh, must not turn into back-to-back batches).
pub(super) const RF_MIN_SPACING_MS: u64 = 1000;

pub(super) const CMD_QENG_SERVING: &str = "AT+QENG=\"servingcell\"";
pub(super) const CMD_QCAINFO: &str = "AT+QCAINFO";
pub(super) const CMD_RF_COMPOUND: &str = "AT+QRSRP;+QRSRQ;+QSINR";
pub(super) const CMD_FAST_COMPOUND: &str = "AT+QENG=\"servingcell\";+QCAINFO;+QRSRP;+QRSRQ;+QSINR";
/// The one-line fast query without the signal part, for a modem that is not
/// serving a cell (the signal queries answer ERROR then, and an ERROR in any
/// part fails the whole line).
pub(super) const CMD_FAST_NOSIG: &str = "AT+QENG=\"servingcell\";+QCAINFO";
pub(super) const CMD_CFUN: &str = "AT+CFUN?";
pub(super) const CMD_MIMO_INFO: &str = "AT+QNWCFG=\"nr5g_mimo_info\"";
pub(super) const CMD_CGCONTRDP: &str = "AT+CGCONTRDP";
pub(super) const CMD_TA_NR: &str = "AT+QNWCFG=\"nr5g_time_advance\"";
pub(super) const CMD_TA_LTE: &str = "AT+QNWCFG=\"lte_time_advance\"";
pub(super) const CMD_QUIMSLOT: &str = "AT+QUIMSLOT?";

/// Replies that only a full poll reads.
pub(super) const SLOW_TIER_KEYS: [&str; 6] =
    [CMD_CFUN, CMD_MIMO_INFO, CMD_CGCONTRDP, CMD_TA_NR, CMD_TA_LTE, CMD_QUIMSLOT];

/// What became of the one-line fast query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OneLineOutcome {
    /// Final result OK with a serving-cell report.
    Answered,
    /// The modem answered the line, but with an error or without a
    /// serving-cell report: evidence that this firmware does not take it.
    Refused,
    /// No answer to judge by: timed out, pre-empted, skipped or not sent.
    NoAnswer,
}

pub(crate) fn classify_one_line_reply(res: &Result<AtResponse, String>) -> OneLineOutcome {
    match res {
        Ok(r) if r.ok && r.body.contains("+QENG:") => OneLineOutcome::Answered,
        Ok(_) => OneLineOutcome::Refused,
        Err(_) => OneLineOutcome::NoAnswer,
    }
}

/// Which AT commands a snapshot refresh issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RfTier {
    /// Everything (what every refresh did before tiering). Always used for
    /// interactive refreshes, the first poll, and identity (re)discovery.
    Full,
    /// Serving cell, carrier aggregation and per-chain signal only; the
    /// slow-changing fields are left as the previous full poll wrote them.
    Fast,
}

/// What a snapshot refresh did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RfRefreshOutcome {
    /// The tier that actually ran (`None`: the AT batch could not run).
    pub tier: Option<RfTier>,
    /// Serving cell, RAT, PLMN or the carrier set differs from the previous
    /// snapshot: slow-tier data is probably stale.
    pub radio_changed: bool,
}

/// Tier of the RF loop's next tick: full on the first poll, when one is
/// pending (viewer attached, radio changed), or when the slow tier is due.
pub(crate) fn next_rf_tier(
    init_urcs: bool,
    force_full: bool,
    last_full: Option<Instant>,
    now: Instant,
    watched: bool,
) -> RfTier {
    let slow_period = if watched { RF_SLOW_TIER_WATCHED } else { RF_SLOW_TIER_IDLE };
    if init_urcs
        || force_full
        || last_full.is_none_or(|t| now.saturating_duration_since(t) >= slow_period)
    {
        RfTier::Full
    } else {
        RfTier::Fast
    }
}

/// True when a snapshot refresh completed less than the minimum spacing ago.
pub(crate) fn rf_refresh_is_recent(last_refresh_ms: u64, now_ms: u64) -> bool {
    last_refresh_ms != 0 && now_ms.saturating_sub(last_refresh_ms) < RF_MIN_SPACING_MS
}

/// The stored name of a telemetry command's reply. The first poll after an
/// (re)open sends URC-arming variants of three commands; their replies are
/// kept under the plain command so later fast ticks find them.
pub(super) fn canonical_telemetry_key(cmd: &str) -> &str {
    if cmd.starts_with("AT+QCAINFO=1;") {
        CMD_QCAINFO
    } else if cmd.starts_with("AT+QNWCFG=\"nr5g_time_advance\",1;") {
        CMD_TA_NR
    } else if cmd.starts_with("AT+QNWCFG=\"lte_time_advance\",1;") {
        CMD_TA_LTE
    } else {
        cmd
    }
}

/// Split the reply of [`CMD_FAST_COMPOUND`] into the bodies its three parts
/// would have returned on their own: (serving cell, carriers, signal).
pub(crate) fn split_fast_compound(body: &str) -> (String, String, String) {
    let (mut qeng, mut qca, mut sig) = (String::new(), String::new(), String::new());
    for line in body.lines() {
        let t = line.trim();
        let dest = if t.starts_with("+QENG:") {
            &mut qeng
        } else if t.starts_with("+QCAINFO:") {
            &mut qca
        } else if t.starts_with("+QRSRP:") || t.starts_with("+QRSRQ:") || t.starts_with("+QSINR:") {
            &mut sig
        } else {
            continue;
        };
        if !dest.is_empty() {
            dest.push('\n');
        }
        dest.push_str(t);
    }
    (qeng, qca, sig)
}

/// Fast-tier commands: one compound line, or the separate commands where
/// the compound line (or the RF compound) is known not to work.
pub(crate) fn build_fast_tier_commands(one_line: bool, include_qspn: bool) -> Vec<(String, Duration)> {
    let mut cmds: Vec<(String, Duration)> = Vec::with_capacity(5);
    if one_line && !COMPOUND_RF_UNSUPPORTED.load(Ordering::Relaxed) {
        cmds.push((CMD_FAST_COMPOUND.into(), Duration::from_secs(5)));
    } else {
        cmds.extend(separate_fast_tier_commands());
    }
    if include_qspn {
        cmds.push(("AT+QSPN".into(), Duration::from_secs(3)));
    }
    cmds
}

/// Whether a serving-cell RAT includes an NR carrier (SA, NSA or EN-DC).
pub(crate) fn serves_nr(rat: &str) -> bool {
    rat.starts_with("NR5G") || rat.contains("EN-DC")
}

/// Whether a serving-cell report describes a cell (not a search for one).
pub(crate) fn has_serving_cell(serving: Option<&ServingCellInfo>) -> bool {
    serving.is_some_and(|s| {
        !s.state.eq_ignore_ascii_case("SEARCH") && !s.rat.is_empty() && s.rat != "UNKNOWN"
    })
}

/// The same question asked of a raw `AT+QENG="servingcell"` reply.
pub(crate) fn qeng_reports_cell(body: &str) -> bool {
    body.lines().map(str::trim).any(|l| l.starts_with("+QENG:") && !l.contains("\"SEARCH\""))
}

pub(super) fn is_signal_query(cmd: &str) -> bool {
    matches!(cmd, CMD_RF_COMPOUND | "AT+QRSRP" | "AT+QRSRQ" | "AT+QSINR")
}

/// Take the per-chain signal queries out of a batch (see `CMD_FAST_NOSIG`).
pub(crate) fn strip_signal_queries(cmds: &mut Vec<(String, Duration)>) {
    cmds.retain(|(c, _)| !is_signal_query(c));
    for (c, _) in cmds.iter_mut() {
        if c == CMD_FAST_COMPOUND {
            *c = CMD_FAST_NOSIG.into();
        }
    }
}

/// The signal queries of a full poll, in the form this firmware takes.
pub(super) fn signal_commands() -> Vec<(String, Duration)> {
    if COMPOUND_RF_UNSUPPORTED.load(Ordering::Relaxed) {
        vec![
            ("AT+QRSRP".into(), Duration::from_secs(2)),
            ("AT+QRSRQ".into(), Duration::from_secs(2)),
            ("AT+QSINR".into(), Duration::from_secs(2)),
        ]
    } else {
        vec![(CMD_RF_COMPOUND.into(), Duration::from_secs(3))]
    }
}

/// How long an answered but unusable static identity reply (model or
/// firmware revision still unknown) stands before it is asked for again.
/// Without the bound an unparsable reply kept every poll on the full tier.
pub(super) const STATIC_IDENTITY_RETRY_MS: u64 = 10 * 60 * 1000;

/// An AT error that means the channel gave nothing back at all (as opposed
/// to an ERROR reply, or an item pre-empted by higher-priority work).
pub(crate) fn at_error_means_silent(err: &str) -> bool {
    err.contains("timed out") || err.starts_with("Broken SMD stream") || err.starts_with("Failed to open")
}

/// Whether the modem answered a telemetry poll: some command got a reply
/// (OK or ERROR), or nothing failed for want of one (a fully pre-empted
/// poll says nothing either way, so it does not count as silence).
pub(crate) fn modem_answered(raw_map: &BTreeMap<String, String>, channel_failed: bool) -> bool {
    !raw_map.is_empty() || !channel_failed
}

/// Keep the subscriber number with the other SIM secrets and return the
/// masked form the snapshot (and so the WebSocket) carries.
#[allow(dead_code)]
pub(crate) async fn store_phone_number(state: &AppState, number: String) -> String {
    let masked = if number.is_empty() { String::new() } else { mask_secret_id(&number) };
    state.secrets.write().await.phone_number = number;
    masked
}

pub(crate) fn static_identity_due(incomplete: bool, tried_ms: u64, now_ms: u64) -> bool {
    incomplete && (tried_ms == 0 || now_ms.saturating_sub(tried_ms) >= STATIC_IDENTITY_RETRY_MS)
}

/// A one-value identity reply. `AT+CGMI` / `AT+CGMM` answer with the bare
/// value on Quectel firmware (`RM551E-GL`), not with a `+CGMM:` prefix.
pub(crate) fn parse_identity_value(resp: &str, prefix: &str) -> String {
    let prefixed = parse_scalar_at_value(resp, prefix);
    if !prefixed.is_empty() {
        return prefixed;
    }
    clean_at_lines(resp)
        .into_iter()
        .find(|l| !l.starts_with('+'))
        .map(|l| crate::parsers::unquote(Some(&l)))
        .unwrap_or_default()
}

pub(super) fn separate_fast_tier_commands() -> Vec<(String, Duration)> {
    let mut cmds: Vec<(String, Duration)> = vec![
        (CMD_QENG_SERVING.into(), Duration::from_secs(4)),
        (CMD_QCAINFO.into(), Duration::from_secs(4)),
    ];
    if COMPOUND_RF_UNSUPPORTED.load(Ordering::Relaxed) {
        cmds.push(("AT+QRSRP".into(), Duration::from_secs(2)));
        cmds.push(("AT+QRSRQ".into(), Duration::from_secs(2)));
        cmds.push(("AT+QSINR".into(), Duration::from_secs(2)));
    } else {
        cmds.push((CMD_RF_COMPOUND.into(), Duration::from_secs(3)));
    }
    cmds
}

/// The identity of the radio attachment that slow-tier data depends on.
pub(super) fn radio_fingerprint(
    serving: Option<&ServingCellInfo>,
    carriers: &[crate::parsers::CarrierComponent],
) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    if let Some(s) = serving {
        let _ = write!(out, "{}|{}|{}|{:?}|{:?}|{}", s.rat, s.mcc, s.mnc, s.pci, s.arfcn, s.band);
    }
    for c in carriers {
        let _ = write!(out, ";{}:{}:{}:{:?}", c.role, c.band, c.arfcn, c.pci);
    }
    out
}


pub const ATFWD_SLOW_POLL_SECS: u64 = 60;
pub(super) static LAST_ATFWD_POLL_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `AT+QMAP="WWAN"` and `AT+QTEMP` cross Qualcomm's `at_fwd` kernel bridge and emit
/// KERN_WARNING lines on every call, so throttle background telemetry polls to 60s.
pub(crate) fn should_poll_atfwd(
    priority: Priority,
    init_urcs: bool,
    thermals_empty: bool,
    now: u64,
    last: u64,
) -> bool {
    priority != Priority::Telemetry
        || init_urcs
        || thermals_empty
        || last == 0
        || now.saturating_sub(last) >= ATFWD_SLOW_POLL_SECS
}

#[cfg(test)]
pub(crate) fn build_telemetry_commands(
    qcainfo_cmd: &str,
    ta_nr_cmd: &str,
    ta_lte_cmd: &str,
    poll_atfwd: bool,
    need_static: bool,
) -> Vec<(String, Duration)> {
    build_telemetry_commands_with_qmap(
        qcainfo_cmd,
        ta_nr_cmd,
        ta_lte_cmd,
        poll_atfwd,
        poll_atfwd,
        need_static,
    )
}

#[cfg(test)]
pub(crate) fn build_telemetry_commands_with_qmap(
    qcainfo_cmd: &str,
    ta_nr_cmd: &str,
    ta_lte_cmd: &str,
    poll_atfwd: bool,
    include_qmap: bool,
    need_static: bool,
) -> Vec<(String, Duration)> {
    build_telemetry_commands_with_opts(
        qcainfo_cmd,
        ta_nr_cmd,
        ta_lte_cmd,
        include_qmap,
        poll_atfwd,
        need_static,
    )
}

#[cfg(test)]
pub(crate) fn build_telemetry_commands_with_opts(
    qcainfo_cmd: &str,
    ta_nr_cmd: &str,
    ta_lte_cmd: &str,
    include_qmap: bool,
    include_qtemp: bool,
    need_static: bool,
) -> Vec<(String, Duration)> {
    build_telemetry_commands_full(
        qcainfo_cmd,
        ta_nr_cmd,
        Some(ta_lte_cmd),
        include_qmap,
        true,
        include_qtemp,
        true,
        need_static,
        false,
        false,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_telemetry_commands_full(
    qcainfo_cmd: &str,
    ta_nr_cmd: &str,
    ta_lte_cmd: Option<&str>,
    include_qmap: bool,
    include_cgcontrdp: bool,
    include_qtemp: bool,
    include_qspn: bool,
    need_static: bool,
    need_sim_identity: bool,
    one_line: bool,
    include_mimo_info: bool,
) -> Vec<(String, Duration)> {
    // Keep at_fwd commands (QMAP WWAN, QTEMP) in their mid-batch positions so trailing
    // baseband queries always follow them; moving them to the end caused a post-CFUN resync miss.
    // Combine AT+QRSRP;+QRSRQ;+QSINR into one compound query unless cached as unsupported on this firmware.
    let mut cmds: Vec<(String, Duration)> = vec![("AT+CFUN?".into(), Duration::from_secs(3))];
    // The one-line query (serving cell, carriers and signal in one round
    // trip) where the fast tier already proved it on this connection. The
    // URC-arming variant of QCAINFO cannot be part of it.
    if one_line && qcainfo_cmd == CMD_QCAINFO && !COMPOUND_RF_UNSUPPORTED.load(Ordering::Relaxed) {
        cmds.push((CMD_FAST_COMPOUND.into(), Duration::from_secs(5)));
    } else {
        cmds.push(("AT+QENG=\"servingcell\"".into(), Duration::from_secs(4)));
        cmds.push((qcainfo_cmd.into(), Duration::from_secs(4)));
        if COMPOUND_RF_UNSUPPORTED.load(Ordering::Relaxed) {
            cmds.push(("AT+QRSRP".into(), Duration::from_secs(2)));
            cmds.push(("AT+QRSRQ".into(), Duration::from_secs(2)));
            cmds.push(("AT+QSINR".into(), Duration::from_secs(2)));
        } else {
            cmds.push(("AT+QRSRP;+QRSRQ;+QSINR".into(), Duration::from_secs(3)));
        }
    }
    if include_mimo_info {
        cmds.push((CMD_MIMO_INFO.into(), Duration::from_secs(3)));
    }
    if include_qmap {
        cmds.push(("AT+QMAP=\"WWAN\"".into(), Duration::from_secs(4)));
    }
    if include_cgcontrdp {
        cmds.push(("AT+CGCONTRDP".into(), Duration::from_secs(4)));
    }
    if include_qtemp {
        cmds.push(("AT+QTEMP".into(), Duration::from_secs(4)));
    }
    if include_qspn {
        cmds.push(("AT+QSPN".into(), Duration::from_secs(3)));
    }
    cmds.push((ta_nr_cmd.into(), Duration::from_secs(3)));
    if let Some(lte_ta) = ta_lte_cmd {
        cmds.push((lte_ta.into(), Duration::from_secs(3)));
    }
    cmds.push(("AT+QUIMSLOT?".into(), Duration::from_secs(3)));
    if need_static {
        cmds.extend([
            ("AT+CGMI".into(), Duration::from_secs(3)),
            ("AT+CGMM".into(), Duration::from_secs(3)),
            ("AT+QGMR".into(), Duration::from_secs(3)),
            ("AT+QNWCFG=\"3gpp_rel\"".into(), Duration::from_secs(3)),
            ("AT+CGSN".into(), Duration::from_secs(3)),
            ("AT+ICCID".into(), Duration::from_secs(3)),
            ("AT+CIMI".into(), Duration::from_secs(3)),
            ("AT+CNUM".into(), Duration::from_secs(3)),
        ]);
    } else if need_sim_identity {
        cmds.extend([
            ("AT+ICCID".into(), Duration::from_secs(3)),
            ("AT+CIMI".into(), Duration::from_secs(3)),
            ("AT+CNUM".into(), Duration::from_secs(3)),
        ]);
    }
    cmds
}

/// The latest extended QMI radio data, with `in_traffic` raised while the WAN
/// sampler sees live user-plane traffic: the sampled `0x005A` flag is only as
/// new as the last supervisor pass (15-60 s). Every path that writes
/// `state.modem` from QMI goes through here, so CONNECT/NOCONN and the TX
/// power do not flap between a poll and an indication.
pub(crate) async fn extended_radio_with_live_traffic(state: &AppState) -> crate::qmi::nas::QrtrExtendedRadio {
    let live = state.has_live_wan_traffic().await;
    let mut ext = crate::qmi::nas::latest_extended_radio();
    if live {
        ext.tx_rx.get_or_insert_with(Default::default).in_traffic = true;
    }
    ext
}

/// Immediately propagate an asynchronous QMI indication snapshot (`NAS_SIG_INFO_IND`,
/// `NAS_SYS_INFO_IND`, `NAS_RF_BAND_INFO_IND`, `NAS_LTE_CPHY_CA_IND`, or `WDS_PKT_SRVC_STATUS_IND`)
/// straight into `state.modem`, WebSocket viewers, PHY capacity SSE subscribers, and event detectors
/// so consumers observe modem state transitions in <50 ms without waiting for the background poller.
pub(crate) async fn apply_indication_to_modem(
    state: &AppState,
    dp_snap: &crate::dataplane::DataplaneSnapshot,
) {
    let ext_now = extended_radio_with_live_traffic(state).await;
    let frame = {
        let mut modem = state.modem.write().await;
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, dp_snap, &ext_now);
        crate::obs::events::on_qrtr_snapshot(&modem, dp_snap.nas_sys.as_ref().map(|s| s.registered));
        (state.ws_tx.receiver_count() > 0)
            .then(|| broadcast_rf_frame(&modem))
            .flatten()
    };
    // `rf_last_refresh_ms` is left alone: it says when the last poll ran, and
    // an indication refreshes none of the thermals, bearer overlay and CA
    // query a poll does. Counting it would starve the RF loop at ~1/s.
    if let Some(frame) = frame {
        let _ = state.ws_tx.send(frame);
    }
    crate::dataplane::phy_capacity::notify_phy_capacity_changed();
}

/// Refresh the modem snapshot with the full command set (interactive
/// handlers rely on every field being fresh when this returns).
pub async fn refresh_modem_snapshot(state: &AppState, priority: Priority, init_urcs: bool) {
    let _ = refresh_modem_snapshot_tiered(state, priority, init_urcs, RfTier::Full).await;
}

/// Refresh the modem snapshot. `RfTier::Fast` polls only the fast-changing
/// commands and updates only what they report (serving cell, carriers,
/// per-chain signal, operator); CFUN, SIM slot, bearers and timing advance
/// stay as the last full poll wrote them. It runs a full poll instead
/// whenever none has completed yet or identity data is still missing.
pub(crate) async fn refresh_modem_snapshot_tiered(
    state: &AppState,
    priority: Priority,
    init_urcs: bool,
    requested: RfTier,
) -> RfRefreshOutcome {
    const NOT_RUN: RfRefreshOutcome = RfRefreshOutcome { tier: None, radio_changed: false };
    let qcainfo_cmd = if init_urcs {
        "AT+QCAINFO=1;+QCAINFO;+QCAINFO=0"
    } else {
        "AT+QCAINFO"
    };
    let ta_nr_cmd = if init_urcs {
        "AT+QNWCFG=\"nr5g_time_advance\",1;+QNWCFG=\"nr5g_time_advance\""
    } else {
        "AT+QNWCFG=\"nr5g_time_advance\""
    };
    let ta_lte_raw = if init_urcs {
        "AT+QNWCFG=\"lte_time_advance\",1;+QNWCFG=\"lte_time_advance\""
    } else {
        "AT+QNWCFG=\"lte_time_advance\""
    };

    let dp_snap = crate::dataplane::current_snapshot().await;
    let qrtr_fresh = qrtr_snapshot_is_fresh(&dp_snap);
    let mut poll_sim_switched_ms = state.sim_switched_at_ms.load(Ordering::Acquire);

    let (identity_incomplete, thermals_empty, cached_wwan_raw, cached_thermals, prev_rat, prev_plmn, have_slow_tier, prev_has_cell, prev_mimo_info) = {
        let m = state.modem.read().await;
        // A fast tick leaves the slow-tier fields as the last full poll set
        // them, so one must have answered the two commands those fields
        // cannot do without (or QRTR QMI telemetry is already fresh).
        let have_slow_tier = (m.raw_commands.contains_key(CMD_CFUN)
            && m.raw_commands.contains_key(CMD_QUIMSLOT))
            || qrtr_fresh;
        (
            m.identity.revision.is_empty() || m.identity.model.is_empty(),
            m.thermals.is_empty(),
            m.raw_commands
                .get("AT+QMAP=\"WWAN\"")
                .cloned()
                .unwrap_or_default(),
            m.thermals.clone(),
            m.serving.as_ref().map(|s| s.rat.clone()).unwrap_or_default(),
            m.serving
                .as_ref()
                .map(|s| (s.mcc.clone(), s.mnc.clone()))
                .unwrap_or_default(),
            have_slow_tier,
            has_serving_cell(m.serving.as_ref()),
            m.raw_commands.get(CMD_MIMO_INFO).cloned().unwrap_or_default(),
        )
    };
    let chan = state.smd.stats();
    let need_static = static_identity_due(
        identity_incomplete,
        chan.static_identity_tried_ms.load(Ordering::Relaxed),
        mono_ms(),
    );
    // No cell was being served at the last poll and the signal queries
    // answered ERROR then: leave them out (they would fail the one-line
    // query as a whole) until a cell is.
    let skip_signal = !prev_has_cell && chan.signal_queries_down.load(Ordering::Relaxed);
    let need_sim_identity = {
        let sec = state.secrets.read().await;
        sec.iccid.is_empty() || sec.imsi.is_empty()
    };
    let cached_spn = state.spn_cache.read().await.clone();
    let spn_cache_hit = !init_urcs
        && !prev_plmn.0.is_empty()
        && !prev_plmn.1.is_empty()
        && cached_spn.0 == prev_plmn.0
        && cached_spn.1 == prev_plmn.1
        && !cached_spn.2.is_empty();

    // The fast tier needs a completed full poll and complete identity data;
    // interactive refreshes always get everything.
    let tier = if requested == RfTier::Fast
        && !init_urcs
        && priority == Priority::Telemetry
        && !need_static
        && !need_sim_identity
        && have_slow_tier
    {
        RfTier::Fast
    } else {
        RfTier::Full
    };

    let watched = has_active_watcher(state);
    let thermal_src = sysfs_thermal_source(watched).await;
    let sysfs_thermals_empty = thermal_src.is_empty();
    let qrtr_primary_fresh = qrtr_radio_is_primary_fresh_at(&dp_snap, mono_ms(), now_secs());

    // Keep AF_QIPCRTR QMI as the primary source of truth whenever QrtrRadioSnapshot
    // is healthy/fresh — EVEN WHEN `watched == true` (reducing watched-UI AT chatter
    // to 0 AT commands/min for core RF/CA/4x4-MIMO telemetry).
    if (qrtr_primary_fresh || qrtr_fresh)
        && priority == Priority::Telemetry
        && !init_urcs
        && !need_static
        && !need_sim_identity
    {
        let sysfs_thermals = thermal_src.resolve().await;
        let native_mode = crate::dataplane::is_native_mode();
        let native_bearers = if native_mode {
            crate::dataplane::native_bearer_overlay().await.map(|ov| {
                let mut bearers = Vec::new();
                overlay_native_bearer(&mut bearers, ov);
                bearers
            })
        } else {
            None
        };
        let ext_now = extended_radio_with_live_traffic(state).await;
        let mut modem = state.modem.write().await;
        let prev_fp = radio_fingerprint(modem.serving.as_ref(), &modem.carriers);
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp_snap, &ext_now);
        if !sysfs_thermals.is_empty() {
            modem.thermals = sysfs_thermals;
        }
        if let Some(bearers) = native_bearers.filter(|b| !b.is_empty()) {
            modem.bearers = bearers;
        }
        let registered_now = dp_snap.nas_sys.as_ref().is_some_and(|s| s.registered)
            && modem.identity.cfun == 1;
        let prefer_nr_now = dp_snap.nas_sys.as_ref().is_some_and(|s| s.nr5g_ps_attached)
            || modem
                .serving
                .as_ref()
                .is_some_and(|s| s.rat.starts_with("NR5G"));
        let nas_rrc_eff_now = ext_now
            .rrc_state
            .as_ref()
            .or(dp_snap.nas_rrc_state.as_ref())
            .and_then(|r| r.effective(prefer_nr_now));
        let serving_connected_now = modem
            .serving
            .as_ref()
            .is_some_and(|s| s.state.eq_ignore_ascii_case("CONNECT"));
        let rrc_connected_now = resolve_qrtr_rrc_connected(
            ext_now.tx_rx.as_ref().map(|tr| tr.in_traffic),
            nas_rrc_eff_now,
            serving_connected_now,
        );
        let carriers_len_now = modem.carriers.len();
        let ca_known = modem.verified_ca.is_some();
        drop(modem);

        // Event-driven vendor-HAL CA discovery: no AT commands in unwatched idle once the
        // carriers are known (even when background pings keep RRC_CONNECTED on a live SIM).
        let prev_rrc_connected = state.last_rrc_connected.load(Ordering::Acquire);
        let speedtest_running = state.speedtest_live.read().await.running;
        let last_ca_ms = state.last_hal_ca_query_ms.load(Ordering::Acquire);
        let (run_ca_query, next_rrc_connected) = if watched || speedtest_running {
            evaluate_event_driven_ca_step(
                registered_now,
                rrc_connected_now,
                prev_rrc_connected,
                carriers_len_now,
                speedtest_running,
                last_ca_ms,
                mono_ms(),
            )
        } else {
            (false, rrc_connected_now)
        };
        state
            .last_rrc_connected
            .store(next_rrc_connected, Ordering::Release);
        if run_ca_query || should_learn_carriers(registered_now, ca_known, last_ca_ms, mono_ms()) {
            let _ = query_vendor_hal_ca(state, Priority::Telemetry).await;
        }

        let modem = state.modem.read().await;
        let radio_changed = radio_fingerprint(modem.serving.as_ref(), &modem.carriers) != prev_fp;
        crate::obs::events::on_qrtr_snapshot(&modem, dp_snap.nas_sys.as_ref().map(|s| s.registered));
        let frame = (state.ws_tx.receiver_count() > 0)
            .then(|| broadcast_rf_frame(&modem))
            .flatten();
        drop(modem);
        state.rf_last_refresh_ms.store(mono_ms(), Ordering::Release);
        if let Some(frame) = frame {
            let _ = state.ws_tx.send(frame);
        }
        crate::dataplane::phy_capacity::notify_phy_capacity_changed();
        return RfRefreshOutcome {
            tier: Some(tier),
            radio_changed,
        };
    }

    let mono_now_secs = mono_ms() / 1000;
    // at_fwd commands (QMAP, QTEMP) belong to the slow tier.
    let poll_atfwd = tier == RfTier::Full
        && should_poll_atfwd(
            priority,
            init_urcs,
            thermals_empty && sysfs_thermals_empty,
            mono_now_secs,
            LAST_ATFWD_POLL_SECS.load(std::sync::atomic::Ordering::Relaxed),
        );
    let native_mode = crate::dataplane::is_native_mode();
    // A background poll while no cell is served (no SIM, no coverage) leaves
    // out what can only describe a cell: bearer contexts, operator name and
    // timing advance. A cell appearing marks the radio changed, which makes
    // the next tick a full poll that asks for all of them again.
    let no_cell_lean = !init_urcs && priority == Priority::Telemetry && have_slow_tier && !prev_has_cell;
    let skip_qrtr_dups = qrtr_fresh && priority == Priority::Telemetry && !init_urcs;
    let poll_proprietary_phy =
        should_poll_proprietary_phy(watched, qrtr_fresh) || init_urcs || priority != Priority::Telemetry;
    let include_qmap = poll_atfwd && !native_mode && !skip_qrtr_dups;
    let include_cgcontrdp = !native_mode && !no_cell_lean && !skip_qrtr_dups;
    let include_qtemp = poll_atfwd && sysfs_thermals_empty;
    let include_qspn = !spn_cache_hit && !no_cell_lean;
    // The NR MIMO layer report answers ERROR unless an NR cell is served.
    let include_mimo_info = poll_proprietary_phy && (init_urcs || serves_nr(&prev_rat));
    let ta_lte_cmd = if !poll_proprietary_phy || (!init_urcs && prev_rat == "NR5G-SA") {
        None
    } else {
        Some(ta_lte_raw)
    };

    let mut cmds = match tier {
        RfTier::Full => build_telemetry_commands_full(
            qcainfo_cmd,
            ta_nr_cmd,
            ta_lte_cmd,
            include_qmap,
            include_cgcontrdp,
            include_qtemp,
            include_qspn,
            need_static,
            need_sim_identity,
            fast_compound_allowed(state) && !init_urcs,
            include_mimo_info,
        ),
        // The operator name is asked for on a fast tick only once there
        // is a network to name.
        RfTier::Fast => build_fast_tier_commands(
            fast_compound_allowed(state),
            include_qspn && !prev_plmn.0.is_empty(),
        ),
    };
    if skip_signal {
        strip_signal_queries(&mut cmds);
    }
    if no_cell_lean || !poll_proprietary_phy {
        cmds.retain(|(c, _)| c != CMD_TA_NR && c != CMD_TA_LTE);
    }
    if skip_qrtr_dups {
        strip_qrtr_redundant_commands(&mut cmds);
    }

    let cmd_names: Vec<String> = cmds.iter().map(|(c, _)| c.clone()).collect();
    let Ok(results) = state.smd.exec_batch(cmds, priority).await else {
        return NOT_RUN;
    };
    // A first sample was taken on the blocking pool while the batch ran.
    let sysfs_thermals = thermal_src.resolve().await;

    if poll_atfwd {
        LAST_ATFWD_POLL_SECS.store(mono_now_secs, std::sync::atomic::Ordering::Relaxed);
    }

    // Only what this refresh read from the modem goes into `raw_map`. A fast
    // tick never carries slow-tier replies: copying them from the snapshot
    // before the batch and writing them back after it would undo a full
    // refresh (interactive, at higher AT priority) that completed in between.
    let mut raw_map: BTreeMap<String, String> = BTreeMap::new();
    // Slow-tier commands of a full poll that got no reply at all.
    let mut unanswered_slow: Vec<&'static str> = Vec::new();
    // Whether some item failed because the channel itself gave nothing back
    // (timeout, broken port). With no reply at all that means the modem is
    // not answering, which is not the same as "no network".
    let mut channel_failed = false;
    let mut one_line = OneLineOutcome::Answered;
    for (name, res) in cmd_names.into_iter().zip(results) {
        if let Err(e) = &res {
            channel_failed |= at_error_means_silent(e);
        }
        if name == CMD_FAST_COMPOUND || name == CMD_FAST_NOSIG {
            one_line = classify_one_line_reply(&res);
            if one_line == OneLineOutcome::Answered
                && let Ok(r) = res
            {
                let (qeng, qca, sig) = split_fast_compound(&r.body);
                raw_map.insert(CMD_QENG_SERVING.into(), qeng);
                raw_map.insert(CMD_QCAINFO.into(), qca);
                if name == CMD_FAST_COMPOUND {
                    raw_map.insert(CMD_RF_COMPOUND.into(), sig);
                }
            }
            continue;
        }
        let key = canonical_telemetry_key(&name);
        match res {
            // A refused layer report (the modem dropped to idle or LTE for a
            // moment) must not wipe the last good one: the carriers would
            // lose their layer counts until the next full poll.
            Ok(r) if key == CMD_MIMO_INFO && !r.ok => {
                if !prev_mimo_info.is_empty() {
                    raw_map.insert(CMD_MIMO_INFO.into(), prev_mimo_info.clone());
                }
            }
            Ok(r) => {
                raw_map.insert(key.to_string(), r.body);
            }
            Err(_) => {
                if let Some(slow) = SLOW_TIER_KEYS.iter().copied().find(|k| *k == key) {
                    unanswered_slow.push(slow);
                }
            }
        }
    }
    if one_line != OneLineOutcome::Answered {
        // The one-line form did not produce a serving-cell report: run the
        // proven separate commands now. The outcome is remembered only when
        // the modem itself turned the line down and the separate commands
        // then answer: a timeout, a pre-empted or skipped item, or a dead
        // channel says nothing about what the firmware supports.
        let mut separate = separate_fast_tier_commands();
        if skip_signal {
            strip_signal_queries(&mut separate);
        }
        let names: Vec<String> = separate.iter().map(|(c, _)| c.clone()).collect();
        if let Ok(fb) = state.smd.exec_batch(separate, priority).await {
            for (name, res) in names.into_iter().zip(fb) {
                if let Ok(r) = res {
                    raw_map.insert(name, r.body);
                }
            }
        }
        // ... and only when the signal part answers on its own: while no
        // cell is served `AT+QRSRP` itself is an ERROR, which fails the line
        // on any firmware and says nothing about the one-line form. (Marking
        // it unsupported then would have kept a modem that was polled once
        // while searching on the separate commands until the next reopen.)
        let signal_answered = skip_signal
            || [CMD_RF_COMPOUND, "AT+QRSRP"]
                .iter()
                .any(|k| raw_map.get(*k).is_some_and(|b| b.contains("+QRSRP:")));
        if one_line == OneLineOutcome::Refused
            && signal_answered
            && raw_map.get(CMD_QENG_SERVING).is_some_and(|b| b.contains("+QENG:"))
        {
            state.fast_compound_failed_open.store(
                state.smd.stats().port_opens.load(Ordering::Relaxed).max(1),
                Ordering::Relaxed,
            );
            state.push_daemon_log(
                "AT: one-line fast telemetry query not supported by this firmware; using separate commands",
            );
        }
    }

    // Fallback to individual QRSRP/QRSRQ/QSINR if compound command returned empty/error on non-standard firmware,
    // and cache compound failure until SMD reconnect so subsequent ticks avoid the wasted round-trip.
    // `Some(true)`: the signal queries answered; `Some(false)`: they were
    // asked and gave nothing; `None`: not asked in this refresh.
    let mut signal_answered: Option<bool> = None;
    let mut mimo = if let Some(compound_sig) = raw_map.get(CMD_RF_COMPOUND) {
        let parsed = parse_mimo_signal(compound_sig, compound_sig, compound_sig);
        if compound_sig.contains("+QRSRP:") || parsed.rsrp.iter().any(|v| v.is_some()) {
            signal_answered = Some(true);
            parsed
        } else if let Ok(fb) = state
            .smd
            .exec_batch(
                vec![
                    ("AT+QRSRP".into(), Duration::from_secs(2)),
                    ("AT+QRSRQ".into(), Duration::from_secs(2)),
                    ("AT+QSINR".into(), Duration::from_secs(2)),
                ],
                priority,
            )
            .await
        {
            let r0 = fb.first().and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
            let r1 = fb.get(1).and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
            let r2 = fb.get(2).and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
            let fb_mimo = parse_mimo_signal(r0, r1, r2);
            let answered = fb_mimo.rsrp.iter().any(|v| v.is_some()) || r0.contains("+QRSRP:");
            if answered {
                COMPOUND_RF_UNSUPPORTED.store(true, Ordering::Relaxed);
            }
            // Three replies that are all errors: the queries themselves are
            // down. (No reply at all, a pre-empted batch, says nothing.)
            if answered || fb.iter().all(|r| r.as_ref().is_ok_and(|r| !r.ok)) {
                signal_answered = Some(answered);
            }
            fb_mimo
        } else {
            parsed
        }
    } else if skip_signal {
        MimoSignalData::default()
    } else {
        let r0 = raw_map.get("AT+QRSRP").map(String::as_str).unwrap_or("");
        let r1 = raw_map.get("AT+QRSRQ").map(String::as_str).unwrap_or("");
        let r2 = raw_map.get("AT+QSINR").map(String::as_str).unwrap_or("");
        if raw_map.contains_key("AT+QRSRP") {
            signal_answered = Some(r0.contains("+QRSRP:"));
        }
        parse_mimo_signal(r0, r1, r2)
    };

    let has_cell = raw_map.get(CMD_QENG_SERVING).is_some_and(|b| qeng_reports_cell(b));
    if skip_signal && has_cell {
        // A cell appeared in the very poll that left the signal queries
        // out: ask for them now instead of a poll period later.
        let sig_cmds = signal_commands();
        let names: Vec<String> = sig_cmds.iter().map(|(c, _)| c.clone()).collect();
        if let Ok(res) = state.smd.exec_batch(sig_cmds, priority).await {
            let mut bodies = String::new();
            for (name, r) in names.into_iter().zip(res) {
                if let Ok(r) = r {
                    bodies.push_str(&r.body);
                    bodies.push('\n');
                    raw_map.insert(name, r.body);
                }
            }
            mimo = parse_mimo_signal(&bodies, &bodies, &bodies);
            signal_answered = Some(bodies.contains("+QRSRP:"));
        }
    }
    match signal_answered {
        Some(true) => chan.signal_queries_down.store(false, Ordering::Relaxed),
        // Down only counts while no cell is served: with one, an ERROR is
        // worth asking again on the next poll.
        Some(false) if !has_cell => chan.signal_queries_down.store(true, Ordering::Relaxed),
        _ => {}
    }
    match tier {
        RfTier::Fast => chan.rf_fast_polls.fetch_add(1, Ordering::Relaxed),
        RfTier::Full => chan.rf_full_polls.fetch_add(1, Ordering::Relaxed),
    };
    if need_static && raw_map.contains_key("AT+CGMM") && raw_map.contains_key("AT+QGMR") {
        chan.static_identity_tried_ms.store(mono_ms().max(1), Ordering::Relaxed);
    }

    let get_resp = |needle: &str| -> String {
        raw_map
            .iter()
            .find(|(k, _)| k.contains(needle))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };

    let full = tier == RfTier::Full;
    let mut carriers = parse_carrier_aggregation(&get_resp("QCAINFO"));
    if full {
        // (A fast tick merges the layers under the snapshot write lock, from
        // the reply the snapshot holds at that moment.)
        let mimo_info = parse_nr5g_mimo_info(&get_resp("nr5g_mimo_info"));
        merge_nr5g_mimo_layers(&mut carriers, &mimo_info);
    }
    let serving = parse_serving_cell(&get_resp("servingcell"), &carriers);
    let wwan_raw = if native_mode {
        String::new()
    } else if include_qmap {
        get_resp("WWAN")
    } else {
        cached_wwan_raw
    };
    let cgcontrdp_raw = if include_cgcontrdp {
        get_resp("CGCONTRDP")
    } else {
        String::new()
    };
    // Slow-tier fields: `None` on a fast tick, which leaves them as they
    // are in the snapshot. In native mode the bearers come from the kernel
    // (no AT reply involved), so every tick refreshes them.
    let bearers = if full || native_mode || qrtr_fresh {
        let mut bearers = parse_active_wwan(&wwan_raw, &cgcontrdp_raw);
        if native_mode
            && let Some(ov) = crate::dataplane::native_bearer_overlay().await
        {
            overlay_native_bearer(&mut bearers, ov);
        } else if bearers.is_empty()
            && qrtr_fresh
            && let Some(qrtr_bearers) = synthesize_qrtr_bearers(&dp_snap)
        {
            bearers = qrtr_bearers;
        }
        Some(bearers)
    } else {
        None
    };
    let time_advance = full.then(|| {
        parse_time_advance_for_rat(
            &get_resp("lte_time_advance"),
            &get_resp("nr5g_time_advance"),
            serving.as_ref().map(|s| s.rat.as_str()),
        )
    });
    let thermals = if !sysfs_thermals.is_empty() {
        Some(sysfs_thermals)
    } else if include_qtemp {
        Some(parse_temp_sensors(&get_resp("QTEMP")))
    } else if full {
        Some(cached_thermals)
    } else {
        None
    };

    let cur_mcc = serving.as_ref().map(|s| s.mcc.clone()).unwrap_or_default();
    let cur_mnc = serving.as_ref().map(|s| s.mnc.clone()).unwrap_or_default();
    let mut qspn = if include_qspn {
        let parsed = parse_qspn_operator(&get_resp("QSPN"));
        if !parsed.is_empty() && !cur_mcc.is_empty() && !cur_mnc.is_empty() {
            *state.spn_cache.write().await = (cur_mcc.clone(), cur_mnc.clone(), parsed.clone());
        }
        parsed
    } else if cur_mcc == cached_spn.0 && cur_mnc == cached_spn.1 {
        cached_spn.2
    } else {
        String::new()
    };
    if qspn.is_empty()
        && !include_qspn
        && !cur_mcc.is_empty()
        && let Ok(spn_res) = state
            .smd
            .exec("AT+QSPN", priority, Duration::from_secs(3))
            .await
    {
        let parsed = parse_qspn_operator(&spn_res.body);
        if !parsed.is_empty() {
            *state.spn_cache.write().await = (cur_mcc.clone(), cur_mnc.clone(), parsed.clone());
            qspn = parsed;
        }
    }

    let answering = modem_answered(&raw_map, channel_failed);
    let operator = if !answering {
        // Nothing is known about the network: say nothing rather than "Searching".
        String::new()
    } else if !qspn.is_empty() {
        qspn
    } else if serving.as_ref().is_some_and(|s| s.mcc == "310" && s.mnc == "260") {
        "T-Mobile".into()
    } else if let Some(s) = serving.as_ref().filter(|s| !s.mcc.is_empty()) {
        format!("PLMN {}-{}", s.mcc, s.mnc)
    } else {
        "Searching".into()
    };

    // CFUN and the SIM slot are read by full polls only; a fast tick neither
    // reports nor acts on them. When QRTR QMI telemetry is fresh and skipped
    // AT+CFUN?/AT+QUIMSLOT?, derive CFUN from DMS operating_mode.
    let cfun = if full {
        if raw_map.contains_key(CMD_CFUN) {
            parse_cfun_reply(&get_resp("CFUN"))
        } else if skip_qrtr_dups {
            cfun_from_qrtr_operating_mode(dp_snap.operating_mode.as_deref(), None)
        } else {
            None
        }
    } else {
        None
    };
    let parsed_sim_slot = if full && raw_map.contains_key(CMD_QUIMSLOT) {
        parse_quimslot_reply(&get_resp("QUIMSLOT"))
    } else {
        None
    };
    let (sim_slot, prev_sim_slot, sim_slot_changed) = if let Some(slot) = parsed_sim_slot {
        let prev = state.last_sim_slot.swap(slot, Ordering::AcqRel);
        (Some(slot), prev, prev != 0 && prev != slot)
    } else if full {
        let prev = state.last_sim_slot.load(Ordering::Acquire);
        let preserved = if (1..=2).contains(&prev) {
            prev
        } else {
            state.modem.read().await.identity.sim_slot
        };
        (Some(preserved), prev, false)
    } else {
        (None, state.last_sim_slot.load(Ordering::Acquire), false)
    };
    let mut trigger_profile_sync = false;
    let mut extra_cnum: Option<String> = None;

    let mut identity_current =
        state.sim_switched_at_ms.load(Ordering::Acquire) == poll_sim_switched_ms;

    if sim_slot_changed && identity_current {
        let switched_ms = mono_ms().max(poll_sim_switched_ms.wrapping_add(1));
        if state
            .sim_switched_at_ms
            .compare_exchange(
                poll_sim_switched_ms,
                switched_ms,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            poll_sim_switched_ms = switched_ms;
            {
                let mut sec = state.secrets.write().await;
                sec.iccid.clear();
                sec.imsi.clear();
            }
            *state.spn_cache.write().await = (String::new(), String::new(), String::new());
            crate::dataplane::note_sim_epoch_change(switched_ms);
        } else {
            identity_current = false;
        }
    }

    if identity_current && need_static {
        let prev_imei = tokio::task::spawn_blocking(|| {
            let v: serde_json::Value = crate::state::load_json_or_default("/etc/cellcore/imei_backup.json");
            v.get("previousImei")
                .and_then(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .await
        .ok()
        .flatten();
        let mut sec = state.secrets.write().await;
        let cgsn = parse_scalar_at_value(&get_resp("CGSN"), "+CGSN:");
        let imei_val = if cgsn.is_empty() {
            clean_at_lines(&get_resp("CGSN")).into_iter().next().unwrap_or_default()
        } else {
            cgsn
        };
        if !imei_val.is_empty() {
            sec.imei = imei_val;
        }
        let iccid_val = parse_scalar_at_value(&get_resp("ICCID"), "+ICCID:");
        if !iccid_val.is_empty() {
            sec.iccid = iccid_val;
        }
        let imsi_val = parse_scalar_at_value(&get_resp("CIMI"), "");
        if !imsi_val.is_empty() {
            sec.imsi = imsi_val;
        }
        sec.previous_imei = prev_imei;
    } else if identity_current && sim_slot_changed {
        // SIM slot changed since previous poll and AT+ICCID wasn't in this batch yet: query immediately!
        if let Ok(sim_res) = state
            .smd
            .exec_batch(
                vec![
                    ("AT+ICCID".into(), Duration::from_secs(3)),
                    ("AT+CIMI".into(), Duration::from_secs(3)),
                    ("AT+CNUM".into(), Duration::from_secs(3)),
                ],
                Priority::Interactive,
            )
            .await
        {
            let r_iccid = sim_res.first().and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
            let r_cimi = sim_res.get(1).and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
            let r_cnum = sim_res.get(2).and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
            let mut sec = state.secrets.write().await;
            let iccid_val = parse_scalar_at_value(r_iccid, "+ICCID:");
            if !iccid_val.is_empty() {
                sec.iccid = iccid_val;
                trigger_profile_sync = true;
            }
            let imsi_val = parse_scalar_at_value(r_cimi, "");
            if !imsi_val.is_empty() {
                sec.imsi = imsi_val;
            }
            extra_cnum = Some(crate::parsers::parse_cnum_number(r_cnum));
        }
    } else if identity_current && need_sim_identity {
        let mut sec = state.secrets.write().await;
        let iccid_val = parse_scalar_at_value(&get_resp("ICCID"), "+ICCID:");
        if !iccid_val.is_empty() {
            sec.iccid = iccid_val;
            if prev_sim_slot == 0 {
                trigger_profile_sync = true;
            }
        }
        let imsi_val = parse_scalar_at_value(&get_resp("CIMI"), "");
        if !imsi_val.is_empty() {
            sec.imsi = imsi_val;
        }
        extra_cnum = Some(crate::parsers::parse_cnum_number(&get_resp("CNUM")));
    }

    let phy_tx_pwr = {
        let phy = state.phy_diag.read().await;
        phy.nr5g_tx_pwr_detail.as_ref().map(|t| f64::from(t.pusch_dbm))
    };
    let mut serving = serving;
    if let Some(s) = serving.as_mut()
        && s.tx_power.is_none()
    {
        s.tx_power = phy_tx_pwr;
    }
    if cfun.is_some_and(|c| c != 1) {
        state.phy_diag_updated_ms.store(0, Ordering::Release);
        state.dsp_telemetry_updated_ms.store(0, Ordering::Release);
        *state.phy_diag.write().await = crate::radio_tuning::PhyDiagnostics::default();
        *state.dsp_telemetry.write().await = crate::qmi::dsp::DspTelemetrySnapshot::default();
    }

    let mut modem = state.modem.write().await;
    let sec_snap = state.secrets.read().await.clone();
    let radio_changed = radio_fingerprint(serving.as_ref(), &carriers)
        != radio_fingerprint(modem.serving.as_ref(), &modem.carriers);
    modem.updated_at = now_secs();
    modem.updated_mono_ms = mono_ms();
    stabilize_idle_mimo_chains(
        &mut mimo,
        &modem.mimo,
        serving.as_ref(),
        modem.serving.as_ref(),
    );
    if !full {
        // MIMO layers of the fresh carrier list, from the layer report the
        // snapshot holds now (the latest full poll's).
        let mimo_info = parse_nr5g_mimo_info(
            modem.raw_commands.get(CMD_MIMO_INFO).map(String::as_str).unwrap_or(""),
        );
        merge_nr5g_mimo_layers(&mut carriers, &mimo_info);
    }
    modem.answering = Some(answering);
    modem.operator = operator;
    modem.serving = serving;
    if carriers.len() > 1 {
        record_verified_ca_envelope(&mut modem, &carriers);
        modem.carriers = carriers;
    } else {
        let is_idle_same_pcc = modem
            .serving
            .as_ref()
            .is_some_and(|s| s.state.eq_ignore_ascii_case("NOCONN"))
            && modem.verified_ca.as_ref().is_some_and(|env| {
                let sc = modem.serving.as_ref();
                pcc_matches_envelope(
                    env,
                    sc.map(|s| s.band.as_str()).unwrap_or(""),
                    sc.and_then(|s| s.arfcn),
                    sc.and_then(|s| s.pci),
                )
            });
        if is_idle_same_pcc && let Some(env) = modem.verified_ca.clone() {
            let mut retained = env.carriers;
            apply_standby_scc_states(&mut retained, false);
            modem.carriers = retained;
        } else {
            if let Some(sc) = modem.serving.as_ref()
                && modem.verified_ca.as_ref().is_some_and(|env| {
                    !pcc_matches_envelope(env, &sc.band, sc.arfcn, sc.pci)
                })
            {
                modem.verified_ca = None;
            }
            modem.carriers = carriers;
        }
    }
    modem.mimo = mimo;
    if let Some(bearers) = bearers {
        modem.bearers = bearers;
    }
    if let Some(time_advance) = time_advance {
        modem.time_advance = time_advance;
    }
    if let Some(thermals) = thermals {
        modem.thermals = thermals;
    }
    if let Some(cfun) = cfun {
        modem.identity.cfun = cfun;
    }
    if let Some(sim_slot) = sim_slot
        && state.sim_switched_at_ms.load(Ordering::Acquire) == poll_sim_switched_ms
    {
        modem.identity.sim_slot = sim_slot;
    }
    modem.identity.has_previous_imei = sec_snap.previous_imei.is_some();
    modem.identity.masked_imei = mask_secret_id(&sec_snap.imei);
    modem.identity.masked_iccid = mask_secret_id(&sec_snap.iccid);
    modem.identity.masked_imsi = mask_secret_id(&sec_snap.imsi);

    let still_same_sim = state.sim_switched_at_ms.load(Ordering::Acquire) == poll_sim_switched_ms;
    if still_same_sim && need_static {
        let cgmi = parse_identity_value(&get_resp("CGMI"), "+CGMI:");
        if !cgmi.is_empty() {
            modem.identity.manufacturer = cgmi;
        }
        let cgmm = parse_identity_value(&get_resp("CGMM"), "+CGMM:");
        if !cgmm.is_empty() {
            modem.identity.model = cgmm;
        }
        let qgmr = parse_scalar_at_value(&get_resp("QGMR"), "");
        if !qgmr.is_empty() {
            modem.identity.revision = qgmr;
        }
        let rel = parse_3gpp_rel(&get_resp("3gpp_rel"));
        if rel != "N/A" {
            modem.identity.rel = rel;
        }
        let cnum = crate::parsers::parse_cnum_number(&get_resp("CNUM"));
        let masked_cnum = if cnum.is_empty() { String::new() } else { mask_secret_id(&cnum) };
        state.secrets.write().await.phone_number = cnum;
        modem.identity.phone_number = masked_cnum;
    } else if still_same_sim && let Some(cnum) = extra_cnum {
        let masked_cnum = if cnum.is_empty() { String::new() } else { mask_secret_id(&cnum) };
        state.secrets.write().await.phone_number = cnum;
        modem.identity.phone_number = masked_cnum;
    }

    if native_mode {
        modem.raw_commands.remove("AT+QMAP=\"WWAN\"");
        modem.raw_commands.remove("AT+CGCONTRDP");
    }
    // A slow-tier command that got no reply on this full poll: drop its old
    // reply so nothing presents it as current. With CFUN or the SIM slot
    // missing, the next tick is a full poll again (`have_slow_tier`).
    for k in unanswered_slow {
        modem.raw_commands.remove(k);
    }
    if full && !include_mimo_info {
        // No NR cell: an older layer report describes carriers long gone.
        modem.raw_commands.remove(CMD_MIMO_INFO);
    }
    for (k, v) in raw_map {
        // Never keep raw CGSN/ICCID/CIMI inside raw_commands exposed on regular snapshot
        if k.contains("CGSN") || k.contains("ICCID") || k.contains("CIMI") {
            continue;
        }
        modem.raw_commands.insert(k, v);
    }

    // Readers may proceed; the snapshot is serialised and diffed in place
    // instead of being cloned on every tick.
    let modem = modem.downgrade();
    // Event detectors diff consecutive snapshots here (no extra AT).
    crate::obs::events::on_snapshot(&modem);
    let frame = (state.ws_tx.receiver_count() > 0)
        .then(|| broadcast_rf_frame(&modem))
        .flatten();
    drop(modem);
    state.rf_last_refresh_ms.store(mono_ms(), Ordering::Release);
    if let Some(frame) = frame {
        let _ = state.ws_tx.send(frame);
    }
    crate::dataplane::phy_capacity::notify_phy_capacity_changed();
    if full && FIRST_SNAPSHOT_MS.load(Ordering::Relaxed) == 0 {
        let age = process_age_ms().unwrap_or(0).max(1);
        if FIRST_SNAPSHOT_MS
            .compare_exchange(0, age, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let cmds = state.smd.stats().commands_total.load(Ordering::Relaxed);
            FIRST_SNAPSHOT_AT_COMMANDS.store(cmds, Ordering::Relaxed);
            state.push_daemon_log(format!(
                "first complete modem snapshot {age} ms after process start ({cmds} AT commands)"
            ));
        }
    }
    if trigger_profile_sync {
        crate::profiles::tick_iccid_profile_sync(state).await;
    }
    RfRefreshOutcome { tier: Some(tier), radio_changed }
}

/// Thermal zones are sampled at most this often with a viewer (a WebSocket
/// client or a recent metrics scrape) ...
pub(super) const THERMAL_SAMPLE_PERIOD_MS: u64 = 10_000;
/// ... and this often with none.
pub(super) const THERMAL_SAMPLE_PERIOD_IDLE_MS: u64 = 30_000;

pub(super) static THERMAL_SAMPLE: std::sync::Mutex<(u64, Vec<crate::parsers::TempSensor>)> =
    std::sync::Mutex::new((0, Vec::new()));
pub(super) static THERMAL_REFRESH_INFLIGHT: AtomicBool = AtomicBool::new(false);

/// What a snapshot refresh does about the sysfs thermal zones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThermalPlan {
    /// The last sample is recent enough.
    UseCache,
    /// Use the last sample now and take a new one in the background.
    RefreshBehind,
    /// No sample yet: take one while the AT batch runs.
    SampleAlongside,
}

/// Reading the 35 SDX75 zones takes about 0.2 s (the sensors are queried),
/// so a refresh never waits for them: `sampled_at` is `mono_ms()` of the
/// last sample (0 = none).
pub(crate) fn thermal_plan(sampled_at: u64, now: u64, watched: bool) -> ThermalPlan {
    let period = if watched { THERMAL_SAMPLE_PERIOD_MS } else { THERMAL_SAMPLE_PERIOD_IDLE_MS };
    if sampled_at == 0 {
        ThermalPlan::SampleAlongside
    } else if now.saturating_sub(sampled_at) < period {
        ThermalPlan::UseCache
    } else {
        ThermalPlan::RefreshBehind
    }
}

/// Thermal readings for one refresh: already at hand, or being read.
pub(super) enum ThermalSource {
    Ready(Vec<crate::parsers::TempSensor>),
    Pending {
        zones_present: bool,
        task: tokio::task::JoinHandle<Vec<crate::parsers::TempSensor>>,
    },
}

impl ThermalSource {
    /// Whether sysfs has nothing to offer (decides the `AT+QTEMP` fallback
    /// before the batch is built).
    fn is_empty(&self) -> bool {
        match self {
            ThermalSource::Ready(v) => v.is_empty(),
            ThermalSource::Pending { zones_present, .. } => !zones_present,
        }
    }

    async fn resolve(self) -> Vec<crate::parsers::TempSensor> {
        match self {
            ThermalSource::Ready(v) => v,
            ThermalSource::Pending { task, .. } => task.await.unwrap_or_default(),
        }
    }
}

pub(super) fn store_thermal_sample(fresh: &[crate::parsers::TempSensor]) {
    if let Ok(mut g) = THERMAL_SAMPLE.lock() {
        *g = (mono_ms().max(1), fresh.to_vec());
    }
}

pub(super) async fn sysfs_thermal_source(watched: bool) -> ThermalSource {
    let (sampled_at, cached) = THERMAL_SAMPLE
        .lock()
        .map(|g| (g.0, g.1.clone()))
        .unwrap_or_default();
    // Tests switch sandboxes between calls: always read (alongside the batch).
    let plan = if cfg!(test) { ThermalPlan::SampleAlongside } else { thermal_plan(sampled_at, mono_ms(), watched) };
    match plan {
        ThermalPlan::UseCache => ThermalSource::Ready(cached),
        ThermalPlan::RefreshBehind => {
            if !THERMAL_REFRESH_INFLIGHT.swap(true, Ordering::AcqRel) {
                tokio::task::spawn_blocking(|| {
                    let fresh = read_sysfs_thermals();
                    store_thermal_sample(&fresh);
                    THERMAL_REFRESH_INFLIGHT.store(false, Ordering::Release);
                });
            }
            ThermalSource::Ready(cached)
        }
        ThermalPlan::SampleAlongside => {
            let zones_present = crate::paths::spawn_blocking(crate::parsers::sysfs_thermal_zones_present)
                .await
                .unwrap_or(false);
            let task = crate::paths::spawn_blocking(|| {
                let fresh = read_sysfs_thermals();
                store_thermal_sample(&fresh);
                fresh
            });
            ThermalSource::Pending { zones_present, task }
        }
    }
}

pub(super) fn build_signal_point(vals: &[Option<f64>], ts_ms: u64, label: &str) -> Option<SignalHistoryPoint> {
    let valid: Vec<f64> = vals.iter().copied().flatten().collect();
    if valid.is_empty() {
        return None;
    }
    let avg = (valid.iter().sum::<f64>() / valid.len() as f64 * 10.0).round() / 10.0;
    Some(SignalHistoryPoint {
        ts: ts_ms,
        label: label.to_string(),
        value: avg,
        chains: vals.to_vec(),
    })
}

pub(super) async fn record_signal_history_point(state: &AppState) {
    let mimo = state.modem.read().await.mimo.clone();
    let ts_ms = now_secs() * 1000;
    let hms = format_now_hms();
    let label = hms.split_whitespace().nth(1).unwrap_or("00:00").get(..5).unwrap_or("00:00");

    if let Some(pt) = build_signal_point(&mimo.rsrp, ts_ms, label) {
        let mut g = state.rsrp_hist.write().await;
        if g.len() >= 180 {
            g.pop_front();
        }
        g.push_back(pt);
    }
    if let Some(pt) = build_signal_point(&mimo.rsrq, ts_ms, label) {
        let mut g = state.rsrq_hist.write().await;
        if g.len() >= 180 {
            g.pop_front();
        }
        g.push_back(pt);
    }
    if let Some(pt) = build_signal_point(&mimo.sinr, ts_ms, label) {
        let mut g = state.sinr_hist.write().await;
        if g.len() >= 180 {
            g.pop_front();
        }
        g.push_back(pt);
    }
}


/// During RRC Idle (`NOCONN`) 4x4 MIMO power-save, Qualcomm modems power down
/// RX2/RX3 so `AT+QRSRP` reports `-140 dBm` (`None`) on chains 2 & 3 while
/// chains 0 & 1 remain healthy. Retain the last connected chain 2/3 readings
/// while remaining on the same serving cell so Prometheus `antenna_chain_present`
/// and `antenna_active_chains` do not falsely flap to 2 chains during idle.
pub(crate) fn stabilize_idle_mimo_chains(
    mimo: &mut MimoSignalData,
    prev_mimo: &MimoSignalData,
    serving: Option<&ServingCellInfo>,
    prev_serving: Option<&ServingCellInfo>,
) {
    let is_idle = serving.is_some_and(|s| s.state.eq_ignore_ascii_case("NOCONN"));
    if !is_idle {
        return;
    }
    let same_cell = match (serving, prev_serving) {
        (Some(cur), Some(prev)) => {
            cur.rat == prev.rat
                && cur.band == prev.band
                && cur.pci == prev.pci
                && cur.arfcn == prev.arfcn
        }
        _ => false,
    };
    if !same_cell {
        return;
    }
    let rx0_ok = mimo.rsrp.first().and_then(|v| *v).is_some_and(f64::is_finite);
    let rx1_ok = mimo.rsrp.get(1).and_then(|v| *v).is_some_and(f64::is_finite);
    if !rx0_ok || !rx1_ok {
        return;
    }
    for idx in 2..4 {
        if mimo.rsrp.get(idx).and_then(|v| *v).is_none()
            && let Some(prev_r) = prev_mimo.rsrp.get(idx).and_then(|v| *v).filter(|x| x.is_finite())
        {
            if mimo.rsrp.len() <= idx {
                mimo.rsrp.resize(idx + 1, None);
            }
            mimo.rsrp[idx] = Some(prev_r);
            if mimo.rsrq.get(idx).and_then(|v| *v).is_none()
                && let Some(prev_q) = prev_mimo.rsrq.get(idx).and_then(|v| *v).filter(|x| x.is_finite())
            {
                if mimo.rsrq.len() <= idx {
                    mimo.rsrq.resize(idx + 1, None);
                }
                mimo.rsrq[idx] = Some(prev_q);
            }
            if mimo.sinr.get(idx).and_then(|v| *v).is_none()
                && let Some(prev_s) = prev_mimo.sinr.get(idx).and_then(|v| *v).filter(|x| x.is_finite())
            {
                if mimo.sinr.len() <= idx {
                    mimo.sinr.resize(idx + 1, None);
                }
                mimo.sinr[idx] = Some(prev_s);
            }
        }
    }
}

#[cfg(test)]
mod qrtr_poller_tests {
    use super::*;

    #[test]
    fn qrtr_freshness_requires_available_recent_nas_data() {
        let mut dp = crate::dataplane::DataplaneSnapshot::default();
        assert!(!qrtr_snapshot_is_fresh_at(&dp, 1000));

        dp.qrtr.available = true;
        dp.updated_at = 990;
        // Still false without NAS sys/signal data
        assert!(!qrtr_snapshot_is_fresh_at(&dp, 1000));

        dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot {
            registered: true,
            rat: "NR5G-SA",
            ..Default::default()
        });
        assert!(qrtr_snapshot_is_fresh_at(&dp, 1000));
        assert!(qrtr_snapshot_is_fresh_at(&dp, 1080));
        // Stale past 90s window (990 + 90 = 1080)
        assert!(!qrtr_snapshot_is_fresh_at(&dp, 1081));
    }

    #[test]
    fn strips_qrtr_redundant_at_commands_only() {
        let mut cmds = vec![
            ("AT+CFUN?".into(), Duration::from_secs(3)),
            ("AT+QENG=\"servingcell\"".into(), Duration::from_secs(4)),
            ("AT+QMAP=\"WWAN\"".into(), Duration::from_secs(4)),
            ("AT+CGCONTRDP".into(), Duration::from_secs(4)),
            ("AT+CPIN?".into(), Duration::from_secs(3)),
            ("AT+QUIMSLOT?".into(), Duration::from_secs(3)),
            ("AT+QCAINFO".into(), Duration::from_secs(4)),
        ];
        strip_qrtr_redundant_commands(&mut cmds);
        let kept: Vec<&str> = cmds.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(kept, vec!["AT+QENG=\"servingcell\"", "AT+QCAINFO"]);
    }

    #[test]
    fn gates_proprietary_phy_on_watcher_when_qrtr_fresh() {
        assert!(!should_poll_proprietary_phy(false, true));
        assert!(should_poll_proprietary_phy(true, true));
        assert!(should_poll_proprietary_phy(false, false));
        assert!(should_poll_proprietary_phy(true, false));
    }

    #[test]
    fn overlays_qrtr_snapshot_onto_modem_without_at() {
        let mut modem = crate::state::ModemSnapshot::default();
        let mut dp = crate::dataplane::DataplaneSnapshot::default();
        dp.qrtr.available = true;
        dp.operating_mode = Some("online".into());
        dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot {
            registered: true,
            rat: "NR5G-SA",
            ..Default::default()
        });
        dp.nas_signal = Some(crate::qmi::nas::SignalInfoSnapshot {
            nr5g_rsrp_dbm: Some(-86),
            nr5g_rsrq_db: Some(-10),
            nr5g_snr_db: Some(21.5),
            ..Default::default()
        });

        apply_qrtr_snapshot_to_modem(&mut modem, &dp);
        assert_eq!(modem.answering, Some(true));
        assert_eq!(modem.identity.cfun, 1);
        let sc = modem.serving.expect("serving cell synthesized");
        assert_eq!(sc.rat, "NR5G-SA");
        assert_eq!(sc.rsrp, Some(-86.0));
        assert_eq!(sc.rsrq, Some(-10.0));
        assert_eq!(sc.sinr, Some(21.5));
    }

    #[test]
    fn qrtr_primary_fresh_5s_window_and_full_extended_telemetry_threading() {
        let mut dp = crate::dataplane::DataplaneSnapshot::default();
        dp.qrtr.available = true;
        dp.updated_at = 1000;
        dp.qrtr_radio.updated_at_ms = 50_000;
        dp.operating_mode = Some("online".into());
        dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot {
            registered: true,
            nr5g_ps_attached: true,
            rat: "NR5G-SA",
            ..Default::default()
        });
        dp.nas_signal = Some(crate::qmi::nas::SignalInfoSnapshot {
            nr5g_rsrp_dbm: Some(-84),
            nr5g_rsrq_db: Some(-10),
            nr5g_snr_db: Some(22.5),
            ..Default::default()
        });
        // Canonical libqmi QmiNasActiveBand: 259 -> n41, 262 -> n66; DL BW 16 -> 90 MHz, 9 -> 20 MHz
        dp.nas_bands = vec![
            crate::qmi::nas::RfBandEntry {
                radio_if: crate::qmi::nas::RADIO_IF_NR5G,
                band: 259,
                arfcn: 521310,
                bandwidth_raw: Some(16),
            },
            crate::qmi::nas::RfBandEntry {
                radio_if: crate::qmi::nas::RADIO_IF_NR5G,
                band: 262,
                arfcn: 426530,
                bandwidth_raw: Some(9),
            },
        ];

        assert!(qrtr_radio_is_primary_fresh_at(&dp, 54_999, 1004));
        assert!(!qrtr_radio_is_primary_fresh_at(&dp, 55_001, 1006));

        let ext = crate::qmi::nas::QrtrExtendedRadio {
            updated_at_ms: 50_000,
            device_mfr: Some("Quectel".into()),
            device_model: Some("RM551E-GL".into()),
            device_rev: Some("RM551EGL00AAR02A02M8G".into()),
            dl_bandwidth_mhz: Some(90.0),
            timing_advance: Some(10),
            cell_location: Some(crate::qmi::nas::CellLocationInfo {
                lte: None,
                nr5g: Some(crate::qmi::nas::Nr5gCellLocation {
                    plmn: [0x13, 0x00, 0x62],
                    tac: 0x00B0_FB00,
                    global_cell_id: 0x0001_060F_4137,
                    pci: 589,
                    nr_arfcn: 521310,
                    band: Some(259),
                    ssb_index: Some(4),
                    rsrp_dbm: Some(-84.5),
                    rsrq_db: Some(-10.5),
                    sinr_db: Some(22.5),
                    neighbors: vec![],
                }),
            }),
            tx_rx: Some(crate::qmi::nas::TxRxInfo {
                radio_if: crate::qmi::nas::RADIO_IF_NR5G,
                in_traffic: true,
                tx_power_dbm: Some(17.5),
                rx_chains: [
                    Some(crate::qmi::nas::RxChainInfo {
                        chain: 0,
                        tuned: true,
                        rsrp_dbm: Some(-84.0),
                        rsrq_db: Some(-10.0),
                        sinr_db: Some(22.5),
                        ..Default::default()
                    }),
                    Some(crate::qmi::nas::RxChainInfo {
                        chain: 1,
                        tuned: true,
                        rsrp_dbm: Some(-85.0),
                        rsrq_db: Some(-10.5),
                        sinr_db: Some(21.0),
                        ..Default::default()
                    }),
                    Some(crate::qmi::nas::RxChainInfo {
                        chain: 2,
                        tuned: true,
                        rsrp_dbm: Some(-86.5),
                        rsrq_db: Some(-11.0),
                        sinr_db: Some(19.5),
                        ..Default::default()
                    }),
                    Some(crate::qmi::nas::RxChainInfo {
                        chain: 3,
                        tuned: true,
                        rsrp_dbm: Some(-88.0),
                        rsrq_db: Some(-11.5),
                        sinr_db: Some(18.0),
                        ..Default::default()
                    }),
                ],
            }),
            rx_chains: [
                Some(crate::qmi::nas::RxChainInfo {
                    chain: 0,
                    tuned: true,
                    rsrp_dbm: Some(-84.0),
                    rsrq_db: Some(-10.0),
                    sinr_db: Some(22.5),
                    ..Default::default()
                }),
                Some(crate::qmi::nas::RxChainInfo {
                    chain: 1,
                    tuned: true,
                    rsrp_dbm: Some(-85.0),
                    rsrq_db: Some(-10.5),
                    sinr_db: Some(21.0),
                    ..Default::default()
                }),
                Some(crate::qmi::nas::RxChainInfo {
                    chain: 2,
                    tuned: true,
                    rsrp_dbm: Some(-86.5),
                    rsrq_db: Some(-11.0),
                    sinr_db: Some(19.5),
                    ..Default::default()
                }),
                Some(crate::qmi::nas::RxChainInfo {
                    chain: 3,
                    tuned: true,
                    rsrp_dbm: Some(-88.0),
                    rsrq_db: Some(-11.5),
                    sinr_db: Some(18.0),
                    ..Default::default()
                }),
            ],
            ..Default::default()
        };

        let mut modem = crate::state::ModemSnapshot::default();
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext);
        let sc = modem.serving.expect("serving cell");
        assert_eq!(sc.band, "n41");
        assert_eq!(sc.pci, Some(589));
        assert_eq!(sc.arfcn, Some(521310));
        assert_eq!(sc.dl_bandwidth_mhz, Some(90.0));
        assert_eq!(sc.tx_power, Some(17.5));
        assert_eq!(sc.mcc, "310");
        assert_eq!(sc.mnc, "260");
        assert_eq!(modem.mimo.rsrp, vec![Some(-84.0), Some(-85.0), Some(-86.5), Some(-88.0)]);
        assert_eq!(modem.carriers.len(), 2);
        assert_eq!(modem.carriers[0].band, "n41");
        assert_eq!(modem.carriers[1].band, "n66");
        assert_eq!(modem.time_advance.lte_ta, Some(10));
        assert_eq!(modem.operator, "T-Mobile");
    }

    #[test]
    fn populates_operator_from_qrtr_description_and_mcc_mnc_fallback() {
        let mut dp = crate::dataplane::DataplaneSnapshot::default();
        dp.qrtr.available = true;
        dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot {
            registered: true,
            rat: "NR5G-SA",
            ..Default::default()
        });

        // 1. Direct QMI_NAS serving system description wins.
        let mut ext = crate::qmi::nas::QrtrExtendedRadio {
            operator_name: Some("T-Mobile 5G".into()),
            ..Default::default()
        };
        let mut modem = crate::state::ModemSnapshot::default();
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext);
        assert_eq!(modem.operator, "T-Mobile 5G");

        // 2. Empty description falls back to MCC-MNC lookup from cell location.
        ext.operator_name = None;
        ext.cell_location = Some(crate::qmi::nas::CellLocationInfo {
            lte: None,
            nr5g: Some(crate::qmi::nas::Nr5gCellLocation {
                // PLMN 311-480 (Verizon): [0x13, 0x01, 0x84] -> mcc="311", mnc="480"
                plmn: [0x13, 0x01, 0x84],
                ..Default::default()
            }),
        });
        let mut modem2 = crate::state::ModemSnapshot::default();
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem2, &dp, &ext);
        assert_eq!(modem2.operator, "Verizon");

        // 3. Unknown PLMN formats as "PLMN <mcc>-<mnc>".
        ext.cell_location = Some(crate::qmi::nas::CellLocationInfo {
            lte: None,
            nr5g: Some(crate::qmi::nas::Nr5gCellLocation {
                // PLMN 999-99: [0x99, 0xF9, 0x99] -> mcc="999", mnc="99"
                plmn: [0x99, 0xF9, 0x99],
                ..Default::default()
            }),
        });
        let mut modem3 = crate::state::ModemSnapshot::default();
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem3, &dp, &ext);
        assert_eq!(modem3.operator, "PLMN 999-99");
    }

    #[test]
    fn synthesizes_bearers_in_coexist_mode_from_wds_and_kernel_rmnet() {
        let mut dp = crate::dataplane::DataplaneSnapshot {
            mode: crate::dataplane::DataplaneMode::Coexist,
            nas_sys: Some(crate::qmi::nas::SysInfoSnapshot {
                registered: true,
                rat: "NR5G-SA",
                ..Default::default()
            }),
            links: vec![crate::netlink::NetlinkLink {
                ifindex: 8,
                name: "rmnet_data1".into(),
                up: true,
                lower_up: true,
                mtu: 1420,
                kind: Some("rmnet".into()),
                rmnet_mux_id: Some(2),
                master_index: None,
            }],
            addrs: vec![
                crate::netlink::NetlinkAddr {
                    ifindex: 8,
                    family: libc::AF_INET as u8,
                    address: "192.0.0.2".into(),
                    prefix_len: 32,
                    scope: 0,
                },
                crate::netlink::NetlinkAddr {
                    ifindex: 8,
                    family: libc::AF_INET6 as u8,
                    address: "2607:fb90:1234:5678::1".into(),
                    prefix_len: 64,
                    scope: 0,
                },
            ],
            ..Default::default()
        };
        dp.qrtr.available = true;
        dp.wds_v4.runtime = Some(crate::qmi::wds::WdsRuntimeSettings {
            ipv4_dns1: Some("1.1.1.1".into()),
            ..Default::default()
        });

        let mut modem = crate::state::ModemSnapshot::default();
        let ext = crate::qmi::nas::QrtrExtendedRadio::default();
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext);
        assert_eq!(modem.bearers.len(), 1);
        assert_eq!(modem.bearers[0].iface, "rmnet_data1");
        assert_eq!(modem.bearers[0].status, "CONNECTED");
        assert_eq!(modem.bearers[0].ipv4.as_deref(), Some("192.0.0.2"));
        assert_eq!(modem.bearers[0].ipv6.as_deref(), Some("2607:fb90:1234:5678::1"));
        assert_eq!(modem.bearers[0].ipv6_prefix_length, Some(64));
        assert_eq!(modem.bearers[0].ipv4_dns1.as_deref(), Some("1.1.1.1"));
    }

    #[tokio::test]
    async fn an_indication_agrees_with_polls_and_does_not_count_as_one() {
        let sbx = crate::paths::TestSandbox::new("ind-vs-poll");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        let mut dp = crate::dataplane::DataplaneSnapshot::default();
        dp.qrtr.available = true;
        dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot { registered: true, rat: "NR5G-SA", ..Default::default() });
        dp.qrtr_radio.tx_power_dbm = Some(19.0);
        app.rf_last_refresh_ms.store(1234, Ordering::Release);

        // Live WAN traffic since the last supervisor pass: CONNECT, as a poll says.
        app.traffic.write().await.transit_bps = 1_000_000;
        assert!(extended_radio_with_live_traffic(&app).await.tx_rx.unwrap().in_traffic);
        apply_indication_to_modem(&app, &dp).await;
        {
            let m = app.modem.read().await;
            let s = m.serving.as_ref().unwrap();
            assert_eq!((s.state.as_str(), s.tx_power), ("CONNECT", Some(19.0)));
        }
        assert_eq!(app.rf_last_refresh_ms.load(Ordering::Acquire), 1234, "the next RF poll is still due");
    }

    #[test]
    fn clears_stale_tx_power_when_rrc_idle() {
        let mut dp = crate::dataplane::DataplaneSnapshot::default();
        dp.qrtr.available = true;
        dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot {
            registered: true,
            rat: "NR5G-SA",
            ..Default::default()
        });

        let mut modem = crate::state::ModemSnapshot::default();
        let active_ext = crate::qmi::nas::QrtrExtendedRadio {
            tx_rx: Some(crate::qmi::nas::TxRxInfo {
                radio_if: crate::qmi::nas::RADIO_IF_NR5G,
                in_traffic: true,
                tx_power_dbm: Some(19.0),
                rx_chains: Default::default(),
            }),
            ..Default::default()
        };
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &active_ext);
        assert_eq!(modem.serving.as_ref().unwrap().tx_power, Some(19.0));
        assert_eq!(modem.serving.as_ref().unwrap().state, "CONNECT");

        // Transition to RRC idle (in_traffic == false): stale TX power must be cleared.
        let idle_ext = crate::qmi::nas::QrtrExtendedRadio {
            tx_rx: Some(crate::qmi::nas::TxRxInfo {
                radio_if: crate::qmi::nas::RADIO_IF_NR5G,
                in_traffic: false,
                tx_power_dbm: None,
                rx_chains: Default::default(),
            }),
            ..Default::default()
        };
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &idle_ext);
        assert_eq!(modem.serving.as_ref().unwrap().tx_power, None);
        assert_eq!(modem.serving.as_ref().unwrap().state, "NOCONN");
    }

    #[test]
    fn surfaces_qrtr_neighbors_when_fresh_and_falls_back_when_stale() {
        let mut dp = crate::dataplane::DataplaneSnapshot::default();
        dp.qrtr.available = true;
        dp.updated_at = 1000;
        dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot {
            registered: true,
            rat: "NR5G-SA",
            ..Default::default()
        });
        let ext = crate::qmi::nas::QrtrExtendedRadio {
            updated_at_ms: 50_000,
            cell_location: Some(crate::qmi::nas::CellLocationInfo::default()),
            nr5g_neighbors: vec![crate::qmi::nas::Nr5gNeighborCell {
                pci: 589,
                nr_arfcn: 521310,
                rsrp_dbm: Some(-91.5),
                rsrq_db: Some(-11.0),
                sinr_db: Some(14.5),
            }],
            lte_intra_neighbors: vec![crate::qmi::nas::LteNeighborCell {
                pci: 101,
                earfcn: 66786,
                rsrp_dbm: Some(-95.0),
                rsrq_db: Some(-12.0),
                rssi_dbm: Some(-66.0),
                srxlev: Some(28),
            }],
            lte_inter_neighbors: vec![crate::qmi::nas::LteNeighborCell {
                pci: 202,
                earfcn: 5230,
                rsrp_dbm: Some(-102.0),
                rsrq_db: Some(-13.5),
                rssi_dbm: None,
                srxlev: Some(15),
            }],
            ..Default::default()
        };

        let fresh = crate::qmi::nas::fresh_qrtr_neighbors(&dp, &ext, 1010, 60_000).expect("fresh neighbors");
        assert_eq!(fresh.len(), 3);
        assert_eq!(fresh[0].rat, "NR5G");
        assert_eq!(fresh[0].pci, Some(589));
        assert_eq!(fresh[1].rat, "LTE");
        assert_eq!(fresh[1].r#type, "intra");
        assert_eq!(fresh[2].r#type, "inter");

        // Stale extended radio falls back to None (AT fallback).
        assert!(crate::qmi::nas::fresh_qrtr_neighbors(&dp, &ext, 1010, 90_000).is_none());
        // Stale dataplane snapshot falls back to None.
        assert!(crate::qmi::nas::fresh_qrtr_neighbors(&dp, &ext, 1050, 60_000).is_none());
    }

    #[test]
    fn preserves_4cc_ca_envelope_across_single_band_qrtr_refresh_and_clears_on_pcc_change() {
        let qcainfo_4cc = concat!(
            "+QCAINFO: \"PCC\",501390,12,\"NR5G BAND 41\",589\r\n",
            "+QCAINFO: \"SCC\",426530,0,\"NR5G BAND 66\",2,654,1,0,346500\r\n",
            "+QCAINFO: \"SCC\",393410,0,\"NR5G BAND 25\",2,654,0,-,-\r\n",
            "+QCAINFO: \"SCC\",521310,11,\"NR5G BAND 41\",2,589,0,-,-\r\n",
        );
        let mut modem = crate::state::ModemSnapshot::default();
        modem.identity.cfun = 1;
        modem.carriers = parse_carrier_aggregation(qcainfo_4cc);
        assert_eq!(modem.carriers.len(), 4);

        let mut dp = crate::dataplane::DataplaneSnapshot::default();
        dp.qrtr.available = true;
        dp.operating_mode = Some("online".into());
        dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot {
            registered: true,
            nr5g_ps_attached: true,
            rat: "NR5G-SA",
            ..Default::default()
        });
        // Single-entry QMI RF band info on the same serving PCC (n41 @ 501390, 100 MHz).
        dp.nas_bands = vec![crate::qmi::nas::RfBandEntry {
            radio_if: crate::qmi::nas::RADIO_IF_NR5G,
            band: 259,
            arfcn: 501390,
            bandwidth_raw: Some(17),
        }];

        // 1. RRC_IDLE refresh on same serving PCC must NOT clobber 4CC; SCCs become standby (1).
        let mut ext = crate::qmi::nas::QrtrExtendedRadio {
            rrc_state: Some(crate::qmi::nas::RrcStateSnapshot {
                lte: None,
                nr5g: Some(crate::qmi::nas::NasRrcState::Idle),
            }),
            cell_location: Some(crate::qmi::nas::CellLocationInfo {
                lte: None,
                nr5g: Some(crate::qmi::nas::Nr5gCellLocation {
                    pci: 589,
                    nr_arfcn: 501390,
                    band: Some(259),
                    ..Default::default()
                }),
            }),
            ..Default::default()
        };
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext);
        assert_eq!(modem.carriers.len(), 4, "1-entry dp.nas_bands must not clobber 4CC");
        assert_eq!(modem.carriers[1].pcell_state, Some(1));
        assert_eq!(modem.carriers[2].pcell_state, Some(1));
        assert_eq!(modem.carriers[3].pcell_state, Some(1));
        assert!(modem.carriers[1].ul_configured);
        assert_eq!(modem.carriers[1].ul_arfcn, Some(346500));

        // 2. Returning to RRC_CONNECTED on the same serving PCC marks SCCs activated (2).
        ext.rrc_state = Some(crate::qmi::nas::RrcStateSnapshot {
            lte: None,
            nr5g: Some(crate::qmi::nas::NasRrcState::Connected),
        });
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext);
        assert_eq!(modem.carriers.len(), 4);
        assert_eq!(modem.carriers[1].pcell_state, Some(2));
        assert_eq!(modem.carriers[2].pcell_state, Some(2));
        assert_eq!(modem.carriers[3].pcell_state, Some(2));

        // 3. Changing serving PCC PCI on the same ARFCN clears stale SCCs immediately.
        ext.cell_location.as_mut().unwrap().nr5g.as_mut().unwrap().pci = 777;
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext);
        assert_eq!(modem.carriers.len(), 1, "PCI handover must clear stale cached SCCs");
        assert!(modem.verified_ca.is_none());

        // 4. Re-seed 4CC and verify ARFCN handover also clears stale cached SCCs immediately.
        modem.carriers = parse_carrier_aggregation(qcainfo_4cc);
        ext.cell_location.as_mut().unwrap().nr5g.as_mut().unwrap().pci = 589;
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext);
        assert_eq!(modem.carriers.len(), 4);

        dp.nas_bands[0].arfcn = 521310;
        ext.cell_location.as_mut().unwrap().nr5g.as_mut().unwrap().nr_arfcn = 521310;
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext);
        assert_eq!(modem.carriers.len(), 1, "ARFCN handover must clear stale cached SCCs");
        assert_eq!(modem.carriers[0].arfcn, 521310);
        assert!(modem.verified_ca.is_none());
    }

    #[test]
    fn event_driven_ca_query_fires_zero_at_in_idle_standby_and_unregistered() {
        // Unregistered / no SIM: never fires.
        assert!(!should_run_event_driven_ca_query(false, false, false, false, 0, 50_000));

        // Unwatched and idle: asked once while unknown, then rarely, never once known.
        assert!(should_learn_carriers(true, false, 0, 1_000));
        assert!(!should_learn_carriers(true, false, 1_000, 600_999));
        assert!(should_learn_carriers(true, false, 1_000, 601_000));
        assert!(!should_learn_carriers(true, true, 0, 9_000_000));
        assert!(!should_learn_carriers(false, false, 0, 9_000_000));
        assert!(!should_run_event_driven_ca_query(false, true, false, true, 0, 50_000));

        // Registered but IDLE_CAMPED (in_traffic == false) and no speedtest: 0 AT commands.
        assert!(!should_run_event_driven_ca_query(true, false, false, false, 0, 50_000));
        assert!(!should_run_event_driven_ca_query(true, false, true, false, 0, 50_000));

        // Rising edge IDLE -> CONNECTED triggers immediately.
        assert!(should_run_event_driven_ca_query(true, true, false, false, 0, 50_000));

        // Steady-state CONNECTED throttles to at most once every 10s.
        assert!(!should_run_event_driven_ca_query(true, true, true, false, 50_000, 59_999));
        assert!(should_run_event_driven_ca_query(true, true, true, false, 50_000, 60_000));

        // Active speedtest allows periodic CA refresh (10s throttle).
        assert!(!should_run_event_driven_ca_query(true, false, false, true, 50_000, 55_000));
        assert!(should_run_event_driven_ca_query(true, false, false, true, 50_000, 60_000));
    }

    #[test]
    fn tx_rx_in_traffic_takes_precedence_over_0x00d2_rrc_state() {
        use crate::qmi::nas::{NasRrcState, QrtrExtendedRadio, RrcStateSnapshot, TxRxInfo};

        // 0x005A in_traffic=true MUST stay CONNECTED even when 0x00D2 reports Idle.
        assert!(resolve_qrtr_rrc_connected(
            Some(true),
            Some(NasRrcState::Idle),
            false
        ));
        // 0x005A in_traffic=false MUST stay IDLE even when 0x00D2 reports Connected.
        assert!(!resolve_qrtr_rrc_connected(
            Some(false),
            Some(NasRrcState::Connected),
            true
        ));
        // When 0x005A is absent, valid 0x00D2 or serving_state_connected applies cleanly.
        assert!(resolve_qrtr_rrc_connected(
            None,
            Some(NasRrcState::Connected),
            false
        ));
        assert!(resolve_qrtr_rrc_connected(None, None, true));

        // End-to-end overlay check: 0x005A in_traffic=true overrides 0x00D2 Idle on ModemSnapshot.
        let mut dp = crate::dataplane::DataplaneSnapshot::default();
        dp.qrtr.available = true;
        dp.operating_mode = Some("online".into());
        dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot {
            registered: true,
            nr5g_ps_attached: true,
            rat: "NR5G-SA",
            ..Default::default()
        });
        dp.nas_rrc_state = Some(RrcStateSnapshot {
            lte: None,
            nr5g: Some(NasRrcState::Idle),
        });

        let mut modem = crate::state::ModemSnapshot::default();
        modem.identity.cfun = 1;
        let ext_active = QrtrExtendedRadio {
            tx_rx: Some(TxRxInfo {
                radio_if: crate::qmi::nas::RADIO_IF_NR5G,
                in_traffic: true,
                tx_power_dbm: Some(18.0),
                rx_chains: Default::default(),
            }),
            rrc_state: Some(RrcStateSnapshot {
                lte: None,
                nr5g: Some(NasRrcState::Idle),
            }),
            ..Default::default()
        };
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext_active);
        assert_eq!(modem.serving.as_ref().unwrap().state, "CONNECT");
        assert_eq!(modem.serving.as_ref().unwrap().tx_power, Some(18.0));

        // Conversely, 0x005A in_traffic=false overrides bogus 0x00D2 Connected.
        let ext_idle = QrtrExtendedRadio {
            tx_rx: Some(TxRxInfo {
                radio_if: crate::qmi::nas::RADIO_IF_NR5G,
                in_traffic: false,
                tx_power_dbm: None,
                rx_chains: Default::default(),
            }),
            rrc_state: Some(RrcStateSnapshot {
                lte: None,
                nr5g: Some(NasRrcState::Connected),
            }),
            ..Default::default()
        };
        apply_qrtr_snapshot_to_modem_with_ext(&mut modem, &dp, &ext_idle);
        assert_eq!(modem.serving.as_ref().unwrap().state, "NOCONN");
        assert_eq!(modem.serving.as_ref().unwrap().tx_power, None);
    }

    #[test]
    fn rising_edge_rrc_connected_is_preserved_across_short_cooldown() {
        // IDLE -> CONNECTED while 500 ms inside 1,000 ms cooldown with only 1 carrier:
        // query is deferred AND last_rrc_connected stays false so the rising edge is not swallowed!
        let (run1, next1) =
            evaluate_event_driven_ca_step(true, true, false, 1, false, 50_000, 50_500);
        assert!(!run1);
        assert!(!next1, "cooldown must not swallow rising-edge IDLE -> CONNECTED");

        // 600 ms later (1,100 ms since last query): rising edge fires immediately and advances latch.
        let (run2, next2) =
            evaluate_event_driven_ca_step(true, true, next1, 1, false, 50_000, 51_100);
        assert!(run2, "rising-edge CA query must fire once 1s cooldown expires");
        assert!(next2);

        // Once multi-CC is already populated (carriers_len > 1), latch advances even inside cooldown.
        let (run3, next3) =
            evaluate_event_driven_ca_step(true, true, false, 4, false, 50_000, 50_500);
        assert!(!run3);
        assert!(next3);

        // Returning to IDLE resets latch to false.
        let (run4, next4) =
            evaluate_event_driven_ca_step(true, false, true, 4, false, 50_000, 52_000);
        assert!(!run4);
        assert!(!next4);
    }
}

