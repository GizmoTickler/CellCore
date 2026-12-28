use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    os::fd::AsRawFd,
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant},
};

use crate::{
    parsers::{clean_at_lines, parse_scalar_at_value},
    smd::Priority,
    state::{AppState, CellLockBypassReason, format_now_hms},
    proc_exec::run_cmd,
};

use super::*;

/// Longest the ping / LinkWatch task sleeps with nothing due: a settings
/// change (ping switched on, new interval) takes effect within this.
pub(super) const LINKWATCH_IDLE_SLEEP: Duration = Duration::from_secs(5);
/// The same with a viewer attached, who expects a toggle to act at once.
pub(super) const LINKWATCH_WATCHED_SLEEP: Duration = Duration::from_secs(1);

/// How long the ping / LinkWatch task sleeps: until the next ping or probe
/// is due, at least the old 1 s tick's worth of patience for a due item
/// that was skipped (SIM settle), at most the idle cap. It used to wake
/// every second whatever the ping interval was.
pub(crate) fn linkwatch_sleep(
    ping_due_in: Option<Duration>,
    probe_due_in: Option<Duration>,
    watched: bool,
) -> Duration {
    let cap = if watched { LINKWATCH_WATCHED_SLEEP } else { LINKWATCH_IDLE_SLEEP };
    let next = [ping_due_in, probe_due_in].into_iter().flatten().min().unwrap_or(cap);
    if next.is_zero() {
        // Due but not taken this pass: look again after the old tick.
        return Duration::from_secs(1).min(cap);
    }
    next.clamp(Duration::from_millis(50), cap)
}


/// Issue `AT+CFUN=1` and verify `resp.ok`, retrying up to 3 times with 2s backoff so a
/// transient SMD glitch or slow baseband transition never strands the modem in `CFUN=0`.
pub(crate) async fn ensure_cfun_one_with_retries(state: &AppState, timeout: Duration) -> bool {
    for attempt in 1..=3u8 {
        match state.smd.exec("AT+CFUN=1", Priority::Emergency, timeout).await {
            Ok(r) if r.ok => return true,
            Ok(r) => {
                state.push_daemon_log(format!(
                    "AT+CFUN=1 rejected on attempt {attempt}/3: {}",
                    r.body.trim()
                ));
            }
            Err(e) => {
                state.push_daemon_log(format!(
                    "AT+CFUN=1 failed/timed out on attempt {attempt}/3: {e}"
                ));
            }
        }
        if attempt < 3 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    crate::obs::emit(
        crate::obs::EventKind::ModemSsr,
        crate::obs::Severity::Critical,
        "The radio did not turn on after three tries; the gateway may need a restart",
        serde_json::json!({ "command": "AT+CFUN=1" }),
    );
    push_alert(
        state,
        "modem_cfun",
        "AT+CFUN=1 failed after 3 attempts; modem may require hardware reset",
    )
    .await;
    false
}

pub fn parse_qsimstat_inserted(body: &str) -> Option<bool> {
    for line in clean_at_lines(body) {
        let Some(rest) = line.strip_prefix("+QSIMSTAT:") else {
            continue;
        };
        let mut parts = rest.split(',').map(str::trim);
        let _enable = parts.next()?;
        let status = parts.next()?.parse::<u8>().ok()?;
        return match status {
            1 => Some(true),
            0 => Some(false),
            _ => None,
        };
    }
    None
}

/// Pure SIM slot presence policy:
/// - When QMI UIM reports `card_state`, it is authoritative for both active and inactive slots.
/// - Without QMI UIM, `AT+QSIMSTAT?` is only valid for the currently active slot; inactive slots
///   fail closed so recovery never switches into an unverified empty tray.
pub fn decide_sim_slot_presence(
    target_slot: u8,
    active_slot: Option<u8>,
    uim_card_state: Option<&str>,
    qsimstat_inserted: Option<bool>,
) -> bool {
    if !(1..=2).contains(&target_slot) {
        return false;
    }
    if let Some(st) = uim_card_state {
        return st.eq_ignore_ascii_case("present");
    }
    if active_slot == Some(target_slot) {
        return qsimstat_inserted.unwrap_or(false);
    }
    false
}

/// Check whether `target_slot` (`1` or `2`) actually has a SIM card inserted via QMI UIM
/// (`0x0B`), waiting briefly for QRTR UIM service discovery instead of checking `snapshot()` at 0ms.
/// For an inactive slot where QRTR UIM is unavailable, fail closed (never misuse `AT+QSIMSTAT?`,
/// which only reports the active slot).
pub(crate) async fn is_sim_slot_present(state: &AppState, target_slot: u8) -> bool {
    if !(1..=2).contains(&target_slot) {
        return false;
    }
    #[cfg(not(test))]
    {
        if let Ok(bus) = crate::qmi::qrtr::shared_bus() {
            let (ind_tx, _ind_rx) = mpsc::channel(4);
            let uim_state = if let Ok(ep) = bus
                .open_service(crate::qmi::SVC_UIM, "UIM_CHK", ind_tx, Duration::from_secs(2))
                .await
                && let Ok(cs) = crate::qmi::uim::get_card_status(ep.as_ref()).await
            {
                cs.slots
                    .into_iter()
                    .find(|s| s.slot == target_slot)
                    .map(|s| s.card_state)
            } else {
                None
            };
            // On a QRTR-capable modem, QMI UIM is authoritative; never fall back to AT+QSIMSTAT?
            // for an unconfirmed slot.
            return decide_sim_slot_presence(target_slot, None, uim_state, None);
        }

        // Non-QRTR host fallback: AT+QSIMSTAT? only describes the currently active slot, so
        // fail closed for inactive slots.
        let active_slot = state
            .smd
            .exec("AT+QUIMSLOT?", Priority::Emergency, Duration::from_secs(3))
            .await
            .ok()
            .and_then(|r| {
                r.ok.then(|| {
                    parse_scalar_at_value(&r.body, "+QUIMSLOT:")
                        .trim()
                        .parse::<u8>()
                        .ok()
                })
                .flatten()
            });
        if active_slot != Some(target_slot) {
            return false;
        }
        let inserted = state
            .smd
            .exec("AT+QSIMSTAT?", Priority::Emergency, Duration::from_secs(3))
            .await
            .ok()
            .filter(|r| r.ok)
            .and_then(|r| parse_qsimstat_inserted(&r.body));
        decide_sim_slot_presence(target_slot, active_slot, None, inserted)
    }
    #[cfg(test)]
    {
        // Unit tests run against FakeModem / mock SMD without host QRTR UIM.
        match state
            .smd
            .exec("AT+QSIMSTAT?", Priority::Emergency, Duration::from_secs(3))
            .await
        {
            Ok(r) if !r.ok => false,
            Ok(r) => parse_qsimstat_inserted(&r.body).unwrap_or(true),
            Err(_) => false,
        }
    }
}

pub(super) async fn try_verified_sim_switch(state: &AppState, target_slot: u8, reason: &str) -> bool {
    switch_if_current(state, target_slot, reason, || true).await
}

pub(super) async fn switch_if_current(
    state: &AppState,
    target_slot: u8,
    reason: &str,
    current: impl Fn() -> bool,
) -> bool {
    if !current() {
        return false;
    }
    if !is_sim_slot_present(state, target_slot).await {
        state.push_daemon_log(format!(
            "{reason}: skipped switch to SIM slot {target_slot} (no SIM detected)"
        ));
        return false;
    }
    // Presence discovery itself awaits UIM. Do not use the pre-wait
    // failback policy or slot snapshot to authorize the subsequent write.
    if !current() {
        return false;
    }
    match state
        .smd
        .exec(
            format!("AT+QUIMSLOT={target_slot}"),
            Priority::Emergency,
            Duration::from_secs(8),
        )
        .await
    {
        Ok(r) if r.ok => {
            crate::handlers::post_sim_slot(state).await;
            state.push_daemon_log(format!("{reason}: switched to SIM slot {target_slot}"));
            true
        }
        _ => false,
    }
}

/// A preferred SIM that is there but has no service: going back to it only costs another outage.
/// Each return that did not last doubles the wait for the next one.
#[derive(Debug, Default)]
pub(super) struct Failback {
    away_since: Option<Instant>,
    returned_at: Option<Instant>,
    short_lived: u32,
}

impl Failback {
    /// A return counts as good once it held this long.
    const HELD: Duration = Duration::from_secs(3600);
    const MAX_WAIT: Duration = Duration::from_secs(24 * 3600);

    /// Not on the preferred SIM: how long it has to stay that way.
    fn wait(&mut self, mins: u64, now: Instant) -> Duration {
        if self.away_since.is_none() {
            let held = self.returned_at.is_none_or(|t| now.saturating_duration_since(t) >= Self::HELD);
            self.short_lived = if held { 0 } else { self.short_lived + 1 };
        }
        let base = Duration::from_secs(mins.max(1) * 60);
        base.saturating_mul(2u32.saturating_pow(self.short_lived)).min(Self::MAX_WAIT.max(base))
    }
}

// Optional failback only. Never wait behind a settings or telemetry writer
// while holding the radio lock. A busy or inconsistent view means defer.
fn failback_current(state: &AppState, from: i32, target: u8, minutes: u64) -> bool {
    let Ok(settings) = state.settings.try_read() else {
        return false;
    };
    if !settings.quecwatch_enabled
        || !settings.quecwatch_auto_sim_failover
        || settings.preferred_sim_slot != target
        || settings.sim_failback_mins != minutes
    {
        return false;
    }
    drop(settings);
    state.modem.try_read().is_ok_and(|m| m.identity.sim_slot == from)
        && state.last_sim_slot.load(Ordering::Acquire) == from
        && !crate::revert::is_pending(state)
        && !crate::obs::failover::is_active()
}

pub(super) async fn tick_preferred_sim_failback(
    state: &AppState,
    preferred_sim_slot: u8,
    sim_failback_mins: u64,
    fb: &mut Failback,
    now: Instant,
) {
    if !(1..=2).contains(&preferred_sim_slot) || crate::obs::failover::is_active() {
        fb.away_since = None;
        return;
    }
    let cur_slot = state.modem.read().await.identity.sim_slot;
    if !(1..=2).contains(&cur_slot) || cur_slot == i32::from(preferred_sim_slot) {
        fb.away_since = None;
        return;
    }
    let wait = fb.wait(sim_failback_mins, now);
    let since = *fb.away_since.get_or_insert(now);
    if now.saturating_duration_since(since) < wait {
        return;
    }
    fb.away_since = Some(now);
    let generations = || crate::dataplane::assurance_paths().1.map(|(_, generation)| generation);
    let before = generations();
    let switched = state.sim_switched_at_ms.load(Ordering::Acquire);
    let Some(_guard) = crate::radio::lock_bounded(state, Duration::from_secs(8)).await else {
        return;
    };
    let current = || {
        generations() == before
            && state.sim_switched_at_ms.load(Ordering::Acquire) == switched
            && failback_current(state, cur_slot, preferred_sim_slot, sim_failback_mins)
    };
    if switch_if_current(state, preferred_sim_slot, "Preferred SIM failback", current).await {
        crate::handlers::forget_radio_mode(state);
        fb.away_since = None;
        fb.returned_at = Some(now);
    }
}

pub(super) async fn run_stage2_cfun_cycle(state: &AppState) {
    let guard = crate::radio::lock_bounded(state, Duration::from_secs(8)).await;
    if guard.is_none() {
        state.push_daemon_log("LinkWatch: radio_lock busy for 8s; continuing CFUN recovery");
    }
    let _ = state
        .smd
        .exec("AT+CFUN=0", Priority::Emergency, Duration::from_secs(10))
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let _ = ensure_cfun_one_with_retries(state, Duration::from_secs(12)).await;
    crate::handlers::forget_radio_mode(state);
    drop(guard);
    if crate::dataplane::is_native_mode()
        && crate::dataplane::trigger_native_reconnect_if_active().await
    {
        state.push_daemon_log(
            "LinkWatch Stage 2: triggered immediate native WDS bearer reconnect after CFUN cycle",
        );
    } else {
        tokio::time::sleep(Duration::from_secs(4)).await;
        let _ = run_cmd("ubus", &["call", "network.interface.wan", "up"], Duration::from_secs(3)).await;
        let _ = run_cmd("ubus", &["call", "network.interface.wan_v6", "up"], Duration::from_secs(3)).await;
    }
}

/// Strictly parse `+QUIMSLOT: <1|2>`. Returns `None` on empty, error, or
/// out-of-range replies so transient AT failures never fabricate slot `1`.
pub fn parse_quimslot_reply(body: &str) -> Option<i32> {
    parse_scalar_at_value(body, "+QUIMSLOT:")
        .trim()
        .parse::<i32>()
        .ok()
        .filter(|s| (1..=2).contains(s))
}

pub(super) async fn run_stage4_dual_sim_failover(state: &AppState) -> bool {
    let guard = crate::radio::lock_bounded(state, Duration::from_secs(8)).await;
    if guard.is_none() {
        state.push_daemon_log("LinkWatch: radio_lock busy for 8s; continuing SIM failover");
    }
    let switched = if let Ok(cur_slot_res) = state
        .smd
        .exec("AT+QUIMSLOT?", Priority::Emergency, Duration::from_secs(4))
        .await
        && cur_slot_res.ok
        && let Some(cur) = parse_quimslot_reply(&cur_slot_res.body)
    {
        let next_slot: u8 = if cur == 1 { 2 } else { 1 };
        try_verified_sim_switch(state, next_slot, "LinkWatch Dual-SIM failover").await
    } else {
        false
    };
    crate::handlers::forget_radio_mode(state);
    drop(guard);
    if switched
        && crate::dataplane::is_native_mode()
        && crate::dataplane::trigger_native_reconnect_if_active().await
    {
        state.push_daemon_log(
            "LinkWatch Stage 4: triggered immediate native WDS bearer reconnect after SIM switch",
        );
    }
    switched
}

/// 5-stage LinkWatch recovery escalation ladder.
/// Returns `false` when recovery was deferred because the modem is carrying failover traffic.
pub(crate) async fn trigger_quecwatch_recovery(
    state: &AppState,
    cfg: &crate::state::DaemonSettings,
    attempt: u32,
) -> bool {
    if !cfg.quecwatch_connection_refresh && !cfg.quecwatch_auto_sim_failover {
        return true;
    }
    if crate::obs::failover::is_active() {
        state.push_daemon_log("LinkWatch recovery deferred: modem is carrying failover traffic");
        crate::obs::events::work_deferred("LinkWatch recovery (CFUN cycle / SIM switch)", "carrying failover traffic");
        return false;
    }
    let _rec_guard = RecoveryGuard::acquire(&state.recovery_in_progress);
    crate::obs::events::quecwatch_recovery(
        attempt,
        cfg.quecwatch_max_retries,
        cfg.quecwatch_connection_refresh,
        cfg.quecwatch_auto_sim_failover,
    );
    state.push_daemon_log(format!("LinkWatch initiating recovery cycle (attempt {attempt})"));
    state.broadcast_with(|| serde_json::json!({
        "channel": "quecwatch",
        "message": format!("LinkWatch initiating cellular recovery (stage {attempt})"),
        "timestamp": format_now_hms(),
    }));

    let nr_arfcn = crate::radio_tuning::cached_nr_arfcn_lock(state).await;
    let has_cell_lock = crate::radio_tuning::has_cell_locks(cfg, &nr_arfcn);

    if !cfg.quecwatch_connection_refresh && cfg.quecwatch_auto_sim_failover {
        let _ = run_stage4_dual_sim_failover(state).await;
    } else if cfg.quecwatch_connection_refresh {
        match attempt {
            0 | 1 => {
                // Stage 1: Soft bearer reconnect (Native WDS reconnect in Native mode, ubus wan up in Coexist).
                if crate::dataplane::is_native_mode() {
                    let _ = crate::dataplane::trigger_native_reconnect_if_active().await;
                    state.push_daemon_log("LinkWatch Stage 1: triggered native WDS bearer reconnect");
                } else if run_cmd(
                    "ubus",
                    &["call", "network.interface.wan", "up"],
                    Duration::from_secs(3),
                )
                .await
                .is_ok()
                {
                    let _ = run_cmd(
                        "ubus",
                        &["call", "network.interface.wan_v6", "up"],
                        Duration::from_secs(3),
                    )
                    .await;
                    state.push_daemon_log("LinkWatch Stage 1: triggered ubus wan reconnect");
                } else {
                    // Standalone Linux without ubus: escalate immediately to Stage 2 CFUN cycle.
                    run_stage2_cfun_cycle(state).await;
                }
            }
            2 => {
                // Stage 2: Verified AT+CFUN=0 -> AT+CFUN=1 cycle.
                run_stage2_cfun_cycle(state).await;
            }
            3 => {
                // Stage 3: Temporary cell-lock bypass if any lock is active, else escalate.
                if has_cell_lock && !state.cell_lock_bypassed.load(Ordering::Acquire) {
                    if bypass_cell_lock_temporarily(
                        state,
                        "LinkWatch Stage 3 temporarily bypassed cell lock to restore reachability",
                        CellLockBypassReason::LinkWatch,
                    )
                    .await
                        && crate::dataplane::is_native_mode()
                        && crate::dataplane::trigger_native_reconnect_if_active().await
                    {
                        state.push_daemon_log(
                            "LinkWatch Stage 3: triggered immediate native WDS bearer reconnect after cell-lock bypass",
                        );
                    }
                } else if cfg.quecwatch_auto_sim_failover {
                    if !run_stage4_dual_sim_failover(state).await {
                        run_stage2_cfun_cycle(state).await;
                    }
                } else {
                    run_stage2_cfun_cycle(state).await;
                }
            }
            _ => {
                // Stage 4+: Verified Dual-SIM failover (with fallback to verified CFUN=0/1).
                if cfg.quecwatch_auto_sim_failover {
                    if !run_stage4_dual_sim_failover(state).await {
                        run_stage2_cfun_cycle(state).await;
                    }
                } else {
                    run_stage2_cfun_cycle(state).await;
                }
            }
        }
    }

    push_alert(state, "quecwatch", "LinkWatch ran automatic link recovery").await;
    true
}


pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) const WAN_IFACE_CACHE_TTL_MS: u64 = 5_000;
pub(super) static CACHED_WAN_IFACE: std::sync::Mutex<Option<(u64, Option<String>)>> =
    std::sync::Mutex::new(None);
pub(super) static ICMP_IDENT_SEQ: AtomicU16 = AtomicU16::new(1);

pub(super) fn detect_cached_cellular_wan_iface() -> Option<String> {
    if let Some(dev) = crate::vpn::bypass_iface() {
        return Some(dev);
    }
    let now = mono_ms();
    if let Ok(g) = CACHED_WAN_IFACE.lock()
        && let Some((ts, ref cached)) = *g
        && now.saturating_sub(ts) < WAN_IFACE_CACHE_TTL_MS
    {
        return cached.clone();
    }
    let fresh = crate::netlink::detect_active_rmnet_wan_live();
    if let Ok(mut g) = CACHED_WAN_IFACE.lock() {
        *g = Some((now, fresh.clone()));
    }
    fresh
}

pub(super) fn invalidate_cached_wan_iface() {
    if let Ok(mut g) = CACHED_WAN_IFACE.lock() {
        *g = None;
    }
}

/// Fail-closed `SO_BINDTODEVICE`: for non-loopback targets, if no active cellular WAN
/// interface is present or `setsockopt(SO_BINDTODEVICE)` fails, return `Err` instead of
/// sending on an unbound socket (which could route out LAN and report false healthy).
pub fn bind_socket_to_cellular_wan_with<F>(
    sock: libc::c_int,
    is_loopback: bool,
    detect_iface: F,
) -> Result<Option<String>, String>
where
    F: FnOnce() -> Option<String>,
{
    if is_loopback {
        return Ok(None);
    }
    let Some(iface) = detect_iface().filter(|s| !s.is_empty()) else {
        return Err("No active cellular WAN interface for SO_BINDTODEVICE (fail-closed)".into());
    };
    let c_if = std::ffi::CString::new(iface.as_str())
        .map_err(|_| format!("Invalid cellular WAN interface name: {iface}"))?;
    let rc = unsafe {
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr() as *const libc::c_void,
            c_if.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "SO_BINDTODEVICE({iface}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(Some(iface))
}

pub(super) fn bind_socket_to_cellular_wan(
    sock: libc::c_int,
    is_loopback: bool,
) -> Result<Option<String>, String> {
    bind_socket_to_cellular_wan_with(sock, is_loopback, detect_cached_cellular_wan_iface)
}

/// Build the ordered LinkWatch probe target list (primary + secondary fallback),
/// automatically picking IPv6 targets when the active bearer is IPv6-only.
pub fn linkwatch_probe_targets(primary: &str, ipv6_only: bool) -> Vec<String> {
    let p = primary.trim();
    let mut out = Vec::with_capacity(3);
    if ipv6_only {
        if !p.is_empty() && p.parse::<Ipv4Addr>().is_err() {
            out.push(p.to_string());
        }
        for fb in ["2606:4700:4700::1111", "2001:4860:4860::8888"] {
            if !out.iter().any(|x| x.eq_ignore_ascii_case(fb)) {
                out.push(fb.to_string());
            }
            if out.len() >= 2 {
                break;
            }
        }
    } else {
        let primary_eff = if p.is_empty() { "8.8.8.8" } else { p };
        out.push(primary_eff.to_string());
        let secondary = if primary_eff.parse::<Ipv6Addr>().is_ok() {
            if primary_eff.eq_ignore_ascii_case("2606:4700:4700::1111") {
                "2001:4860:4860::8888"
            } else {
                "2606:4700:4700::1111"
            }
        } else if primary_eff == "1.1.1.1" {
            "8.8.8.8"
        } else {
            "1.1.1.1"
        };
        out.push(secondary.to_string());
    }
    out
}

/// What the gateway itself can send pings over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnLink {
    Any,
    Ipv6Only,
    /// Passthrough on an IPv4-only link: the address belongs to the device behind the gateway.
    Nothing,
}

pub fn own_link(has_v4: bool, has_v6: bool, passthrough: bool) -> OwnLink {
    match (has_v4 && !passthrough, has_v6) {
        (false, true) => OwnLink::Ipv6Only,
        (false, false) if passthrough && has_v4 => OwnLink::Nothing,
        _ => OwnLink::Any,
    }
}

pub(crate) async fn current_own_link(state: &AppState) -> OwnLink {
    let m = state.modem.read().await;
    let has_v4 = m.bearers.iter().any(|b| {
        b.ipv4
            .as_deref()
            .is_some_and(|ip| !ip.is_empty() && ip != "0.0.0.0")
    });
    let has_v6 = m.bearers.iter().any(|b| {
        b.ipv6
            .as_deref()
            .is_some_and(|ip| !ip.is_empty() && ip != "::")
    });
    drop(m);
    own_link(has_v4, has_v6, crate::dataplane::passthrough())
}

pub(super) struct CachedRawIcmpSock {
    fd: libc::c_int,
    iface: Option<String>,
    mark: Option<u32>,
    is_loopback: bool,
}

impl Drop for CachedRawIcmpSock {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

pub(super) static RAW_ICMP_V4_CACHE: std::sync::Mutex<Option<CachedRawIcmpSock>> =
    std::sync::Mutex::new(None);
pub(super) static RAW_ICMP_V6_CACHE: std::sync::Mutex<Option<CachedRawIcmpSock>> =
    std::sync::Mutex::new(None);

pub(super) fn drain_stale_icmp_packets(fd: libc::c_int) {
    let mut discard = [0u8; 256];
    for _ in 0..32 {
        let n = unsafe {
            libc::recv(
                fd,
                discard.as_mut_ptr() as *mut libc::c_void,
                discard.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            break;
        }
    }
}

pub(super) fn next_icmp_ident() -> u16 {
    let tick = ICMP_IDENT_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid_lo = (std::process::id() & 0xFFFF) as u16;
    (pid_lo.wrapping_add(tick)) | 1
}

pub(super) fn open_and_configure_raw_icmp(
    domain: libc::c_int,
    proto: libc::c_int,
    is_loopback: bool,
    iface: Option<&str>,
    mark: Option<u32>,
) -> Result<CachedRawIcmpSock, String> {
    let sock = unsafe { libc::socket(domain, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto) };
    if sock < 0 {
        return Err(format!("socket: {}", std::io::Error::last_os_error()));
    }
    let holder = CachedRawIcmpSock {
        fd: sock,
        iface: iface.map(str::to_string),
        mark,
        is_loopback,
    };
    let bound = bind_socket_to_cellular_wan_with(holder.fd, is_loopback, || iface.map(str::to_string))?;
    let _ = bound;
    if let Some(m) = mark {
        let mv: libc::c_int = m as libc::c_int;
        unsafe {
            libc::setsockopt(
                holder.fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mv as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    Ok(holder)
}

/// The address to test with: IPv4, or IPv6 in passthrough. The other family if that is all there is.
pub(crate) fn pick_family(addrs: &[SocketAddr], passthrough: bool) -> Option<SocketAddr> {
    addrs.iter().find(|a| a.is_ipv6() == passthrough).or(addrs.first()).copied()
}

pub async fn icmp_ping_once(target: &str, seq: u16) -> Result<f64, String> {
    let host = target.trim().to_string();
    // Stored targets may predate validation: never hand ping something it reads as a flag.
    if !crate::admin::validate::is_net_target(&host) {
        return Err("Invalid ping target".into());
    }
    let resolved_ip: Option<IpAddr> = if let Ok(v4) = host.parse::<Ipv4Addr>() {
        Some(IpAddr::V4(v4))
    } else if let Ok(v6) = host.parse::<Ipv6Addr>() {
        Some(IpAddr::V6(v6))
    } else {
        let h_clone = host.clone();
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                let addrs: Vec<SocketAddr> = (h_clone.as_str(), 0u16)
                    .to_socket_addrs()
                    .ok()?
                    .collect();
                pick_family(&addrs, crate::dataplane::passthrough()).map(|sa| sa.ip())
            }),
        )
        .await
        .map_err(|_| format!("DNS lookup timed out for {host}"))?
        .ok()
        .flatten()
    };

    match resolved_ip {
        Some(IpAddr::V4(ip_v4)) => {
            let raw_res = tokio::task::spawn_blocking(move || raw_icmp_echo_v4(ip_v4, seq))
                .await
                .map_err(|e| format!("icmp task failed: {e}"))?;
            match raw_res {
                Ok(rtt) => Ok(rtt),
                Err(e)
                    if e.contains("Operation not permitted")
                        || e.contains("EPERM")
                        || e.contains("EACCES") =>
                {
                    let iface = if ip_v4.is_loopback() {
                        None
                    } else {
                        let dev = tokio::task::spawn_blocking(detect_cached_cellular_wan_iface)
                            .await
                            .ok()
                            .flatten();
                        if dev.is_none() {
                            return Err("No active cellular WAN interface (fail-closed)".into());
                        }
                        dev
                    };
                    ping_subprocess_fallback(&host, false, iface.as_deref()).await
                }
                Err(e) => Err(e),
            }
        }
        Some(IpAddr::V6(ip_v6)) => {
            let raw_res = tokio::task::spawn_blocking(move || raw_icmp_echo_v6(ip_v6, seq))
                .await
                .map_err(|e| format!("icmp6 task failed: {e}"))?;
            match raw_res {
                Ok(rtt) => Ok(rtt),
                Err(e)
                    if e.contains("Operation not permitted")
                        || e.contains("EPERM")
                        || e.contains("EACCES") =>
                {
                    let iface = if ip_v6.is_loopback() {
                        None
                    } else {
                        let dev = tokio::task::spawn_blocking(detect_cached_cellular_wan_iface)
                            .await
                            .ok()
                            .flatten();
                        if dev.is_none() {
                            return Err("No active cellular WAN interface (fail-closed)".into());
                        }
                        dev
                    };
                    ping_subprocess_fallback(&host, true, iface.as_deref()).await
                }
                Err(e) => Err(e),
            }
        }
        None => Err(format!("DNS lookup returned no addresses for {host}")),
    }
}

pub(super) fn raw_icmp_echo_v4(dest: Ipv4Addr, seq: u16) -> Result<f64, String> {
    let is_loopback = dest.is_loopback();
    let iface = if is_loopback {
        None
    } else {
        let Some(dev) = detect_cached_cellular_wan_iface() else {
            return Err("No active cellular WAN interface for SO_BINDTODEVICE (fail-closed)".into());
        };
        Some(dev)
    };
    let mark = crate::vpn::bypass_mark();

    let mut cache = RAW_ICMP_V4_CACHE
        .lock()
        .map_err(|_| "ICMPv4 socket mutex poisoned".to_string())?;
    let need_reopen = match cache.as_ref() {
        Some(c) => c.iface != iface || c.mark != mark || c.is_loopback != is_loopback,
        None => true,
    };
    if need_reopen {
        *cache = None;
        let fresh = open_and_configure_raw_icmp(
            libc::AF_INET,
            libc::IPPROTO_ICMP,
            is_loopback,
            iface.as_deref(),
            mark,
        )?;
        *cache = Some(fresh);
    }
    let fd = cache.as_ref().unwrap().fd;
    drain_stale_icmp_packets(fd);

    let ident = next_icmp_ident();
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // ICMP Echo Request
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"QUECMGR4");
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());

    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(dest).to_be(),
        },
        sin_zero: [0; 8],
    };
    let started = Instant::now();
    loop {
        let sent = unsafe {
            libc::sendto(
                fd,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if sent >= 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        *cache = None;
        invalidate_cached_wan_iface();
        return Err(format!("sendto: {err}"));
    }

    let deadline = started + Duration::from_millis(1800);
    let mut recv_buf = [0u8; 256];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("ICMP request timed out".into());
        }
        let rem_ms = deadline.duration_since(now).as_millis().max(1) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if prc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            *cache = None;
            invalidate_cached_wan_iface();
            return Err(format!("poll: {err}"));
        }
        if prc == 0 {
            return Err("ICMP request timed out".into());
        }
        let n = unsafe {
            libc::recv(
                fd,
                recv_buf.as_mut_ptr() as *mut libc::c_void,
                recv_buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            *cache = None;
            invalidate_cached_wan_iface();
            return Err(format!("recv: {err}"));
        }
        if n <= 20 {
            continue;
        }
        let slice = &recv_buf[..n as usize];
        let ihl = ((slice[0] & 0x0F) as usize) * 4;
        if slice.len() < ihl + 8 {
            continue;
        }
        let icmp = &slice[ihl..];
        if icmp[0] == 0
            && u16::from_be_bytes([icmp[4], icmp[5]]) == ident
            && u16::from_be_bytes([icmp[6], icmp[7]]) == seq
        {
            return Ok(started.elapsed().as_secs_f64() * 1000.0);
        }
    }
}

pub(super) fn raw_icmp_echo_v6(dest: Ipv6Addr, seq: u16) -> Result<f64, String> {
    let is_loopback = dest.is_loopback();
    let iface = if is_loopback {
        None
    } else {
        let Some(dev) = detect_cached_cellular_wan_iface() else {
            return Err("No active cellular WAN interface for SO_BINDTODEVICE (fail-closed)".into());
        };
        Some(dev)
    };
    let mark = crate::vpn::bypass_mark();

    let mut cache = RAW_ICMP_V6_CACHE
        .lock()
        .map_err(|_| "ICMPv6 socket mutex poisoned".to_string())?;
    let need_reopen = match cache.as_ref() {
        Some(c) => c.iface != iface || c.mark != mark || c.is_loopback != is_loopback,
        None => true,
    };
    if need_reopen {
        *cache = None;
        let fresh = open_and_configure_raw_icmp(
            libc::AF_INET6,
            libc::IPPROTO_ICMPV6,
            is_loopback,
            iface.as_deref(),
            mark,
        )?;
        *cache = Some(fresh);
    }
    let fd = cache.as_ref().unwrap().fd;
    drain_stale_icmp_packets(fd);

    let ident = next_icmp_ident();
    let mut pkt = [0u8; 16];
    pkt[0] = 128; // ICMPv6 Echo Request (kernel fills checksum at offset 2 for IPPROTO_ICMPV6)
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"QUECMGR6");

    let sa = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: dest.octets(),
        },
        sin6_scope_id: 0,
    };
    let started = Instant::now();
    loop {
        let sent = unsafe {
            libc::sendto(
                fd,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        };
        if sent >= 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        *cache = None;
        invalidate_cached_wan_iface();
        return Err(format!("sendto6: {err}"));
    }

    let deadline = started + Duration::from_millis(1800);
    let mut recv_buf = [0u8; 256];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("ICMPv6 request timed out".into());
        }
        let rem_ms = deadline.duration_since(now).as_millis().max(1) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if prc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            *cache = None;
            invalidate_cached_wan_iface();
            return Err(format!("poll6: {err}"));
        }
        if prc == 0 {
            return Err("ICMPv6 request timed out".into());
        }
        let n = unsafe {
            libc::recv(
                fd,
                recv_buf.as_mut_ptr() as *mut libc::c_void,
                recv_buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            *cache = None;
            invalidate_cached_wan_iface();
            return Err(format!("recv6: {err}"));
        }
        if n < 8 {
            continue;
        }
        let icmp6 = &recv_buf[..n as usize];
        // SOCK_RAW IPPROTO_ICMPV6 delivers the ICMPv6 header directly (Echo Reply = 129).
        if icmp6[0] == 129
            && u16::from_be_bytes([icmp6[4], icmp6[5]]) == ident
            && u16::from_be_bytes([icmp6[6], icmp6[7]]) == seq
        {
            return Ok(started.elapsed().as_secs_f64() * 1000.0);
        }
    }
}

/// RTT from `ping -c 1` output, if a reply was received.
pub fn parse_ping_rtt(out: &str) -> Option<f64> {
    out.split_whitespace().find_map(|tok| {
        let ms = tok.strip_prefix("time=")?;
        let num: String = ms.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        num.parse::<f64>().ok()
    })
}

pub(super) async fn ping_subprocess_fallback(
    host: &str,
    ipv6: bool,
    iface: Option<&str>,
) -> Result<f64, String> {
    if !crate::admin::validate::is_net_target(host) {
        return Err("Invalid ping host".into());
    }
    let mut args: Vec<&str> = Vec::with_capacity(9);
    if ipv6 {
        args.push("-6");
    }
    if let Some(dev) = iface.filter(|d| !d.is_empty()) {
        args.extend(["-I", dev]);
    }
    args.extend(ping_argv(host));
    // `--` ends option parsing: the host is an operand even if validation regressed.
    let out = run_cmd("ping", &args, Duration::from_secs(3)).await?;
    // No reply line means no reply: report a failure, not a fake 1 ms RTT.
    parse_ping_rtt(&out).ok_or_else(|| "No ICMP reply".to_string())
}

/// argv for the one-shot ping fallback.
pub fn ping_argv(host: &str) -> [&str; 6] {
    ["-c", "1", "-W", "2", "--", host]
}

#[cfg(test)]
mod failback_tests {
    use super::*;

    #[test]
    fn a_preferred_sim_without_service_is_tried_less_and_less_often() {
        let t0 = Instant::now();
        let at = |mins: u64| t0 + Duration::from_secs(mins * 60);
        let mut f = Failback::default();
        assert_eq!(f.wait(30, at(0)), Duration::from_secs(1800));

        // It went back, and LinkWatch left it again ten minutes later.
        for (n, wait_mins) in [(1u32, 60u64), (2, 120), (3, 240)] {
            f.returned_at = Some(at(100));
            f.away_since = None;
            assert_eq!(f.wait(30, at(110)), Duration::from_secs(wait_mins * 60));
            f.away_since = Some(at(110));
            assert_eq!(f.wait(30, at(500)), Duration::from_secs(wait_mins * 60), "asked again in the same absence");
            assert_eq!(f.short_lived, n);
        }
        f.short_lived = 40;
        assert_eq!(f.wait(30, at(600)), Failback::MAX_WAIT);

        // A return that held for hours starts over.
        f.returned_at = Some(at(100));
        f.away_since = None;
        assert_eq!(f.wait(30, at(400)), Duration::from_secs(1800));
    }
}
