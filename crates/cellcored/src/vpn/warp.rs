//! WARP handlers: consumer account (wgcf), Zero Trust enrollment, pure-Rust
//! `/etc/cellcore/warp.json` WireGuard interface management, and the routing
//! policy + fail-back monitor.

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use axum::{Json, extract::State, response::Response};
use serde::{Deserialize, Serialize};

use super::{
    Mode, RUNTIME, WG_IF, WarpKind, WarpState, chmod_600, ensure_state_dir, have, load_state,
    parse::{self, WgProfile},
    paths,
    policy::{self, Health, RouteAction},
    redact, save_state, teams, validate,
    wg_netlink::{
        self, WgAllowedIp, WgDeviceInfo, WgDeviceSet, WgPeerSet, key_from_base64, key_to_base64,
    },
};
use crate::{
    admin::{
        audit, bad, conflict,
        exec::{ExecOpts, KIB, MIB, run, run_ok},
        fail, mutate_lock, ok, require_confirm, server,
    },
    auth::now_secs,
    http::HttpCtx,
    obs::{EventKind, Severity, emit, failover},
    state::save_json_atomic,
};

#[allow(dead_code)]
pub const WARP_WG_CONFIG_PATH: &str = "/etc/cellcore/warp.json";

pub const CONFIRM_REPLACE: &str = "REPLACE WARP ACCOUNT";
pub const CONFIRM_LAN: &str = "ROUTE LAN VIA WARP";
pub const CONFIRM_REMOVE: &str = "REMOVE WARP";

fn account_file() -> PathBuf {
    paths().state.join("wgcf-account.toml")
}

fn profile_file() -> PathBuf {
    paths().state.join("wgcf-profile.conf")
}

fn s(p: &std::path::Path) -> String {
    p.display().to_string()
}

fn consumer_account() -> Option<parse::WgcfAccount> {
    let t = std::fs::read_to_string(account_file()).ok()?;
    let a = parse::parse_wgcf_account(&t);
    (!a.device_id.is_empty() && a.has_private_key).then_some(a)
}

// ── live data ───────────────────────────────────────────────────────────────

/// IPv6 prefixes that never enter the WARP tunnel (loopback, LAN link-local, ULA, multicast).
pub const EXCLUDE_V6: &[&str] = &["::1/128", "fe80::/10", "fc00::/7", "ff00::/8"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WarpV6RouteMode {
    Off,
    /// WARP profile carries an IPv6 tunnel address: route `::/0` into `warp`.
    Tunnel,
    /// WARP profile has no IPv6 tunnel address while active: install `unreachable ::/0`
    /// in the WARP policy table so IPv6 cannot silently leak outside WARP.
    BlockLeak,
}

impl WarpV6RouteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Tunnel => "tunnel",
            Self::BlockLeak => "block_leak",
        }
    }
}

pub(crate) fn warp_v6_route_decision(policy: Mode, address_v6: Option<&str>) -> WarpV6RouteMode {
    if policy == Mode::Off {
        return WarpV6RouteMode::Off;
    }
    if address_v6.is_some_and(|a| !a.trim().is_empty()) {
        WarpV6RouteMode::Tunnel
    } else {
        WarpV6RouteMode::BlockLeak
    }
}

/// Planned IPv6 policy rules mirroring `policy::Plan::rules()` in the same owned
/// priority range, preserving LAN `fe80::/10`, ULA `fc00::/7`, loopback, multicast,
/// and `BYPASS_MARK` while preventing silent IPv6 egress bypass.
pub(crate) fn plan_rules_v6(st: &WarpState) -> Vec<(u32, String)> {
    if st.policy == Mode::Off {
        return Vec::new();
    }
    let plan = st.plan();
    let end = plan.end();
    let mut v = vec![(
        plan.pref,
        format!("from all fwmark {m:#x}/{m:#x} goto {end}", m = policy::BYPASS_MARK),
    )];
    for (i, net) in EXCLUDE_V6.iter().enumerate() {
        v.push((plan.pref + 1 + i as u32, format!("from all to {net} goto {end}")));
    }
    v.push((plan.pref + 10, format!("from all iif lo lookup {}", plan.table)));
    if st.policy == Mode::Lan {
        v.push((
            plan.pref + 11,
            format!("from all iif {} lookup {}", plan.lan_dev, plan.table),
        ));
    }
    v.push((end, "from all nop".to_string()));
    v
}

fn add_argv_v6(pref: u32, text: &str) -> Vec<String> {
    let mut a = vec![
        "-6".into(),
        "rule".into(),
        "add".into(),
        "pref".into(),
        pref.to_string(),
    ];
    a.extend(
        text.trim_start_matches("from all")
            .split_whitespace()
            .map(str::to_string),
    );
    a
}

#[cfg(test)]
fn use_test_wg_mocks() -> bool {
    crate::admin::exec::BIN_OVERRIDE
        .read()
        .ok()
        .and_then(|g| g.clone())
        .is_some()
}

pub(crate) fn wg_device_to_dump(dev: &WgDeviceInfo) -> parse::WgDump {
    parse::WgDump {
        public_key: dev.public_key.as_ref().map(key_to_base64).unwrap_or_default(),
        listen_port: dev.listen_port,
        fwmark: (dev.fwmark != 0).then(|| format!("{:#x}", dev.fwmark)),
        peers: dev
            .peers
            .iter()
            .map(|p| parse::WgPeer {
                public_key: key_to_base64(&p.public_key),
                endpoint: p.endpoint.map(|e| e.to_string()),
                allowed_ips: p.allowed_ips.iter().map(WgAllowedIp::to_cidr_string).collect(),
                latest_handshake: p.last_handshake_sec.max(0) as u64,
                rx_bytes: p.rx_bytes,
                tx_bytes: p.tx_bytes,
                keepalive: (p.persistent_keepalive > 0).then_some(p.persistent_keepalive),
            })
            .collect(),
    }
}

fn device_present() -> bool {
    paths().sys_net.join(WG_IF).exists()
}

async fn wg_dump() -> Option<parse::WgDump> {
    #[cfg(test)]
    if use_test_wg_mocks() {
        let out = run("wg", &["show", WG_IF, "dump"], ExecOpts::new(5, 64 * KIB)).await.ok()?;
        return out.ok().then(|| parse::parse_wg_dump(&out.stdout_str())).flatten();
    }
    let dev = tokio::task::spawn_blocking(|| wg_netlink::wg_get_device(WG_IF).ok())
        .await
        .ok()??;
    Some(wg_device_to_dump(&dev))
}

async fn latest_handshake() -> Option<u64> {
    #[cfg(test)]
    if use_test_wg_mocks() {
        let out = run("wg", &["show", WG_IF, "latest-handshakes"], ExecOpts::new(5, 16 * KIB))
            .await
            .ok()?;
        return out
            .ok()
            .then(|| parse::parse_latest_handshake(&out.stdout_str()))
            .flatten();
    }
    let dev = tokio::task::spawn_blocking(|| wg_netlink::wg_get_device(WG_IF).ok())
        .await
        .ok()??;
    dev.peers
        .iter()
        .map(|p| p.last_handshake_sec.max(0) as u64)
        .max()
}

async fn route_present(table: u32) -> bool {
    let t = table.to_string();
    match run("ip", &["-4", "route", "show", "table", &t], ExecOpts::new(5, 64 * KIB)).await {
        Ok(o) if o.ok() => o.stdout_str().lines().any(|l| l.starts_with("default")),
        _ => false,
    }
}

async fn live_rules() -> Result<Vec<(u32, String)>, String> {
    Ok(parse::parse_ip_rules(&run_ok("ip", &["-4", "rule", "show"], 5, 256 * KIB).await?))
}

async fn live_rules_v6() -> Vec<(u32, String)> {
    match run("ip", &["-6", "rule", "show"], ExecOpts::new(5, 256 * KIB)).await {
        Ok(o) if o.ok() => parse::parse_ip_rules(&o.stdout_str()),
        _ => Vec::new(),
    }
}

async fn reconcile_rules_v6(st: &WarpState) {
    let plan = st.plan();
    let want = plan_rules_v6(st);
    let live = live_rules_v6().await;
    let ours: Vec<&(u32, String)> = live.iter().filter(|(p, _)| plan.owns(*p)).collect();
    let same = ours.len() == want.len()
        && want.iter().all(|w| ours.iter().any(|o| o.0 == w.0 && o.1 == w.1));
    if same {
        return;
    }
    for (p, _) in &ours {
        let ps = p.to_string();
        let _ = run("ip", &["-6", "rule", "del", "pref", &ps], ExecOpts::new(5, KIB)).await;
    }
    let mut add = want;
    add.sort_by_key(|(p, _)| std::cmp::Reverse(*p));
    for (p, t) in &add {
        let argv = add_argv_v6(*p, t);
        let a: Vec<&str> = argv.iter().map(String::as_str).collect();
        let _ = run("ip", &a, ExecOpts::new(5, KIB)).await;
    }
}

/// Bring the IPv4 and IPv6 ip rules in our range in line with the stored policy.
pub async fn reconcile_rules(st: &WarpState) -> Result<policy::RuleDiff, String> {
    let plan = st.plan();
    let diff = policy::diff_rules(&plan, &live_rules().await?);
    for p in &diff.delete_prefs {
        let ps = p.to_string();
        let _ = run("ip", &["-4", "rule", "del", "pref", &ps], ExecOpts::new(5, KIB)).await;
    }
    for (p, t) in &diff.add {
        let argv = policy::Plan::add_argv(*p, t);
        let a: Vec<&str> = argv.iter().map(String::as_str).collect();
        run_ok("ip", &a, 5, KIB).await?;
    }
    reconcile_rules_v6(st).await;
    Ok(diff)
}

static STEADY_TICKS: AtomicU64 = AtomicU64::new(0);

/// Persisted WireGuard interface configuration at `/etc/cellcore/warp.json` (`0600`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WarpWgConfig {
    pub private_key: String,
    pub address_v4: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_v6: Option<String>,
    pub mtu: u16,
    pub fwmark: u32,
    pub peer_public_key: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub keepalive: u16,
    pub autostart: bool,
}

fn wg_config_path() -> String {
    let mapped = crate::paths::p(WARP_WG_CONFIG_PATH);
    if mapped != WARP_WG_CONFIG_PATH {
        return mapped;
    }
    super::etc_cellcore_path("warp.json")
}

pub fn load_wg_config() -> WarpWgConfig {
    let p = wg_config_path();
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_wg_config(cfg: &WarpWgConfig) -> Result<(), String> {
    let p = wg_config_path();
    save_json_atomic(&p, cfg, 0o600)
}

pub(crate) fn tick_needs_route_poll(
    policy: Mode,
    usable: bool,
    was_usable: bool,
    route_installed: bool,
    steady_tick: u64,
) -> bool {
    if policy == Mode::Off {
        return route_installed;
    }
    if !usable && !route_installed {
        return false;
    }
    if usable && route_installed && was_usable {
        // Steady-state healthy tunnel: re-verify kernel table every 6th tick (~30 s)
        // instead of spawning `ip route show` every 5 s.
        return steady_tick.is_multiple_of(6);
    }
    true
}

/// One monitor step: measure tunnel health and install / withdraw the
/// table's default route. Returns the action taken.
pub async fn tick(now: u64) -> RouteAction {
    let (was, route_installed) = {
        let rt = crate::obs::lock(&RUNTIME);
        (rt.usable, rt.route_installed)
    };
    // Fast-path when WARP is Off and no residual route is installed: avoid
    // disk reads, sysfs walks, and subprocess forks every 5 s.
    if crate::vpn::current_mode() == Mode::Off && !route_installed {
        return RouteAction::Keep;
    }
    let st = load_state();
    // Disabled or unconfigured with no residual route: pure sysfs check, ZERO subprocess forks.
    if st.policy == Mode::Off && !route_installed {
        let present = device_present();
        let mut rt = crate::obs::lock(&RUNTIME);
        rt.device_present = present;
        if !present {
            rt.usable = false;
            rt.handshake_age = None;
        }
        return RouteAction::Keep;
    }
    let present = device_present();
    let latest = if present { latest_handshake().await } else { None };
    let age = policy::handshake_age(latest, now);
    let usable = policy::tunnel_usable(was, Health { device_present: present, handshake_age: age });
    let steady = STEADY_TICKS.fetch_add(1, Ordering::Relaxed);
    let route = if tick_needs_route_poll(st.policy, usable, was, route_installed, steady) {
        route_present(st.table).await
    } else {
        route_installed
    };
    let action = policy::route_action(st.policy, route, usable);
    let table = st.table.to_string();
    let mut err = None;
    match action {
        RouteAction::Install => {
            // Replies arrive on the tunnel while the main table points at
            // rmnet: loose reverse-path filtering for this device only.
            let rp = paths().proc_sys.join(format!("net/ipv4/conf/{WG_IF}/rp_filter"));
            let _ = std::fs::write(rp, b"2");
            if let Err(e) = run_ok("ip", &["-4", "route", "replace", "default", "dev", WG_IF, "table", &table], 5, KIB).await {
                err = Some(e);
            }
            let wg_cfg = load_wg_config();
            match warp_v6_route_decision(st.policy, wg_cfg.address_v6.as_deref()) {
                WarpV6RouteMode::Tunnel => {
                    let _ = run(
                        "ip",
                        &["-6", "route", "replace", "default", "dev", WG_IF, "table", &table],
                        ExecOpts::new(5, KIB),
                    )
                    .await;
                }
                WarpV6RouteMode::BlockLeak => {
                    let _ = run(
                        "ip",
                        &["-6", "route", "replace", "unreachable", "default", "table", &table],
                        ExecOpts::new(5, KIB),
                    )
                    .await;
                }
                WarpV6RouteMode::Off => {}
            }
        }
        RouteAction::Withdraw => {
            if let Err(e) = run_ok("ip", &["-4", "route", "flush", "table", &table], 5, KIB).await {
                err = Some(e);
            }
            let _ = run("ip", &["-6", "route", "flush", "table", &table], ExecOpts::new(5, KIB)).await;
        }
        RouteAction::Keep => {}
    }
    let installed_now = match action {
        RouteAction::Install => err.is_none(),
        RouteAction::Withdraw => err.is_some() && route,
        RouteAction::Keep => route,
    };
    let mut rt = crate::obs::lock(&RUNTIME);
    let changed = rt.usable != usable;
    rt.usable = usable;
    rt.device_present = present;
    rt.handshake_age = age;
    rt.route_installed = installed_now;
    if err.is_some() {
        rt.last_error = err.clone();
    } else if usable {
        rt.last_error = None;
    }
    if changed && st.policy != Mode::Off {
        rt.last_transition = now;
        if !usable {
            rt.failbacks += 1;
        }
        drop(rt);
        let fo = failover::is_active();
        if usable {
            emit(
                EventKind::Vpn,
                Severity::Info,
                "WARP tunnel healthy: steering traffic through Cloudflare again",
                serde_json::json!({ "mode": st.policy.as_str(), "handshakeAge": age, "failoverActive": fo }),
            );
        } else {
            let why = if !present { "interface down" } else if age.is_none() { "no handshake yet" } else { "peer silent" };
            emit(
                EventKind::Vpn,
                if st.policy == Mode::Lan || fo { Severity::Warning } else { Severity::Info },
                format!("WARP tunnel unusable ({why}): traffic falls back to the cellular path"),
                serde_json::json!({ "mode": st.policy.as_str(), "reason": why, "handshakeAge": age, "failoverActive": fo }),
            );
        }
    }
    action
}

// ── GET ─────────────────────────────────────────────────────────────────────

pub async fn get_warp() -> Response {
    let st = load_state();
    let acct = consumer_account();
    let dump = if device_present() { wg_dump().await } else { None };
    let now = now_secs();
    let rt = super::runtime();
    let peer = dump.as_ref().and_then(|d| d.peers.first());
    let plan = st.plan();
    let rules: Vec<serde_json::Value> = live_rules()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|(p, _)| plan.owns(*p))
        .map(|(p, t)| serde_json::json!({ "pref": p, "rule": t }))
        .collect();
    let fo = failover::is_active();
    let mut warnings: Vec<String> = Vec::new();
    if st.policy == Mode::Lan && fo {
        warnings.push("Upstream failover is active on this modem right now, and that traffic exits through Cloudflare.".into());
    }
    if st.policy != Mode::Off && !rt.usable {
        warnings.push("The tunnel is not usable; traffic is taking the normal cellular path (fail-back).".into());
    }
    let wg_cfg = load_wg_config();
    let v6_mode = warp_v6_route_decision(st.policy, wg_cfg.address_v6.as_deref());
    let kernel_wg = paths().sys_module.join("wireguard").exists()
        || tokio::task::spawn_blocking(wg_netlink::is_kernel_wireguard_available)
            .await
            .unwrap_or(false);
    let consumer = acct.as_ref().map(|a| {
        serde_json::json!({
            "deviceId": a.device_id,
            "licenseSet": !a.license_key.is_empty(),
            "profileReady": profile_file().is_file(),
        })
    });
    ok(serde_json::json!({
        "tools": {
            "wgcf": have("wgcf"),
            "wg": true,
            "nativeNetlink": true,
            "curl": have("curl"),
            "kernelModule": kernel_wg,
        },
        "account": {
            "kind": st.kind,
            "consumer": consumer,
            "teams": st.teams.as_ref().map(|t| t.public_json()),
        },
        "interface": {
            "installed": st.installed,
            "autostart": st.autostart,
            "up": device_present(),
            "devicePresent": device_present(),
            "mtu": st.mtu,
            "keepalive": st.keepalive,
            "addressV6": wg_cfg.address_v6,
            "endpointOverride": st.endpoint,
            "publicKey": dump.as_ref().map(|d| d.public_key.clone()),
            "endpoint": peer.and_then(|p| p.endpoint.clone()),
            "handshakeAge": peer.and_then(|p| policy::handshake_age(Some(p.latest_handshake), now)),
            "rxBytes": peer.map(|p| p.rx_bytes),
            "txBytes": peer.map(|p| p.tx_bytes),
        },
        "policy": {
            "mode": st.policy,
            "ipv6Mode": v6_mode.as_str(),
            "changedAt": st.policy_changed_at,
            "usable": rt.usable,
            "routeInstalled": rt.route_installed,
            "failingBack": st.policy != Mode::Off && !rt.usable,
            "failbacks": rt.failbacks,
            "lastTransition": rt.last_transition,
            "lastError": rt.last_error,
            "pref": st.pref,
            "table": st.table,
            "lanDevice": st.lan_dev,
            "rules": rules,
            "staleSecs": policy::STALE_SECS,
        },
        "failoverActive": fo,
        "warnings": warnings,
    }))
}

/// Account details from Cloudflare (network call, so separate from GET /warp).
pub async fn get_account() -> Response {
    let st = load_state();
    match st.kind {
        Some(WarpKind::Consumer) if consumer_account().is_some() => {
            let cfg = s(&account_file());
            match run("wgcf", &["status", "--config", &cfg], ExecOpts::new(45, 256 * KIB)).await {
                Ok(o) => {
                    let text = o.log();
                    let lic = consumer_account().map(|a| a.license_key).unwrap_or_default();
                    match parse::parse_wgcf_status(&text) {
                        Some(stt) => ok(serde_json::json!({ "kind": "consumer", "status": stt })),
                        None => fail(axum::http::StatusCode::BAD_GATEWAY, redact(&o.err_summary("wgcf status"), &[&lic])),
                    }
                }
                Err(e) => server(e),
            }
        }
        Some(WarpKind::Teams) => ok(serde_json::json!({ "kind": "teams", "teams": st.teams.as_ref().map(|t| t.public_json()) })),
        _ => ok(serde_json::json!({ "kind": null })),
    }
}

// ── consumer ────────────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterReq {
    #[serde(default)]
    confirm: Option<String>,
}

fn has_any_account(st: &WarpState) -> bool {
    consumer_account().is_some() || st.teams.is_some()
}

/// The registered device, as Cloudflare knows it: id and token.
fn device_credentials(st: &WarpState) -> Option<(String, String)> {
    let (id, token) = match st.teams.as_ref() {
        Some(d) => (d.device_id.clone(), d.device_token.clone()),
        None => {
            let id = consumer_account()?.device_id;
            (id, parse::wgcf_access_token(&std::fs::read_to_string(account_file()).ok()?)?)
        }
    };
    (!id.is_empty() && !token.is_empty()).then_some((id, token))
}

/// Take a device that is no longer used off the Cloudflare account.
async fn unregister(device: Option<(String, String)>) -> Result<(), String> {
    let Some((id, token)) = device else { return Ok(()) };
    match curl_stdin(teams::delete_config(&id, &token), 30).await {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("The old device is still on the Cloudflare account: {}", redact(&e, &[&token]))),
    }
}

/// Give an installed tunnel the keys of the account just set up. A tunnel that is up changes over
/// at once.
async fn use_new_account(st: &WarpState) -> Result<(), String> {
    if !st.installed {
        return Ok(());
    }
    let cfg = build_wg_config(st, &build_profile(st)?)?;
    save_wg_config(&cfg).map_err(|e| redact(&e, &[&cfg.private_key]))?;
    if device_present() {
        apply_wg_interface_up(&cfg).await?;
    }
    Ok(())
}

async fn wgcf_generate() -> Result<(), String> {
    let (cfg, prof) = (s(&account_file()), s(&profile_file()));
    run_ok("wgcf", &["generate", "--config", &cfg, "--profile", &prof], 60, 64 * KIB).await?;
    chmod_600(&profile_file());
    Ok(())
}

pub async fn post_register(
    State(ctx): State<HttpCtx>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let req: RegisterReq = match super::parse_optional_json(&headers, &body) {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    if !have("wgcf") {
        return conflict("wgcf is not installed; install it from Software (package wgcf) first");
    }
    let _g = mutate_lock().await;
    let mut st = load_state();
    if has_any_account(&st)
        && let Err(r) = require_confirm(
            req.confirm.as_deref(),
            CONFIRM_REPLACE,
            "This replaces the current WARP registration; its keys are deleted and a WARP+ license must be applied again.",
        )
    {
        return r;
    }
    if let Err(e) = ensure_state_dir() {
        return server(e);
    }
    let replaced = device_credentials(&st);
    let _ = std::fs::remove_file(account_file());
    let _ = std::fs::remove_file(profile_file());
    let cfg = s(&account_file());
    let out = match run("wgcf", &["register", "--accept-tos", "--config", &cfg], ExecOpts::new(60, 64 * KIB)).await {
        Ok(o) => o,
        Err(e) => return server(e),
    };
    chmod_600(&account_file());
    if !out.ok() || consumer_account().is_none() {
        return fail(axum::http::StatusCode::BAD_GATEWAY, out.err_summary("wgcf register"));
    }
    if let Err(e) = wgcf_generate().await {
        return fail(axum::http::StatusCode::BAD_GATEWAY, e);
    }
    st.kind = Some(WarpKind::Consumer);
    st.teams = None;
    st.teams_private_key.clear();
    if let Err(e) = save_state(&st) {
        return server(e);
    }
    let mut warn: Vec<String> = Vec::new();
    warn.extend(use_new_account(&st).await.err());
    warn.extend(unregister(replaced).await.err());
    audit(&ctx, "vpn: WARP consumer device registered");
    ok(serde_json::json!({ "status": "ok", "needsInstall": !st.installed, "deviceId": consumer_account().map(|a| a.device_id), "warnings": warn }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseReq {
    license_key: String,
}

pub async fn post_license(State(ctx): State<HttpCtx>, Json(req): Json<LicenseReq>) -> Response {
    let key = req.license_key.trim().to_string();
    if !validate::is_warp_license(&key) {
        return bad("That does not look like a WARP+ license key (three groups of 8 letters/digits: xxxxxxxx-xxxxxxxx-xxxxxxxx)");
    }
    let _g = mutate_lock().await;
    if consumer_account().is_none() {
        return conflict("Register a WARP device first");
    }
    let cfg = s(&account_file());
    // The key goes in through wgcf's environment binding, never argv.
    let out = match run("wgcf", &["update", "--config", &cfg], ExecOpts::new(60, 64 * KIB).env("WGCF_LICENSE_KEY", &key)).await {
        Ok(o) => o,
        Err(e) => return server(e),
    };
    chmod_600(&account_file());
    if !out.ok() {
        return fail(axum::http::StatusCode::BAD_GATEWAY, redact(&out.err_summary("wgcf update"), &[&key]));
    }
    if let Err(e) = wgcf_generate().await {
        return fail(axum::http::StatusCode::BAD_GATEWAY, redact(&e, &[&key]));
    }
    let bound = consumer_account().is_some_and(|a| a.license_key == key);
    let warn: Vec<String> = use_new_account(&load_state()).await.err().into_iter().collect();
    audit(&ctx, format!("vpn: WARP+ license applied (bound={bound})"));
    ok(serde_json::json!({ "status": "ok", "licenseSet": bound, "warnings": warn }))
}

// ── Zero Trust ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamsReq {
    team: String,
    #[serde(default)]
    team_token: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    confirm: Option<String>,
}

async fn curl_stdin(cfg: String, timeout: u64) -> Result<String, String> {
    let out = run("curl", &["-q", "-K", "-"], ExecOpts::new(timeout, MIB).stdin(cfg.into_bytes())).await?;
    if out.ok() { Ok(out.stdout_str()) } else { Err(out.err_summary("curl")) }
}

pub async fn post_teams(State(ctx): State<HttpCtx>, Json(req): Json<TeamsReq>) -> Response {
    let Some(team) = validate::team_name(&req.team) else {
        return bad("Team name: the part before .cloudflareaccess.com");
    };
    enum Cred {
        Token(String),
        Service(String, String),
    }
    let cred = match (req.team_token.as_deref().map(str::trim).filter(|s| !s.is_empty()), req.client_id.as_deref(), req.client_secret.as_deref()) {
        (Some(t), _, _) => match validate::team_token(t) {
            Some(t) => Cred::Token(t),
            None => return bad("Team token: paste the com.cloudflare.warp://… link (or the token) from the success page"),
        },
        (None, Some(id), Some(sec)) => {
            let (id, sec) = (id.trim(), sec.trim());
            if !validate::is_access_client_id(id) || !validate::is_access_client_secret(sec) {
                return bad("Service token: Client ID ends in .access and the Client Secret is 64 hex characters");
            }
            Cred::Service(id.to_string(), sec.to_string())
        }
        _ => return bad("Give either a team token or a service token (Client ID and Client Secret)"),
    };
    if !have("curl") {
        return conflict("Zero Trust enrollment needs curl installed");
    }
    let _g = mutate_lock().await;
    let mut st = load_state();
    if has_any_account(&st)
        && let Err(r) = require_confirm(
            req.confirm.as_deref(),
            CONFIRM_REPLACE,
            "This replaces the current WARP registration with a Zero Trust device.",
        )
    {
        return r;
    }
    let (jwt, secrets): (String, Vec<String>) = match cred {
        Cred::Token(t) => (t.clone(), vec![t]),
        Cred::Service(id, sec) => {
            let page = match curl_stdin(teams::service_token_config(&team, &id, &sec), 40).await {
                Ok(p) => p,
                Err(e) => return fail(axum::http::StatusCode::BAD_GATEWAY, redact(&e, &[&id, &sec])),
            };
            match teams::token_from_success_page(&page) {
                Some(t) => (t.clone(), vec![t, id, sec]),
                None => {
                    return fail(
                        axum::http::StatusCode::BAD_GATEWAY,
                        "Cloudflare did not return an enrollment token for this service token. Check that the device enrollment policy has a Service Auth rule for it, or enroll with a team token instead.",
                    );
                }
            }
        }
    };
    let sref: Vec<&str> = secrets.iter().map(String::as_str).collect();
    // Fresh WireGuard key pair for this device (pure-Rust RFC 7748 X25519).
    let (private, public) = {
        #[cfg(test)]
        let mocked = if use_test_wg_mocks() {
            let private = match run_ok("wg", &["genkey"], 5, KIB).await {
                Ok(k) if validate::is_wg_key(k.trim()) => k.trim().to_string(),
                Ok(_) => return server("wg genkey returned an unexpected value"),
                Err(e) => return server(e),
            };
            let public = match run("wg", &["pubkey"], ExecOpts::new(5, KIB).stdin(format!("{private}\n").into_bytes())).await {
                Ok(o) if o.ok() && validate::is_wg_key(o.stdout_str().trim()) => o.stdout_str().trim().to_string(),
                _ => return server("wg pubkey failed"),
            };
            Some((private, public))
        } else {
            None
        };
        #[cfg(not(test))]
        let mocked: Option<(String, String)> = None;
        match mocked {
            Some(pair) => pair,
            None => {
                let (sk, pk) = wg_netlink::generate_keypair();
                (key_to_base64(&sk), key_to_base64(&pk))
            }
        }
    };
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").map(|h| h.trim().to_string()).unwrap_or_default();
    let name = if crate::admin::validate::is_host_label(&host) { host } else { "quecmanager".into() };
    let body = teams::registration_body(&public, &name, &teams::rfc3339_now());
    let resp = match curl_stdin(teams::registration_config(&jwt, &body), 40).await {
        Ok(r) => r,
        Err(e) => return fail(axum::http::StatusCode::BAD_GATEWAY, redact(&e, &sref)),
    };
    let dev = match teams::parse_registration(&resp, &team) {
        Ok(d) => d,
        Err(e) => return fail(axum::http::StatusCode::BAD_GATEWAY, redact(&e, &sref)),
    };
    let replaced = device_credentials(&st);
    let _ = std::fs::remove_file(account_file());
    let _ = std::fs::remove_file(profile_file());
    st.kind = Some(WarpKind::Teams);
    st.teams = Some(dev.clone());
    st.teams_private_key = private;
    if let Err(e) = save_state(&st) {
        return server(e);
    }
    audit(&ctx, format!("vpn: enrolled into Zero Trust team {team} as {}", dev.device_id));
    let mut warn: Vec<String> = Vec::new();
    warn.extend(use_new_account(&st).await.err());
    warn.extend(unregister(replaced).await.err());
    if !dev.client_id.is_empty() {
        warn.push("Cloudflare assigned reserved bytes to this device; the kernel WireGuard module cannot send them. Most Zero Trust orgs accept the tunnel anyway; verify the handshake after Install.".into());
    }
    ok(serde_json::json!({ "status": "ok", "needsInstall": !st.installed, "teams": dev.public_json(), "warnings": warn }))
}

// ── install as a native wireguard interface ────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallReq {
    #[serde(default)]
    mtu: Option<u16>,
    #[serde(default)]
    keepalive: Option<u16>,
    /// `host:port`; empty string clears the override.
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    autostart: Option<bool>,
    /// LAN bridge whose forwarded traffic policy `lan` steers (default br-lan).
    #[serde(default)]
    lan_device: Option<String>,
}

/// The peer and address set to install, from whichever account exists.
pub fn build_profile(st: &WarpState) -> Result<WgProfile, String> {
    match st.kind {
        Some(WarpKind::Consumer) => {
            let t = std::fs::read_to_string(profile_file()).map_err(|_| "No WARP profile yet; register first".to_string())?;
            parse::parse_wg_profile(&t)
        }
        Some(WarpKind::Teams) => {
            let d = st.teams.as_ref().ok_or("No Zero Trust enrollment")?;
            let (h, p) = d.endpoint();
            let addrs = if d.address_v6.trim().is_empty() {
                format!("{}/32", d.address_v4)
            } else {
                let v6 = if d.address_v6.contains('/') {
                    d.address_v6.clone()
                } else {
                    format!("{}/128", d.address_v6)
                };
                format!("{}/32, {v6}", d.address_v4)
            };
            parse::parse_wg_profile(&format!(
                "[Interface]\nPrivateKey = {}\nAddress = {addrs}\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {h}:{p}\n",
                st.teams_private_key, d.peer_public_key
            ))
        }
        None => Err("Register WARP or enroll in Zero Trust first".into()),
    }
}

/// Build the pure-Rust dual-stack WireGuard interface config (IPv4 + optional IPv6).
pub fn build_wg_config(st: &WarpState, p: &WgProfile) -> Result<WarpWgConfig, String> {
    let (host, port) = match st.endpoint.as_deref() {
        Some(e) => validate::endpoint(e).ok_or("invalid endpoint override")?,
        None => validate::endpoint(&p.endpoint).ok_or("profile endpoint invalid")?,
    };
    let addr = p.v4_address().ok_or("no IPv4 address")?;
    let addr = if addr.contains('/') { addr.to_string() } else { format!("{addr}/32") };
    let addr_v6 = p
        .addresses
        .iter()
        .find(|a| a.contains(':'))
        .map(|a| if a.contains('/') { a.clone() } else { format!("{a}/128") });
    Ok(WarpWgConfig {
        private_key: p.private_key.clone(),
        address_v4: addr,
        address_v6: addr_v6,
        mtu: st.mtu,
        fwmark: policy::BYPASS_MARK,
        peer_public_key: p.peer_public_key.clone(),
        endpoint_host: host,
        endpoint_port: port,
        keepalive: st.keepalive,
        autostart: st.autostart,
    })
}

async fn resolve_warp_endpoint(host: &str, port: u16, fwmark: u32) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("resolve WARP endpoint {host}:{port}: {e}"))?;
    super::first_reachable(addrs, fwmark)
        .ok_or_else(|| format!("WARP endpoint {host}:{port} resolved to no addresses"))
}

/// Bring the tunnel up after a start, if "Connect at boot" is on. `true` when there is nothing
/// left to do; the caller asks again later otherwise, since the link may still be down.
pub(super) async fn connect_at_boot() -> bool {
    let st = load_state();
    if !st.installed || !st.autostart || device_present() || USER_DECIDED.load(Ordering::Relaxed) {
        return true;
    }
    match apply_wg_interface_up(&load_wg_config()).await {
        Ok(()) => true,
        Err(e) => {
            crate::obs::lock(&RUNTIME).last_error = Some(e);
            false
        }
    }
}

/// Connect, Disconnect or Restart from the console or `cellctl`.
pub async fn connection(action: &str) -> Result<(), String> {
    let _g = mutate_lock().await;
    let st = load_state();
    if !st.installed {
        return Err("Install the WARP interface first".into());
    }
    USER_DECIDED.store(true, Ordering::Relaxed);
    if matches!(action, "down" | "restart") {
        apply_wg_interface_down().await?;
    }
    if matches!(action, "up" | "restart") {
        let mut cfg = load_wg_config();
        if cfg.private_key.is_empty() {
            cfg = build_wg_config(&st, &build_profile(&st)?)?;
            save_wg_config(&cfg)?;
        }
        apply_wg_interface_up(&cfg).await?;
        crate::obs::lock(&RUNTIME).last_error = None;
    }
    // Withdraw/restore the steering route right away instead of on the next tick.
    let _ = tick(now_secs()).await;
    Ok(())
}

/// Connect or Disconnect was pressed since the start: the boot setting has had its say.
static USER_DECIDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn apply_wg_interface_up(cfg: &WarpWgConfig) -> Result<(), String> {
    if cfg.private_key.is_empty() || cfg.peer_public_key.is_empty() || cfg.address_v4.is_empty() {
        return Err("WARP WireGuard configuration is incomplete; install WARP first".into());
    }
    #[cfg(test)]
    if use_test_wg_mocks() {
        if !device_present() {
            run_ok("ip", &["link", "add", "dev", WG_IF, "type", "wireguard"], 10, KIB).await?;
        }
        let _ = run("ip", &["-4", "addr", "flush", "dev", WG_IF], ExecOpts::new(5, KIB)).await;
        run_ok("ip", &["-4", "addr", "add", &cfg.address_v4, "dev", WG_IF], 5, KIB).await?;
        if let Some(ref v6) = cfg.address_v6
            && !v6.trim().is_empty()
        {
            let _ = run("ip", &["-6", "addr", "replace", v6, "dev", WG_IF], ExecOpts::new(5, KIB)).await;
        }
        let mtu_s = cfg.mtu.to_string();
        run_ok("ip", &["link", "set", "dev", WG_IF, "mtu", &mtu_s, "up"], 5, KIB).await?;
        return Ok(());
    }

    let priv_bytes = key_from_base64(&cfg.private_key)
        .map_err(|e| redact(&format!("invalid WARP private key: {e}"), &[&cfg.private_key]))?;
    let peer_pub = key_from_base64(&cfg.peer_public_key)
        .map_err(|e| format!("invalid WARP peer public key: {e}"))?;
    let endpoint = resolve_warp_endpoint(&cfg.endpoint_host, cfg.endpoint_port, cfg.fwmark).await?;
    let v4 = WgAllowedIp::parse_cidr(&cfg.address_v4)?;
    let v6 = match cfg.address_v6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(WgAllowedIp::parse_cidr(raw)?),
        None => None,
    };

    let dev_set = WgDeviceSet {
        ifname: WG_IF.to_string(),
        private_key: Some(priv_bytes),
        listen_port: None,
        fwmark: Some(cfg.fwmark),
        replace_peers: true,
        peers: vec![WgPeerSet {
            public_key: peer_pub,
            preshared_key: None,
            remove_me: false,
            replace_allowedips: true,
            update_only: false,
            endpoint: Some(endpoint),
            persistent_keepalive: Some(cfg.keepalive),
            allowed_ips: vec![
                WgAllowedIp::parse_cidr("0.0.0.0/0")?,
                WgAllowedIp::parse_cidr("::/0")?,
            ],
        }],
    };
    let mtu = u32::from(cfg.mtu);
    let priv_secret = cfg.private_key.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        wg_netlink::create_wg_link(WG_IF)?;
        wg_netlink::wg_set_device(&dev_set).map_err(|e| redact(&e, &[&priv_secret]))?;
        wg_netlink::flush_wg_addrs(WG_IF)?;
        wg_netlink::add_wg_addr(WG_IF, v4.ip, v4.cidr)?;
        if let Some(a6) = v6 {
            let _ = wg_netlink::add_wg_addr(WG_IF, a6.ip, a6.cidr);
        }
        wg_netlink::set_wg_link_mtu_and_up(WG_IF, mtu, true)?;
        Ok(())
    })
    .await
    .map_err(|e| format!("WARP netlink up join error: {e}"))?
}

async fn apply_wg_interface_down() -> Result<(), String> {
    let table = load_state().table.to_string();
    let _ = run("ip", &["-6", "route", "flush", "table", &table], ExecOpts::new(5, KIB)).await;
    #[cfg(test)]
    if use_test_wg_mocks() {
        if !device_present() {
            return Ok(());
        }
        return run_ok("ip", &["link", "del", "dev", WG_IF], 10, KIB).await.map(|_| ());
    }
    tokio::task::spawn_blocking(|| wg_netlink::delete_wg_link(WG_IF))
        .await
        .map_err(|e| format!("WARP netlink down join error: {e}"))?
}

pub async fn post_install(
    State(ctx): State<HttpCtx>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let req: InstallReq = match super::parse_optional_json(&headers, &body) {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    let _g = mutate_lock().await;
    let mut st = load_state();
    if let Some(m) = req.mtu {
        if !(1280..=1420).contains(&m) {
            return bad("MTU must be 1280-1420 (WireGuard over cellular: 1280 is the safe default)");
        }
        st.mtu = m;
    }
    if let Some(k) = req.keepalive {
        if !(10..=120).contains(&k) {
            return bad("Keepalive must be 10-120 seconds");
        }
        st.keepalive = k;
    }
    if let Some(e) = req.endpoint.as_deref() {
        let e = e.trim();
        if e.is_empty() {
            st.endpoint = None;
        } else if validate::endpoint(e).is_some() {
            st.endpoint = Some(e.to_string());
        } else {
            return bad("Endpoint must be host:port (for example engage.cloudflareclient.com:2408)");
        }
    }
    if let Some(a) = req.autostart {
        st.autostart = a;
    }
    if let Some(d) = req.lan_device.as_deref() {
        if !validate::is_ifname(d.trim()) {
            return bad("LAN device must be an interface name such as br-lan");
        }
        st.lan_dev = d.trim().to_string();
    }
    let profile = match build_profile(&st) {
        Ok(p) => p,
        Err(e) => return conflict(e),
    };
    if crate::dataplane::firewall_nft::pending_revert_status().pending {
        return conflict("A firewall change is waiting for confirmation on the Firewall page; confirm or revert it first");
    }
    let wg_cfg = match build_wg_config(&st, &profile) {
        Ok(c) => c,
        Err(e) => return bad(e),
    };
    if let Err(e) = save_wg_config(&wg_cfg) {
        return server(redact(&e, &[&profile.private_key]));
    }
    crate::dataplane::request_native_firewall_heal();
    st.installed = true;
    if let Err(e) = save_state(&st) {
        return server(e);
    }
    let mut errors = Vec::new();
    if let Err(e) = crate::dataplane::firewall_nft::reapply_live_firewall().await {
        errors.push(e);
    }
    // A running tunnel takes the new settings too.
    if (st.autostart || device_present())
        && let Err(e) = apply_wg_interface_up(&wg_cfg).await
    {
        errors.push(e);
    }
    audit(&ctx, format!("vpn: WARP interface installed (mtu {}, keepalive {}, autostart {})", st.mtu, st.keepalive, st.autostart));
    ok(serde_json::json!({ "status": "ok", "errors": errors }))
}

#[derive(Deserialize)]
pub struct ConnReq {
    action: String,
}

pub async fn post_connection(State(ctx): State<HttpCtx>, Json(req): Json<ConnReq>) -> Response {
    if !matches!(req.action.as_str(), "up" | "down") {
        return bad("action must be up or down");
    }
    if !load_state().installed {
        return conflict("Install the WARP interface first");
    }
    if let Err(e) = connection(&req.action).await {
        return server(e);
    }
    audit(&ctx, format!("vpn: WARP interface {}", req.action));
    ok(serde_json::json!({ "status": "ok" }))
}

// ── routing policy ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyReq {
    mode: Mode,
    #[serde(default)]
    confirm: Option<String>,
}

pub const LAN_WARNING: &str = "All LAN traffic forwarded by this modem (Route10's failover traffic) will exit through Cloudflare: \
higher latency, a Cloudflare egress IP instead of the carrier's (some sites and geolocation will differ), \
carrier CGNAT/QoS no longer applies to individual flows, and inbound port forwards stop working for that traffic. \
If the tunnel fails, traffic falls back to the normal cellular path within about 3 minutes.";

/// Exit node configured in `/etc/cellcore/tailscale.json`; WARP `lan` and a
/// Tailscale exit node both claim the default route.
async fn tailscale_exit_node() -> Option<String> {
    let node = super::tailscale::load_settings().exit_node;
    let trimmed = node.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub async fn post_policy(State(ctx): State<HttpCtx>, Json(req): Json<PolicyReq>) -> Response {
    let _g = mutate_lock().await;
    let mut st = load_state();
    if req.mode != Mode::Off && !st.installed {
        return conflict("Install the WARP interface before steering traffic into it");
    }
    if req.mode == Mode::Lan {
        if let Err(r) = require_confirm(req.confirm.as_deref(), CONFIRM_LAN, LAN_WARNING) {
            return r;
        }
        if let Some(x) = tailscale_exit_node().await {
            return conflict(format!("Tailscale is using exit node {x}; clear it before routing LAN traffic through WARP"));
        }
    }
    let prev = st.policy;
    st.policy = req.mode;
    st.policy_changed_at = now_secs();
    if let Err(e) = save_state(&st) {
        return server(e);
    }
    let diff = match reconcile_rules(&st).await {
        Ok(d) => d,
        Err(e) => {
            // Roll the stored policy back and remove whatever was half-added.
            st.policy = prev;
            let _ = save_state(&st);
            let _ = reconcile_rules(&st).await;
            return server(format!("could not apply routing rules: {e}"));
        }
    };
    let action = tick(now_secs()).await;
    if (prev == Mode::Lan) != (req.mode == Mode::Lan) {
        // LAN traffic needs its addresses translated on the way into the tunnel.
        let _ = crate::dataplane::firewall_nft::reapply_live_firewall().await;
    }
    let fo = failover::is_active();
    emit(
        EventKind::Vpn,
        if req.mode == Mode::Lan || (fo && prev == Mode::Lan) { Severity::Warning } else { Severity::Info },
        format!("WARP routing: {} → {}", prev.as_str(), req.mode.as_str()),
        serde_json::json!({ "from": prev.as_str(), "to": req.mode.as_str(), "failoverActive": fo }),
    );
    audit(&ctx, format!("vpn: WARP routing {} -> {} (failover active: {fo})", prev.as_str(), req.mode.as_str()));
    let rt = super::runtime();
    ok(serde_json::json!({
        "status": "ok",
        "mode": req.mode,
        "rulesChanged": !diff.is_empty(),
        "routeAction": format!("{action:?}"),
        "usable": rt.usable,
        "failoverActive": fo,
        "warning": (fo && req.mode == Mode::Lan).then_some("Upstream failover is active right now; its traffic now exits through Cloudflare."),
    }))
}

// ── remove ──────────────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoveReq {
    #[serde(default)]
    confirm: Option<String>,
    #[serde(default)]
    delete_account: bool,
}

pub async fn post_remove(
    State(ctx): State<HttpCtx>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let req: RemoveReq = match super::parse_optional_json(&headers, &body) {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    if let Err(r) = require_confirm(
        req.confirm.as_deref(),
        CONFIRM_REMOVE,
        "Removes the WARP interface, its firewall zone and the routing rules; traffic goes back to the plain cellular path.",
    ) {
        return r;
    }
    let _g = mutate_lock().await;
    if crate::dataplane::firewall_nft::pending_revert_status().pending {
        return conflict("A firewall change is waiting for confirmation on the Firewall page; confirm or revert it first");
    }
    let mut st = load_state();
    st.policy = Mode::Off;
    let _ = save_state(&st);
    let mut errors: Vec<String> = Vec::new();
    if let Err(e) = reconcile_rules(&st).await {
        errors.push(e);
    }
    let table = st.table.to_string();
    let _ = run("ip", &["-4", "route", "flush", "table", &table], ExecOpts::new(5, KIB)).await;
    let _ = run("ip", &["-6", "route", "flush", "table", &table], ExecOpts::new(5, KIB)).await;
    if let Err(e) = apply_wg_interface_down().await {
        errors.push(e);
    }
    let _ = std::fs::remove_file(super::etc_cellcore_path("warp.json"));
    if let Err(e) = crate::dataplane::firewall_nft::reapply_live_firewall().await {
        errors.push(format!("firewall: {e}"));
    }
    st.installed = false;
    if req.delete_account {
        errors.extend(unregister(device_credentials(&st)).await.err());
        let _ = std::fs::remove_file(account_file());
        let _ = std::fs::remove_file(profile_file());
        st.kind = None;
        st.teams = None;
        st.teams_private_key.clear();
    }
    let _ = save_state(&st);
    let _ = tick(now_secs()).await;
    audit(&ctx, format!("vpn: WARP removed (account deleted: {})", req.delete_account));
    ok(serde_json::json!({ "status": "ok", "errors": errors }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_warp_wg_config_at_0600_json() {
        use std::os::unix::fs::PermissionsExt;
        let sbx = crate::paths::TestSandbox::new("warp-wg-json");
        let cfg = WarpWgConfig {
            private_key: "secret-key".into(),
            address_v4: "172.16.0.2/32".into(),
            address_v6: Some("2606:4700:110:8a36::2/128".into()),
            mtu: 1280,
            fwmark: policy::BYPASS_MARK,
            peer_public_key: "peer-pub".into(),
            endpoint_host: "engage.cloudflareclient.com".into(),
            endpoint_port: 2408,
            keepalive: 25,
            autostart: true,
        };
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            save_wg_config(&cfg).unwrap();
            assert_eq!(load_wg_config(), cfg);
            let p = crate::paths::p(WARP_WG_CONFIG_PATH);
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "/etc/cellcore/warp.json must be 0600");
        });
    }

    #[test]
    fn warp_ipv6_policy_rules_and_leak_prevention() {
        let mut st = WarpState::default();
        assert!(plan_rules_v6(&st).is_empty());
        assert_eq!(warp_v6_route_decision(Mode::Off, None), WarpV6RouteMode::Off);

        st.policy = Mode::Modem;
        let r_modem = plan_rules_v6(&st);
        assert!(r_modem.iter().any(|(_, t)| t.contains("fwmark 0x1000000/0x1000000 goto 1415")));
        assert!(r_modem.iter().any(|(_, t)| t == "from all to fe80::/10 goto 1415"));
        assert!(r_modem.iter().any(|(_, t)| t == "from all to fc00::/7 goto 1415"));
        assert!(r_modem.iter().any(|(_, t)| t == "from all iif lo lookup 51820"));
        assert!(!r_modem.iter().any(|(_, t)| t.contains("br-lan")));

        st.policy = Mode::Lan;
        let r_lan = plan_rules_v6(&st);
        assert!(r_lan.iter().any(|(_, t)| t == "from all iif br-lan lookup 51820"));
        assert_eq!(
            warp_v6_route_decision(Mode::Lan, Some("2606:4700::2/128")),
            WarpV6RouteMode::Tunnel
        );
        assert_eq!(
            warp_v6_route_decision(Mode::Lan, None),
            WarpV6RouteMode::BlockLeak
        );
        assert_eq!(
            warp_v6_route_decision(Mode::Lan, Some("")),
            WarpV6RouteMode::BlockLeak
        );
    }

    #[test]
    fn wg_device_info_converts_to_wg_dump() {
        let (_, dev_pub) = wg_netlink::generate_keypair();
        let (_, peer_pub) = wg_netlink::generate_keypair();
        let dev = WgDeviceInfo {
            ifindex: 9,
            ifname: "warp".into(),
            public_key: Some(dev_pub),
            listen_port: 51820,
            fwmark: policy::BYPASS_MARK,
            peers: vec![wg_netlink::WgPeerInfo {
                public_key: peer_pub,
                preshared_key: None,
                endpoint: Some("162.159.192.1:2408".parse().unwrap()),
                persistent_keepalive: 25,
                last_handshake_sec: 1_763_450_000,
                last_handshake_nsec: 0,
                rx_bytes: 1_048_576,
                tx_bytes: 524_288,
                allowed_ips: vec![WgAllowedIp::parse_cidr("0.0.0.0/0").unwrap()],
            }],
        };
        let dump = wg_device_to_dump(&dev);
        assert_eq!(dump.public_key, key_to_base64(&dev_pub));
        assert_eq!(dump.fwmark.as_deref(), Some("0x1000000"));
        assert_eq!(dump.peers.len(), 1);
        assert_eq!(dump.peers[0].endpoint.as_deref(), Some("162.159.192.1:2408"));
        assert_eq!(dump.peers[0].latest_handshake, 1_763_450_000);
        assert_eq!(dump.peers[0].rx_bytes, 1_048_576);
    }

    #[test]
    fn warp_monitor_skips_route_subprocess_spam_when_off_down_or_steady() {
        // Off + no installed route -> never poll `ip route`.
        assert!(!tick_needs_route_poll(Mode::Off, false, false, false, 0));
        // Off + residual route -> MUST poll to withdraw.
        assert!(tick_needs_route_poll(Mode::Off, false, false, true, 1));
        // Enabled + tunnel down + no route -> skip `ip route`.
        assert!(!tick_needs_route_poll(Mode::Modem, false, false, false, 0));
        // Transition to usable without route -> poll immediately to install.
        assert!(tick_needs_route_poll(Mode::Modem, true, false, false, 1));
        // Transition to unusable with route -> poll immediately to withdraw.
        assert!(tick_needs_route_poll(Mode::Modem, false, true, true, 1));
        // Steady healthy state -> only poll every 6th tick (~30 s).
        assert!(tick_needs_route_poll(Mode::Lan, true, true, true, 0));
        assert!(!tick_needs_route_poll(Mode::Lan, true, true, true, 1));
        assert!(!tick_needs_route_poll(Mode::Lan, true, true, true, 5));
        assert!(tick_needs_route_poll(Mode::Lan, true, true, true, 6));
    }
}
