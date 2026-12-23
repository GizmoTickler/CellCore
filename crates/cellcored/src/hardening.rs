//! Live security posture audit, safe one-click hardening actions, and
//! `cellctl security <audit|harden>` CLI.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::Duration,
};

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{
    http::HttpCtx,
    reconcile::USB_DISABLED_MARKER,
    state::AppState,
    proc_exec::run_cmd_blocking_timeout,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityCheck {
    pub id: String,
    pub title: String,
    pub status: String, // "pass" | "warn" | "fail"
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_action: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAuditReport {
    pub score_pct: u8,
    pub passed: usize,
    pub total: usize,
    pub checks: Vec<SecurityCheck>,
    /// Fix actions that `harden_all` never applies; a client must not offer its
    /// "harden everything" control just because one of these is outstanding.
    pub opt_in_actions: &'static [&'static str],
}

/// Fix actions that are only ever applied on their own explicit request, never by
/// `harden_all`: each can cut off access (WAN default deny reloads the firewall on the
/// backup WAN, key-only SSH locks out password users, the USB lock removes the gadget).
pub const HARDEN_OPT_IN_ACTIONS: &[&str] = &[
    "wan_default_deny",
    "dropbear_key_only",
    "lock_usb",
    "unlock_usb",
    "regenerate_ssh_host_keys",
];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HardenReq {
    pub action: String,
}

const HARDENED_SYSCTLS: &[(&str, &str)] = &[
    ("/proc/sys/kernel/kptr_restrict", "2"),
    ("/proc/sys/kernel/dmesg_restrict", "1"),
    ("/proc/sys/kernel/randomize_va_space", "2"),
    ("/proc/sys/net/ipv4/tcp_syncookies", "1"),
    ("/proc/sys/net/ipv4/conf/all/rp_filter", "2"),
    ("/proc/sys/net/ipv4/conf/default/rp_filter", "2"),
    ("/proc/sys/net/ipv4/conf/all/accept_redirects", "0"),
    ("/proc/sys/net/ipv4/conf/default/accept_redirects", "0"),
    ("/proc/sys/net/ipv4/conf/all/send_redirects", "0"),
    ("/proc/sys/net/ipv4/conf/all/accept_source_route", "0"),
    ("/proc/sys/net/ipv6/conf/all/accept_redirects", "0"),
    ("/proc/sys/net/ipv6/conf/all/accept_source_route", "0"),
];

const SENSITIVE_FILES: &[&str] = &[
    "/etc/cellcore/api_tokens.json",
    "/etc/cellcore/acme.json",
    "/etc/cellcore/settings.json",
    "/etc/cellcore/tower_finder.json",
    "/etc/cellcore/dataplane.json",
    "/etc/cellcore/observability.json",
    "/etc/msmtprc",
    "/etc/cellcore/vpn/",
    "/etc/cellcore/warp.json",
    "/etc/cellcore/wireguard.json",
    "/etc/cellcore/totp.json",
    "/etc/cloudflared/token",
    "/etc/ssl/acme/privkey.pem",
    "/etc/cellcore/tls/key.pem",
    "/etc/dropbear/authorized_keys",
    "/etc/dropbear/dropbear_ed25519_host_key",
    "/etc/dropbear/dropbear_rsa_host_key",
];

fn read_proc_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(crate::paths::p(path))
        .ok()
        .map(|s| s.trim().to_string())
}

/// Parse `/proc/net/tcp` or `/proc/net/tcp6` and report whether any socket is
/// in `TCP_LISTEN` (`0A`) on `port`, plus whether it is bound to a wildcard address.
pub(crate) fn inspect_proc_net_tcp_port(body: &str, port: u16) -> (bool, bool) {
    let mut listening = false;
    let mut wildcard = false;
    for line in body.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let _sl = cols.next();
        let Some(local) = cols.next() else { continue };
        let _rem = cols.next();
        let Some(state) = cols.next() else { continue };
        if !state.eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((ip_hex, port_hex)) = local.split_once(':') else {
            continue;
        };
        if u16::from_str_radix(port_hex, 16).ok() == Some(port) {
            listening = true;
            if ip_hex.bytes().all(|b| b == b'0') {
                wildcard = true;
            }
        }
    }
    (listening, wildcard)
}

/// Check live `/proc/net/tcp` and `/proc/net/tcp6` for a listening socket on `port`.
/// Returns `None` if neither proc file can be read.
pub fn probe_tcp_port_listener(port: u16) -> Option<(bool, bool)> {
    let mut found_file = false;
    let mut listening = false;
    let mut wildcard = false;
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(body) = fs::read_to_string(crate::paths::p(path)) {
            found_file = true;
            let (l, w) = inspect_proc_net_tcp_port(&body, port);
            listening |= l;
            wildcard |= w;
        }
    }
    if found_file {
        Some((listening, wildcard))
    } else {
        None
    }
}

/// Sanitize a UCI TCP port string strictly to integer `1..=65535`, falling back
/// to `22` on empty, non-numeric, signed, or out-of-range values.
#[allow(dead_code)]
pub fn sanitize_tcp_port(raw: Option<&str>) -> u16 {
    raw.map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p >= 1)
        .unwrap_or(22)
}

pub fn dropbear_configured_port() -> u16 {
    let p = crate::admin::access::load_ssh_config().port;
    if p >= 1 { p } else { 22 }
}

const NFT_SSH_LAN_PATH: &str = "/etc/nftables.d/25-cellcore-ssh-lan.nft";
const FIREWALL_USER_PATH: &str = "/etc/firewall.user";
const FW_USER_SSH_BEGIN: &str = "# cellcore-ssh-wan-guard-begin";
const FW_USER_SSH_END: &str = "# cellcore-ssh-wan-guard-end";

fn run_hardening_cmd(prog: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    let resolved = crate::paths::program(prog);
    run_cmd_blocking_timeout(&resolved, args, timeout)
}

fn run_hardening_cmd_stdin(
    prog: &str,
    args: &[&str],
    stdin_data: &str,
    timeout: Duration,
) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::process::Stdio;
    let resolved = crate::paths::program(prog);
    let mut child = std::process::Command::new(&resolved)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("exec {prog}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_data.as_bytes());
    }
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stdout.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = std::time::Instant::now() + timeout;
    let mut nap_step = 0u32;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(crate::proc_exec::child_poll_nap(&mut nap_step)),
            Err(e) => return Err(format!("wait {prog}: {e}")),
        }
    };
    let out = String::from_utf8_lossy(&out_reader.join().unwrap_or_default()).to_string();
    let err = String::from_utf8_lossy(&err_reader.join().unwrap_or_default()).to_string();
    match status {
        None => Err(format!("{prog} timed out after {}ms", timeout.as_millis())),
        Some(st) if st.success() => Ok(out),
        Some(st) => {
            let msg = if err.trim().is_empty() { out.trim() } else { err.trim() };
            Err(format!("{prog} exited {:?}: {msg}", st.code()))
        }
    }
}

/// Live security posture parsed from `nft list chain inet cellcore input`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CellcoreInputPosture {
    pub present: bool,
    pub wan_mgmt_lock: bool,
    pub wan_default_drop: bool,
    pub policy_drop: bool,
    pub dropped_tcp_ports: Vec<u16>,
}

fn parse_nft_port_token(tok: &str) -> Option<u16> {
    let clean = tok.trim().trim_matches(|c: char| matches!(c, ',' | '{' | '}' | ';'));
    match clean {
        "ssh" => Some(22),
        "http" => Some(80),
        "https" => Some(443),
        other => other.parse::<u16>().ok().filter(|&p| p >= 1),
    }
}

fn extract_nft_tcp_dport_ports(line: &str) -> Vec<u16> {
    let body = line.split(" comment ").next().unwrap_or(line);
    let body = body.split(" # handle").next().unwrap_or(body);
    let Some(pos) = body.find("tcp dport ") else {
        return Vec::new();
    };
    let after = body[pos + "tcp dport ".len()..].trim_start();
    let mut ports = Vec::new();
    if let Some(set_rest) = after.strip_prefix('{') {
        let inside = set_rest.split('}').next().unwrap_or(set_rest);
        for tok in inside.split(|c: char| c.is_whitespace() || c == ',') {
            if let Some(p) = parse_nft_port_token(tok)
                && !ports.contains(&p)
            {
                ports.push(p);
            }
        }
    } else if let Some(tok) = after.split_whitespace().next()
        && let Some(p) = parse_nft_port_token(tok)
    {
        ports.push(p);
    }
    ports
}

/// Parse `nft list chain inet cellcore input` into [`CellcoreInputPosture`].
/// Requires `table inet cellcore`, `chain input`, and `hook input` so listings
/// from `table inet fw4` are never misclassified as `table inet cellcore`.
pub(crate) fn parse_cellcore_input_chain(chain_text: &str) -> CellcoreInputPosture {
    if !(chain_text.contains("table inet cellcore")
        && chain_text.contains("chain input")
        && chain_text.contains("hook input"))
    {
        return CellcoreInputPosture::default();
    }
    let mut posture = CellcoreInputPosture {
        present: true,
        policy_drop: chain_text.contains("policy drop"),
        ..Default::default()
    };
    for line in chain_text.lines() {
        if !nft_line_matches_cellular_input(line) {
            continue;
        }
        let body = line.split(" comment ").next().unwrap_or(line);
        let body = body.split(" # handle").next().unwrap_or(body);
        let has_drop_verdict = body
            .split_whitespace()
            .last()
            .is_some_and(|v| matches!(v, "drop" | "reject"));
        if !has_drop_verdict {
            continue;
        }
        let residue = nft_rule_residue(line);
        if matches!(residue.as_slice(), ["drop"] | ["reject"])
            || line.contains("cellcore:wan-default-drop")
        {
            posture.wan_default_drop = true;
            continue;
        }
        let ports = extract_nft_tcp_dport_ports(line);
        if !ports.is_empty() {
            if line.contains("cellcore:wan-mgmt-lock") {
                posture.wan_mgmt_lock = true;
            }
            for p in ports {
                if !posture.dropped_tcp_ports.contains(&p) {
                    posture.dropped_tcp_ports.push(p);
                }
            }
        }
    }
    posture
}

fn live_cellcore_input_posture() -> Option<CellcoreInputPosture> {
    let out = run_hardening_cmd(
        "nft",
        &["list", "chain", "inet", "cellcore", "input"],
        Duration::from_secs(2),
    )
    .ok()?;
    let posture = parse_cellcore_input_chain(&out);
    posture.present.then_some(posture)
}

fn sync_cellcore_firewall_blocking(
    cfg: &crate::dataplane::firewall_nft::FirewallConfig,
) -> Result<(), String> {
    crate::dataplane::firewall_nft::validate_firewall_config(cfg)?;
    let rt = crate::dataplane::firewall_nft::current_runtime_context();
    let script = crate::dataplane::firewall_nft::render_nft_ruleset(cfg, rt);
    run_hardening_cmd_stdin("nft", &["-c", "-f", "-"], &script, Duration::from_secs(10))
        .map_err(|e| format!("nft dry-run validation failed: {e}"))?;
    run_hardening_cmd_stdin("nft", &["-f", "-"], &script, Duration::from_secs(10))
        .map_err(|e| format!("nft atomic apply failed: {e}"))?;
    crate::dataplane::firewall_nft::save_firewall_config(cfg)?;
    Ok(())
}

/// TCP ports explicitly dropped on inbound cellular WAN interfaces (`rmnet+`, `wwan+`):
/// Dropbear's configured SSH port plus HTTP (80) and HTTPS (443).
pub(crate) fn wan_guarded_tcp_ports(ssh_port: u16) -> Vec<u16> {
    let mut ports = vec![ssh_port];
    for p in [80u16, 443u16] {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports
}

/// Comment on the terminal drop rule of the default-deny guard.
const WAN_DENY_MARKER: &str = "cellcore: WAN default deny";
/// Present only when the owner switched the cellular-WAN guard back to port
/// mode (`wan_default_deny_off`). Default deny is the default: the daemon at
/// every boot (normal and safe mode) and `dropbear-lan-watchdog` install it
/// unless this file exists.
pub const WAN_DENY_OFF_MARKER: &str = "/etc/cellcore/wan_default_deny.off";
/// Marker for "re-apply the hardened sysctls at every boot".
pub const HARDENED_SYSCTLS_MARKER: &str = "/etc/cellcore/hardened_sysctls";
const DROPBEAR_AUTHORIZED_KEYS: &str = "/etc/dropbear/authorized_keys";

/// The fw4 include holding the cellular-WAN input guard (hook `input`,
/// priority -5, so it runs before fw4's own input chain).
///
/// Port mode drops TCP to SSH/80/443 arriving on `rmnet*`/`wwan*`.
/// Default-deny mode (the default) accepts, on those interfaces, only:
///
/// * replies: `ct state established,related` (this also covers ICMP errors
///   about the modem's own flows);
/// * the ICMP errors path-MTU discovery and error reporting need, IPv4
///   `destination-unreachable` (includes fragmentation-needed),
///   `time-exceeded`, `parameter-problem`, and IPv6 `destination-unreachable`,
///   `packet-too-big`, `time-exceeded`, `parameter-problem`;
/// * IPv6 router advertisements and neighbour solicitation/advertisement,
///   which the carrier's IPv6 (SLAAC, address resolution) uses;
/// * DHCPv6 replies to the client: UDP from port 547 to port 546;
///
/// and drops everything else: echo requests, MLD, unsolicited TCP/UDP to any
/// port, DHCPv4, IPsec, anything that is not a reply.
///
/// An `accept` here only ends this chain: the packet still goes through fw4's
/// own input chain, which may drop it. So on a firewall whose fw4 already
/// drops unsolicited WAN input (production: policy drop, rmnet in no zone),
/// the guard changes nothing except closing what fw4 itself would let in
/// (an enabled `Allow-*` rule, a WAN zone with input ACCEPT). The chain hooks
/// `input` only, so forwarded LAN traffic and IP Passthrough are not affected.
pub(crate) fn build_wan_guard_nft_chain(ssh_port: u16, default_deny: bool) -> String {
    const WAN: &str = "iifname { \"rmnet*\", \"wwan*\" }";
    let mut s = String::from(
        "chain cellcore_ssh_wan_guard {\n\ttype filter hook input priority -5; policy accept;\n",
    );
    for port in wan_guarded_tcp_ports(ssh_port) {
        let label = match port {
            80 if port != ssh_port => "block WAN HTTP",
            443 if port != ssh_port => "block WAN HTTPS",
            _ => "block WAN SSH",
        };
        s.push_str(&format!(
            "\t{WAN} tcp dport {port} drop comment \"cellcore: {label}\"\n"
        ));
    }
    if default_deny {
        s.push_str(&format!(
            "\t{WAN} ct state established,related accept comment \"cellcore: WAN replies\"\n\
             \t{WAN} icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} accept comment \"cellcore: WAN ICMP errors\"\n\
             \t{WAN} icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept comment \"cellcore: WAN ICMPv6 errors and ND\"\n\
             \t{WAN} meta nfproto ipv6 udp sport 547 udp dport 546 accept comment \"cellcore: WAN DHCPv6 client\"\n\
             \t{WAN} drop comment \"{WAN_DENY_MARKER}\"\n"
        ));
    }
    s.push_str("}\n");
    s
}

/// Whether the guard should be in default-deny mode: always, unless the
/// owner opted out.
pub(crate) fn wan_default_deny_configured() -> bool {
    !Path::new(&crate::paths::p(WAN_DENY_OFF_MARKER)).exists()
}

/// The rules of a guard chain, one per line, in a form that both
/// `nft list chain` output and [`build_wan_guard_nft_chain`] reduce to:
/// indentation, counters and rule handles removed, nft's
/// `priority filter - 5` written as `priority -5`. The boot watchdog's
/// `normalise_wan_guard` does the same in shell.
pub(crate) fn normalise_wan_guard_rules(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| {
            let mut l = l.trim().to_string();
            if let Some(i) = l.find(" # handle ") {
                l.truncate(i);
            }
            if let Some(i) = l.find(" counter packets ") {
                let rest = &l[i + " counter packets ".len()..];
                let mut toks = rest.splitn(4, ' ');
                let (_, b, _, tail) = (toks.next(), toks.next(), toks.next(), toks.next());
                if b == Some("bytes") {
                    l = format!("{}{}", &l[..i], tail.map(|t| format!(" {t}")).unwrap_or_default());
                }
            }
            l.replace("priority filter - 5;", "priority -5;")
        })
        .filter(|l| !(l.is_empty() || l == "}" || l.starts_with("table ") || l.starts_with("chain ")))
        .collect()
}

/// Whether the running kernel holds exactly the guard `body` describes.
/// `None` when nftables or fw4's table cannot be read (nothing to compare).
fn live_wan_guard_matches(body: &str) -> Option<bool> {
    run_hardening_cmd("nft", &["list", "table", "inet", "fw4"], Duration::from_secs(5)).ok()?;
    let live = run_hardening_cmd(
        "nft",
        &["list", "chain", "inet", "fw4", "cellcore_ssh_wan_guard"],
        Duration::from_secs(5),
    )
    .unwrap_or_default();
    Some(!live.trim().is_empty() && normalise_wan_guard_rules(&live) == normalise_wan_guard_rules(body))
}

/// Write the guard include if it differs, check it with `fw4 check`, and
/// reload fw4. A refused include is replaced by the previous file (or
/// removed), so a bad include can never stop fw4 from loading.
///
/// When the include is already current, the running chain is compared rule
/// by rule with it (not by a marker comment); a missing, partial, edited or
/// stale chain makes fw4 reload the include.
fn install_wan_guard_include(body: &str) -> Result<bool, String> {
    if let Some(cc) = live_cellcore_input_posture()
        && cc.wan_mgmt_lock
        && (cc.wan_default_drop || !wan_default_deny_configured())
    {
        return Ok(false);
    }
    let mapped = crate::paths::p(NFT_SSH_LAN_PATH);
    let previous = fs::read_to_string(&mapped).ok();
    if previous.as_deref() == Some(body) {
        if live_wan_guard_matches(body) != Some(false) {
            return Ok(false);
        }
        run_hardening_cmd("fw4", &["reload"], Duration::from_secs(30))
            .map_err(|e| format!("fw4 reload to restore the WAN guard chain failed ({e})"))?;
        crate::dataplane::request_native_firewall_heal();
        return Ok(true);
    }
    let restore = || match previous.as_deref() {
        Some(prev) => {
            let _ = crate::state::atomic_write(Path::new(NFT_SSH_LAN_PATH), prev.as_bytes(), 0o644);
        }
        None => {
            let _ = fs::remove_file(&mapped);
        }
    };
    crate::state::atomic_write(Path::new(NFT_SSH_LAN_PATH), body.as_bytes(), 0o644)?;
    if let Err(e) = run_hardening_cmd("fw4", &["check"], Duration::from_secs(30)) {
        restore();
        return Err(format!("fw4 rejected the WAN guard rules ({e}); previous rules kept"));
    }
    if let Err(e) = run_hardening_cmd("fw4", &["reload"], Duration::from_secs(30)) {
        restore();
        let _ = run_hardening_cmd("fw4", &["reload"], Duration::from_secs(30));
        crate::dataplane::request_native_firewall_heal();
        return Err(format!("fw4 reload failed ({e}); previous rules restored"));
    }
    crate::dataplane::request_native_firewall_heal();
    Ok(true)
}

/// What a `cellcore_ssh_wan_guard` chain listing actually enforces on cellular interfaces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WanGuardPosture {
    /// A rule drops everything arriving on a cellular interface (no further match).
    pub default_deny: bool,
    /// TCP destination ports dropped individually.
    pub dropped_tcp_ports: Vec<String>,
}

fn nft_line_matches_cellular_input(line: &str) -> bool {
    crate::dataplane::nft_rule_ifname_patterns(line, "iifname").iter().any(|p| {
        ["rmnet_data0", "wwan0"]
            .iter()
            .any(|ifc| crate::dataplane::nft_ifname_pattern_matches(p, ifc))
    })
}

/// Tokens of a rule after its interface match, counters and comment are removed.
fn nft_rule_residue(line: &str) -> Vec<&str> {
    let body = line.split(" comment ").next().unwrap_or(line);
    let body = body.split(" # handle").next().unwrap_or(body);
    let mut out = Vec::new();
    let mut toks = body.split_whitespace().peekable();
    while let Some(t) = toks.next() {
        match t {
            "iifname" => {
                if toks.peek() == Some(&"{") {
                    for inner in toks.by_ref() {
                        if inner == "}" {
                            break;
                        }
                    }
                } else {
                    toks.next();
                }
            }
            "counter" => {}
            "packets" | "bytes" => {
                toks.next();
            }
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn classify_wan_guard_chain(chain_text: &str) -> WanGuardPosture {
    let mut posture = WanGuardPosture::default();
    for line in chain_text.lines() {
        if !nft_line_matches_cellular_input(line) {
            continue;
        }
        let residue = nft_rule_residue(line);
        match residue.as_slice() {
            ["drop"] | ["reject"] => posture.default_deny = true,
            ["tcp", "dport", port, "drop"] | ["tcp", "dport", port, "reject"] => {
                posture.dropped_tcp_ports.push((*port).to_string());
            }
            _ => {}
        }
    }
    posture
}

/// Listening sockets bound to every address, parsed from `/proc/net/{tcp,tcp6,udp,udp6}`
/// text: `(is_udp, port)`, sorted and de-duplicated. TCP rows count in state LISTEN
/// (`0A`); UDP rows when unconnected (remote port 0). Sockets bound to one address
/// (loopback, the LAN bridge) are not reported.
pub(crate) fn parse_wildcard_listeners(proc_text: &str, is_udp: bool) -> Vec<(bool, u16)> {
    let mut out = Vec::new();
    for line in proc_text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let (Some((laddr, lport)), Some((_, rport))) = (f[1].rsplit_once(':'), f[2].rsplit_once(':')) else {
            continue;
        };
        let wildcard = !laddr.is_empty() && laddr.bytes().all(|b| b == b'0');
        let listening = if is_udp {
            u16::from_str_radix(rport, 16) == Ok(0)
        } else {
            f[3].eq_ignore_ascii_case("0A")
        };
        if !wildcard || !listening {
            continue;
        }
        if let Ok(port) = u16::from_str_radix(lport, 16)
            && port != 0
        {
            out.push((is_udp, port));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Wildcard listeners on this system that the port-mode guard does not drop, as
/// `tcp/53`-style labels (at most 16, then a count of the rest).
fn unguarded_wildcard_listeners(dropped_tcp_ports: &[String]) -> Vec<String> {
    let mut all = Vec::new();
    for (file, is_udp) in [("tcp", false), ("tcp6", false), ("udp", true), ("udp6", true)] {
        if let Ok(text) = fs::read_to_string(crate::paths::p(&format!("/proc/net/{file}"))) {
            all.extend(parse_wildcard_listeners(&text, is_udp));
        }
    }
    all.sort_unstable();
    all.dedup();
    let mut labels: Vec<String> = all
        .into_iter()
        .filter(|(is_udp, port)| *is_udp || !dropped_tcp_ports.iter().any(|p| p == &port.to_string()))
        .map(|(is_udp, port)| format!("{}/{port}", if is_udp { "udp" } else { "tcp" }))
        .collect();
    if labels.len() > 16 {
        let rest = labels.len() - 16;
        labels.truncate(16);
        labels.push(format!("and {rest} more"));
    }
    labels
}

/// What fw4's own `input` chain does with packets arriving on `iface`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fw4InputVerdict {
    /// Handed to this zone chain (`input_<zone>`), whose own tail decides.
    Zone(String),
    /// Not in any zone and the chain's default drops or rejects.
    DefaultDrop,
    /// Not in any zone and the chain's default accepts.
    DefaultAccept,
    Unknown,
}

pub(crate) fn fw4_input_verdict_for_iface(input_chain: &str, iface: &str) -> Fw4InputVerdict {
    if !input_chain.contains("hook input") {
        return Fw4InputVerdict::Unknown;
    }
    for line in input_chain.lines() {
        let matches_iface = crate::dataplane::nft_rule_ifname_patterns(line, "iifname")
            .iter()
            .any(|p| crate::dataplane::nft_ifname_pattern_matches(p, iface));
        if !matches_iface {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if let Some(pos) = toks.iter().position(|t| *t == "jump" || *t == "goto")
            && let Some(target) = toks.get(pos + 1)
            && target.starts_with("input_")
        {
            return Fw4InputVerdict::Zone((*target).to_string());
        }
    }
    let default_drop = input_chain.contains("policy drop")
        || input_chain
            .lines()
            .any(|l| matches!(l.trim().split(" comment ").next().map(str::trim), Some("jump handle_reject") | Some("drop") | Some("reject")));
    if default_drop {
        Fw4InputVerdict::DefaultDrop
    } else {
        Fw4InputVerdict::DefaultAccept
    }
}

/// Whether an fw4 zone input chain ends by dropping or rejecting what it did not accept.
pub(crate) fn fw4_zone_chain_drops(zone_chain: &str) -> bool {
    zone_chain
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty() && *l != "}")
        .is_some_and(|last| {
            let toks: Vec<&str> = last.split_whitespace().collect();
            matches!(toks.as_slice(), ["jump", t, ..] if t.starts_with("drop_from_") || t.starts_with("reject_from_"))
                || matches!(toks.first(), Some(&"drop") | Some(&"reject"))
        })
}

/// Switch the cellular-WAN input guard between default-deny mode (the
/// default) and port mode. Uses `table inet cellcore` atomically whenever it
/// is active (OpenWrt and Yocto, zero `fw4` / `/etc/nftables.d` touches);
/// otherwise validates with `fw4 check` before reloading legacy fw4.
pub fn set_wan_default_deny(enable: bool) -> Result<String, String> {
    let port = dropbear_configured_port();
    let done = if enable {
        "Cellular WAN default deny enabled: unsolicited inbound traffic on rmnet*/wwan* is dropped (replies, ICMP errors, IPv6 RA/ND and DHCPv6 client allowed)"
    } else {
        "Cellular WAN default deny disabled: only SSH/HTTP/HTTPS are blocked on rmnet*/wwan*"
    };
    let marker = crate::paths::p(WAN_DENY_OFF_MARKER);
    let was_off = Path::new(&marker).exists();
    let set_marker = |off: bool| -> Result<(), String> {
        if off {
            crate::state::atomic_write(Path::new(WAN_DENY_OFF_MARKER), b"1\n", 0o600)
        } else {
            match fs::remove_file(&marker) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("remove {WAN_DENY_OFF_MARKER}: {e}")),
                _ => Ok(()),
            }
        }
    };
    if let Some(cc) = live_cellcore_input_posture() {
        let mut fw_cfg = crate::dataplane::firewall_nft::load_firewall_config();
        let already = fw_cfg.wan_default_drop == enable
            && fw_cfg.ssh_port == port
            && cc.wan_mgmt_lock
            && cc.wan_default_drop == enable
            && cc.dropped_tcp_ports.contains(&port);
        set_marker(!enable)?;
        if already {
            return Ok(format!("{done} (already in place)"));
        }
        fw_cfg.enabled = true;
        fw_cfg.wan_default_drop = enable;
        fw_cfg.ssh_port = port;
        return match sync_cellcore_firewall_blocking(&fw_cfg) {
            Ok(()) => Ok(done.into()),
            Err(e) => {
                let _ = set_marker(was_off);
                Err(e)
            }
        };
    }
    if !Path::new(&crate::paths::p("/etc/nftables.d")).exists() {
        return Err("WAN default deny needs table inet cellcore or fw4 (nftables); this firmware has neither".into());
    }
    let body = build_wan_guard_nft_chain(port, enable);
    set_marker(!enable)?;
    match install_wan_guard_include(&body) {
        Ok(true) => Ok(done.into()),
        Ok(false) => Ok(format!("{done} (already in place)")),
        Err(e) => {
            let _ = set_marker(was_off);
            Err(e)
        }
    }
}

pub(crate) fn update_firewall_user_ssh_guard(existing: &str, port: u16) -> String {
    let mut kept = Vec::new();
    let mut skipping = false;
    for line in existing.lines() {
        let t = line.trim();
        if t == FW_USER_SSH_BEGIN {
            skipping = true;
            continue;
        }
        if t == FW_USER_SSH_END {
            skipping = false;
            continue;
        }
        if !skipping {
            kept.push(line);
        }
    }
    let mut out = kept.join("\n");
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(FW_USER_SSH_BEGIN);
    out.push('\n');
    for bin in ["iptables", "ip6tables"] {
        for ifp in ["rmnet+", "wwan+"] {
            for p in wan_guarded_tcp_ports(port) {
                out.push_str(&format!(
                    "{bin} -C INPUT -i {ifp} -p tcp --dport {p} -j DROP 2>/dev/null || {bin} -I INPUT 1 -i {ifp} -p tcp --dport {p} -j DROP\n"
                ));
            }
        }
    }
    out.push_str(FW_USER_SSH_END);
    out.push('\n');
    out
}

pub(crate) fn has_wan_ssh_drop_rule(port: u16) -> bool {
    if let Some(cc) = live_cellcore_input_posture() {
        return cc.dropped_tcp_ports.contains(&port);
    }
    if let Ok(nft_out) = run_hardening_cmd(
        "nft",
        &["list", "chain", "inet", "fw4", "cellcore_ssh_wan_guard"],
        Duration::from_secs(2),
    ) {
        let want_num = format!("tcp dport {port} drop");
        let want_svc = (port == 22).then_some("tcp dport ssh drop");
        let port_matched =
            nft_out.contains(&want_num) || want_svc.is_some_and(|s| nft_out.contains(s));
        if port_matched && (nft_out.contains("rmnet") || nft_out.contains("wwan")) {
            return true;
        }
    }
    let has_ipt_port = |bin: &str| -> bool {
        let out = run_hardening_cmd(bin, &["-S", "INPUT"], Duration::from_secs(2))
            .unwrap_or_default();
        let needle = format!("--dport {port}");
        (out.contains("rmnet+") && out.contains(&needle) && out.contains("DROP"))
            || (out.contains("rmnet") && out.contains("MGW1_WAN_IN"))
    };
    has_ipt_port("iptables") && has_ipt_port("ip6tables")
}

/// Update live iptables/ip6tables rules, `/etc/nftables.d/25-cellcore-ssh-lan.nft`,
/// and fw3 `/etc/firewall.user` persistence when Dropbear's SSH port changes (or on harden).
pub fn sync_wan_ssh_drop_rules(old_port: Option<u16>, port: u16) {
    if let Some(old) = old_port
        && old != port
        && old != 80
        && old != 443
    {
        let old_s = old.to_string();
        for bin in ["iptables", "ip6tables"] {
            for ifp in ["rmnet+", "wwan+"] {
                let _ = run_hardening_cmd(
                    bin,
                    &["-D", "INPUT", "-i", ifp, "-p", "tcp", "--dport", &old_s, "-j", "DROP"],
                    Duration::from_secs(2),
                );
            }
        }
    }
    apply_wan_ssh_drop_rules(port);
}

fn apply_wan_ssh_drop_rules(port: u16) {
    // When atomic `table inet cellcore` is active, it is the single firewall
    // authority on both OpenWrt and Yocto: never invoke `fw4`, write
    // `/etc/nftables.d/*`, or install duplicate `iptables` rules.
    if let Some(cc) = live_cellcore_input_posture() {
        let want_deny = wan_default_deny_configured();
        if cc.wan_mgmt_lock
            && cc.dropped_tcp_ports.contains(&port)
            && (cc.wan_default_drop || !want_deny)
        {
            return;
        }
        let mut fw_cfg = crate::dataplane::firewall_nft::load_firewall_config();
        fw_cfg.enabled = true;
        fw_cfg.ssh_port = port;
        fw_cfg.wan_default_drop = want_deny;
        if let Err(e) = sync_cellcore_firewall_blocking(&fw_cfg) {
            eprintln!("cellcored: cellcore WAN guard sync: {e}");
        }
        return;
    }
    for p in wan_guarded_tcp_ports(port) {
        let p_str = p.to_string();
        for bin in ["iptables", "ip6tables"] {
            for ifp in ["rmnet+", "wwan+"] {
                let exists = run_hardening_cmd(
                    bin,
                    &["-C", "INPUT", "-i", ifp, "-p", "tcp", "--dport", &p_str, "-j", "DROP"],
                    Duration::from_secs(2),
                )
                .is_ok();
                if !exists {
                    let _ = run_hardening_cmd(
                        bin,
                        &["-I", "INPUT", "1", "-i", ifp, "-p", "tcp", "--dport", &p_str, "-j", "DROP"],
                        Duration::from_secs(2),
                    );
                }
            }
        }
    }
    if Path::new(&crate::paths::p("/etc/nftables.d")).exists() {
        // Default deny unless the owner opted out. The file is only written and
        // fw4 only reloaded when the rules actually change (a reload wipes
        // native-mode fw4 rules), and a refused include is rolled back.
        let deny = wan_default_deny_configured();
        let nft_rule = build_wan_guard_nft_chain(port, deny);
        if let Err(e) = install_wan_guard_include(&nft_rule) {
            eprintln!("cellcored: WAN guard: {e}");
            if deny {
                // Never leave the cellular WAN without at least the port guard.
                let _ = install_wan_guard_include(&build_wan_guard_nft_chain(port, false));
            }
        }
    }
    let fw_user_mapped = crate::paths::p(FIREWALL_USER_PATH);
    if Path::new(&fw_user_mapped).exists() {
        let existing = fs::read_to_string(&fw_user_mapped).unwrap_or_default();
        let updated = update_firewall_user_ssh_guard(&existing, port);
        if updated != existing {
            let _ = crate::state::atomic_write(Path::new(FIREWALL_USER_PATH), updated.as_bytes(), 0o644);
        }
    }
}

/// Evaluate whether SSH has `Interface` unset (boot-safe) while WAN SSH
/// is blocked at the firewall and SSH port is actively listening.
fn check_dropbear_lan_only() -> SecurityCheck {
    let ssh = crate::admin::access::load_ssh_config();
    let iface = ssh.interface;
    let port = if ssh.port >= 1 { ssh.port } else { 22 };
    let has_iface_lockout_risk = !iface.trim().is_empty();
    let live = probe_tcp_port_listener(port);
    let fw_guarded = has_wan_ssh_drop_rule(port);
    if has_iface_lockout_risk {
        return SecurityCheck {
            id: "dropbear_lan_only".into(),
            title: "SSH protected from WAN (boot-safe)".into(),
            status: "warn".into(),
            detail: format!(
                "Dropbear Interface='{}' risks OpenWrt BOOT=1 SSH skip — click Fix to switch to boot-safe firewall WAN block",
                iface.trim()
            ),
            fix_action: Some("dropbear_lan_only".into()),
        };
    }
    if matches!(live, Some((false, _))) {
        return SecurityCheck {
            id: "dropbear_lan_only".into(),
            title: "SSH protected from WAN (boot-safe)".into(),
            status: "fail".into(),
            detail: format!("Dropbear port {port} is NOT listening — click Fix to recover"),
            fix_action: Some("dropbear_lan_only".into()),
        };
    }
    if fw_guarded {
        SecurityCheck {
            id: "dropbear_lan_only".into(),
            title: "SSH protected from WAN (boot-safe)".into(),
            status: "pass".into(),
            detail: format!(
                "Dropbear Interface unset (boot-safe) · WAN port {port} blocked in firewall · listening"
            ),
            fix_action: None,
        }
    } else {
        SecurityCheck {
            id: "dropbear_lan_only".into(),
            title: "SSH protected from WAN (boot-safe)".into(),
            status: "warn".into(),
            detail: format!(
                "Dropbear listening on port {port}, but explicit rmnet/wwan SSH DROP rule not yet installed"
            ),
            fix_action: Some("dropbear_lan_only".into()),
        }
    }
}

fn is_known_ssh_key_type(tok: &str) -> bool {
    matches!(tok, "ssh-ed25519" | "ssh-rsa" | "ssh-dss")
        || tok.starts_with("ecdsa-sha2-")
        || tok.starts_with("sk-ssh-ed25519")
        || tok.starts_with("sk-ecdsa-sha2-")
}

fn is_valid_ssh_key_blob(tok: &str) -> bool {
    tok.len() >= 40
        && tok.starts_with("AAAA")
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// Split an `authorized_keys` line into `(options_prefix, key_type, key_blob)` while
/// respecting double-quoted option values (e.g. `command="/bin/echo hi there"`).
fn parse_authorized_key_line(line: &str) -> Option<(&str, &str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut i = 0usize;
    let mut tok_start: Option<usize> = None;
    let mut tokens: Vec<(usize, usize)> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            if tok_start.is_none() {
                tok_start = Some(i);
            }
            in_quotes = true;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            if let Some(s) = tok_start.take() {
                tokens.push((s, i));
            }
        } else if tok_start.is_none() {
            tok_start = Some(i);
        }
        i += 1;
    }
    if let Some(s) = tok_start {
        tokens.push((s, bytes.len()));
    }
    if in_quotes || tokens.len() < 2 {
        return None;
    }
    // Authorized keys syntax allows either:
    //   <key-type> <base64-blob> [comment]
    // or:
    //   <options> <key-type> <base64-blob> [comment]
    for &(idx_type, idx_blob) in &[(0usize, 1usize), (1usize, 2usize)] {
        let (Some(&(ts, te)), Some(&(bs, be))) = (tokens.get(idx_type), tokens.get(idx_blob)) else {
            continue;
        };
        let key_type = &trimmed[ts..te];
        let key_blob = &trimmed[bs..be];
        if is_known_ssh_key_type(key_type) && is_valid_ssh_key_blob(key_blob) {
            let opts = if idx_type == 0 {
                ""
            } else {
                trimmed[..ts].trim()
            };
            return Some((opts, key_type, key_blob));
        }
    }
    None
}

/// True when the SSH `authorized_keys` option prefix restricts the key from
/// opening an interactive login shell (e.g. `command="..."`, `no-pty`, or
/// `restrict` without an explicit `pty` override).
fn ssh_options_restrict_interactive_shell(opts: &str) -> bool {
    if opts.trim().is_empty() {
        return false;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in opts.chars() {
        if in_quotes {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_quotes = true;
                cur.push(ch);
            }
            ',' => {
                parts.push(cur.trim().to_ascii_lowercase());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_ascii_lowercase());
    }
    let has_forced_cmd = parts.iter().any(|p| p.starts_with("command="));
    let has_no_pty = parts.iter().any(|p| p == "no-pty");
    let has_restrict_no_pty = parts.iter().any(|p| p == "restrict") && !parts.iter().any(|p| p == "pty");
    has_forced_cmd || has_no_pty || has_restrict_no_pty
}

/// Returns `(interactive_shell_keys, restricted_keys)` in an `authorized_keys` file.
pub(crate) fn count_authorized_keys_detail(text: &str) -> (usize, usize) {
    let mut interactive = 0usize;
    let mut restricted = 0usize;
    for line in text.lines() {
        if let Some((opts, _, _)) = parse_authorized_key_line(line) {
            if ssh_options_restrict_interactive_shell(opts) {
                restricted += 1;
            } else {
                interactive += 1;
            }
        }
    }
    (interactive, restricted)
}

/// Number of usable **interactive shell** public keys in an `authorized_keys` file.
/// Keys with `command="..."`, `no-pty`, or `restrict` (without `pty`) are excluded
/// so disabling password SSH cannot lock out interactive shell access.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn count_valid_authorized_keys(text: &str) -> usize {
    count_authorized_keys_detail(text).0
}

fn dropbear_authorized_key_counts() -> (usize, usize) {
    fs::read_to_string(crate::paths::p(DROPBEAR_AUTHORIZED_KEYS))
        .map(|t| count_authorized_keys_detail(&t))
        .unwrap_or((0, 0))
}

fn check_dropbear_key_only() -> SecurityCheck {
    let ssh = crate::admin::access::load_ssh_config();
    let pw = if ssh.password_auth { "on" } else { "off" };
    let root_pw = if ssh.root_password_auth { "on" } else { "off" };
    let (interactive_keys, restricted_keys) = dropbear_authorized_key_counts();
    if !ssh.password_auth && !ssh.root_password_auth {
        SecurityCheck {
            id: "dropbear_key_only".into(),
            title: "SSH key-only authentication".into(),
            status: "pass".into(),
            detail: "PasswordAuth=off, RootPasswordAuth=off".into(),
            fix_action: None,
        }
    } else if interactive_keys > 0 {
        SecurityCheck {
            id: "dropbear_key_only".into(),
            title: "SSH key-only authentication".into(),
            status: "warn".into(),
            detail: format!("PasswordAuth={pw:?}, RootPasswordAuth={root_pw:?} (key-only recommended)"),
            fix_action: Some("dropbear_key_only".into()),
        }
    } else if restricted_keys > 0 {
        SecurityCheck {
            id: "dropbear_key_only".into(),
            title: "SSH key-only authentication".into(),
            status: "warn".into(),
            detail: format!(
                "PasswordAuth={pw:?}, RootPasswordAuth={root_pw:?}; {DROPBEAR_AUTHORIZED_KEYS} only has {restricted_keys} restricted/forced-command key(s) — add an interactive shell key before switching to key-only"
            ),
            fix_action: None,
        }
    } else {
        SecurityCheck {
            id: "dropbear_key_only".into(),
            title: "SSH key-only authentication".into(),
            status: "warn".into(),
            detail: format!(
                "PasswordAuth={pw:?}, RootPasswordAuth={root_pw:?}; no public key in {DROPBEAR_AUTHORIZED_KEYS} yet, add one before switching to key-only"
            ),
            fix_action: None,
        }
    }
}

/// Turn off SSH password logins. Refused unless at least one interactive shell
/// authorized key is installed (forced-command / `no-pty` keys do not count),
/// and rolled back if Dropbear does not come back listening.
pub fn set_dropbear_key_only() -> Result<String, String> {
    let (interactive_keys, restricted_keys) = dropbear_authorized_key_counts();
    if interactive_keys == 0 {
        let extra = if restricted_keys > 0 {
            format!(" ({restricted_keys} restricted/forced-command key(s) found, which do not grant interactive shell login)")
        } else {
            String::new()
        };
        return Err(format!(
            "refusing to disable SSH password login: {DROPBEAR_AUTHORIZED_KEYS} holds no usable public key for interactive shell access{extra} (add an interactive key first, otherwise SSH access is lost)"
        ));
    }
    let prev = crate::admin::access::load_ssh_config();
    let port = if prev.port >= 1 { prev.port } else { 22 };
    let mut next = prev.clone();
    next.password_auth = false;
    next.root_password_auth = false;
    crate::admin::access::sync_ssh_daemon_config(&next)?;
    let _ = restart_ssh();
    if probe_tcp_port_listener(port).is_some() && !wait_for_tcp_port_listening(port, 10, Duration::from_millis(250)) {
        let _ = crate::admin::access::sync_ssh_daemon_config(&prev);
        let _ = restart_ssh();
        return Err(format!(
            "Dropbear did not come back on port {port} with password login off; password login restored"
        ));
    }
    Ok(format!("SSH password login disabled ({interactive_keys} interactive authorized key(s) installed)"))
}

/// UCI sections of `uci show <config>` output: name -> (type, options). List
/// options keep their quoted words joined by spaces.
type UciSection = (String, String, Vec<(String, String)>);

fn parse_uci_show(text: &str) -> Vec<UciSection> {
    let mut out: Vec<UciSection> = Vec::new();
    for line in text.lines() {
        let Some((key, val)) = line.split_once('=') else { continue };
        let val = val.split('\'').filter(|w| !w.trim().is_empty()).collect::<Vec<_>>().join(" ");
        let mut parts = key.splitn(3, '.');
        let (_cfg, Some(sec)) = (parts.next(), parts.next()) else { continue };
        match parts.next() {
            None => out.push((sec.to_string(), val, Vec::new())),
            Some(opt) => {
                if let Some(entry) = out.iter_mut().find(|(n, _, _)| n == sec) {
                    entry.2.push((opt.to_string(), val));
                }
            }
        }
    }
    out
}

fn is_cellular_device(dev: &str) -> bool {
    dev.starts_with("rmnet") || dev.starts_with("wwan")
}

/// What in the fw4 configuration lets unsolicited traffic in from, or
/// through to, the cellular WAN. Empty means nothing does.
///
/// `uci_firewall` is `uci show firewall`; `uci_network` is `uci show network`
/// (to find interfaces whose device is `rmnet*`/`wwan*`); `forward_chain` is
/// `nft list chain inet fw4 forward`, `None` when it cannot be read.
///
/// Cellular zones are the stock `wan`/`wan_all` zones and any zone that
/// lists a cellular device or a network whose device is cellular. A finding
/// is: an enabled rule from such a zone (or from any zone, `src '*'`) with
/// target ACCEPT; such a zone with input or forward ACCEPT; or a forward
/// chain whose default is not drop/reject (the LAN's global IPv6 prefix and
/// anything forwarded from the cellular side rely on it).
pub(crate) fn fw4_wan_policy_findings(uci_firewall: &str, uci_network: &str, forward_chain: Option<&str>) -> Vec<String> {
    let mut findings = Vec::new();
    let cellular_networks: Vec<String> = parse_uci_show(uci_network)
        .into_iter()
        .filter(|(_, ty, opts)| {
            ty == "interface"
                && opts.iter().any(|(k, v)| (k == "device" || k == "ifname") && v.split_whitespace().any(is_cellular_device))
        })
        .map(|(name, _, _)| name)
        .collect();
    let fw = parse_uci_show(uci_firewall);
    let opt = |opts: &[(String, String)], k: &str| opts.iter().find(|(o, _)| o == k).map(|(_, v)| v.clone());
    let mut zones: Vec<String> = Vec::new();
    for (_, ty, opts) in &fw {
        if ty != "zone" {
            continue;
        }
        let Some(name) = opt(opts, "name") else { continue };
        let devices = opt(opts, "device").unwrap_or_default();
        let networks = opt(opts, "network").unwrap_or_default();
        let cellular = name == "wan" || name == "wan_all"
            || devices.split_whitespace().any(is_cellular_device)
            || networks.split_whitespace().any(|n| cellular_networks.iter().any(|c| c == n));
        if !cellular {
            continue;
        }
        for chain in ["input", "forward"] {
            if opt(opts, chain).is_some_and(|v| v.eq_ignore_ascii_case("ACCEPT")) {
                findings.push(format!("zone '{name}' has {chain} ACCEPT"));
            }
        }
        zones.push(name);
    }
    for (sec, ty, opts) in &fw {
        if ty != "rule" || opt(opts, "enabled").as_deref() == Some("0") {
            continue;
        }
        let Some(src) = opt(opts, "src") else { continue };
        if !(src == "*" || zones.contains(&src)) {
            continue;
        }
        if !opt(opts, "target").is_some_and(|t| t.eq_ignore_ascii_case("ACCEPT")) {
            continue;
        }
        let name = opt(opts, "name").unwrap_or_else(|| sec.clone());
        let what = if opt(opts, "dest").is_some() { "forwards" } else { "accepts input" };
        let proto = opt(opts, "proto").map(|p| format!(" {p}")).unwrap_or_default();
        let port = opt(opts, "dest_port").map(|p| format!(" port {p}")).unwrap_or_default();
        findings.push(format!("rule '{name}' {what}{proto}{port} from zone '{src}'"));
    }
    match forward_chain {
        Some(chain) if chain.contains("hook forward") => {
            let tail_drops = chain
                .lines()
                .map(|l| l.split(" comment ").next().unwrap_or(l).trim())
                .rfind(|l| !l.is_empty() && *l != "}")
                .is_some_and(|l| matches!(l, "jump handle_reject" | "drop" | "reject") || l.starts_with("reject "));
            if !chain.contains("policy drop") && !tail_drops {
                findings.push("the fw4 forward chain neither has policy drop nor ends in drop/reject".into());
            }
        }
        Some(_) => findings.push("the fw4 forward chain was not found".into()),
        None => {}
    }
    findings
}

/// Audit cellular WAN firewall policy from live nftables (`table inet cellcore`
/// first, with fallback inspection of `table inet fw4` forward chain). Zero `uci` calls.
fn check_wan_fw4_policy() -> SecurityCheck {
    let mk = |status: &str, detail: String| SecurityCheck {
        id: "wan_fw4_policy".into(),
        title: "Cellular WAN firewall zones and rules".into(),
        status: status.into(),
        detail,
        fix_action: None,
    };
    if let Ok(cc) = run_hardening_cmd("nft", &["list", "table", "inet", "cellcore"], Duration::from_secs(2))
        && cc.contains("table inet cellcore")
        && cc.contains("chain input")
        && cc.contains("chain forward")
    {
        let enforces_drop = cc.matches("policy drop").count() >= 2;
        if enforces_drop {
            return mk("pass", "Atomic table inet cellcore enforces WAN default-drop on input & forward".into());
        }
        return mk("warn", "table inet cellcore is present but does not enforce policy drop on input & forward".into());
    }
    let forward = run_hardening_cmd("nft", &["list", "chain", "inet", "fw4", "forward"], Duration::from_secs(2)).ok();
    let findings = fw4_wan_policy_findings("", "", forward.as_deref());
    if findings.is_empty() {
        let fwd = if forward.is_some() { "; the forward chain drops by default" } else { "" };
        return mk("pass", format!("No firewall rule accepts unsolicited traffic from the cellular WAN{fwd}"));
    }
    mk(
        "fail",
        format!(
            "Firewall lets unsolicited cellular traffic through: {}",
            findings.join("; ")
        ),
    )
}

/// Classify what protects the cellular WAN's input path, from the live ruleset.
///
/// Pass means unsolicited inbound traffic on the cellular interface is dropped as a
/// whole, by the daemon's default-deny guard or by fw4's zone/default policy. The
/// three-port guard alone is reported as what it is: three TCP ports.
fn check_wan_firewall() -> SecurityCheck {
    let mk = |status: &str, detail: String, fix: Option<&str>| SecurityCheck {
        id: "wan_firewall".into(),
        title: "Cellular WAN inbound firewall".into(),
        status: status.into(),
        detail,
        fix_action: fix.map(str::to_string),
    };
    let nft = |args: &[&str]| run_hardening_cmd("nft", args, Duration::from_secs(2)).ok();

    if let Some(cc) = live_cellcore_input_posture() {
        if cc.wan_default_drop || cc.policy_drop {
            return mk(
                "pass",
                "Atomic table inet cellcore enforces WAN management guard and default-drop on rmnet*/wwan*".into(),
                None,
            );
        }
        let port_strs: Vec<String> = cc.dropped_tcp_ports.iter().map(u16::to_string).collect();
        let ports = if port_strs.is_empty() {
            "no port is blocked".to_string()
        } else {
            format!("only TCP {} is blocked", port_strs.join("/"))
        };
        let exposed = unguarded_wildcard_listeners(&port_strs);
        let exposed = if exposed.is_empty() {
            String::new()
        } else {
            format!(". Listening on all addresses and not blocked: {}", exposed.join(", "))
        };
        return mk(
            "warn",
            format!(
                "table inet cellcore has WAN default-drop disabled; {ports}, so UDP services, DNS and any other listener are reachable from the carrier side{exposed}"
            ),
            Some("wan_default_deny"),
        );
    }

    let guard = nft(&["list", "chain", "inet", "fw4", "cellcore_ssh_wan_guard"])
        .map(|out| classify_wan_guard_chain(&out))
        .unwrap_or_default();
    if guard.default_deny {
        return mk(
            "pass",
            "Guard chain drops all unsolicited inbound traffic on rmnet*/wwan* (replies, ICMP errors, IPv6 RA/ND and DHCPv6 client allowed)".into(),
            None,
        );
    }

    let mut ifaces = vec![crate::dataplane::load_config().iface];
    if let Some(active) = crate::netlink::detect_active_rmnet_wan_live()
        && !ifaces.contains(&active)
    {
        ifaces.push(active);
    }
    let input_chain = nft(&["list", "chain", "inet", "fw4", "input"]);
    if let Some(input) = input_chain.as_deref() {
        let mut covered = Vec::new();
        let mut open = Vec::new();
        for iface in &ifaces {
            match fw4_input_verdict_for_iface(input, iface) {
                Fw4InputVerdict::Zone(chain) => {
                    let drops = nft(&["list", "chain", "inet", "fw4", &chain])
                        .is_some_and(|z| fw4_zone_chain_drops(&z));
                    if drops {
                        covered.push(format!("{iface}: zone chain {chain} drops/rejects unsolicited input"));
                    } else {
                        open.push(format!("{iface}: zone chain {chain} does not end in drop/reject"));
                    }
                }
                Fw4InputVerdict::DefaultDrop => {
                    covered.push(format!("{iface}: in no fw4 zone, default input policy drops/rejects"));
                }
                Fw4InputVerdict::DefaultAccept => {
                    open.push(format!("{iface}: in no fw4 zone and the default input policy accepts"));
                }
                Fw4InputVerdict::Unknown => open.push(format!("{iface}: fw4 input chain not readable")),
            }
        }
        if open.is_empty() && !covered.is_empty() {
            return mk("pass", format!("fw4 drops unsolicited inbound traffic ({})", covered.join("; ")), None);
        }
        let ports = if guard.dropped_tcp_ports.is_empty() {
            "no port is blocked".to_string()
        } else {
            format!("only TCP {} is blocked", guard.dropped_tcp_ports.join("/"))
        };
        let exposed = unguarded_wildcard_listeners(&guard.dropped_tcp_ports);
        let exposed = if exposed.is_empty() {
            String::new()
        } else {
            format!(". Listening on all addresses and not blocked: {}", exposed.join(", "))
        };
        return mk(
            "warn",
            format!(
                "Unsolicited inbound traffic on the cellular WAN is not dropped as a whole ({}); {ports}, so UDP services, DNS and any other listener are reachable from the carrier side{exposed}",
                open.join("; ")
            ),
            Some("wan_default_deny"),
        );
    }

    // No fw4: legacy iptables. A rule only counts if it drops everything from the
    // cellular interface (or hands it to a WAN input chain), not a single port.
    let ipt_drops_all = |bin: &str| -> bool {
        let out = run_hardening_cmd(bin, &["-S", "INPUT"], Duration::from_secs(2)).unwrap_or_default();
        out.lines().any(|l| {
            let toks: Vec<&str> = l.split_whitespace().collect();
            let cellular = toks
                .windows(2)
                .any(|w| w[0] == "-i" && (w[1].starts_with("rmnet") || w[1].starts_with("wwan")));
            let target = toks.windows(2).find(|w| w[0] == "-j").map(|w| w[1]).unwrap_or("");
            cellular
                && !toks.contains(&"--dport")
                && (matches!(target, "DROP" | "REJECT") || target.contains("WAN_IN") || target.starts_with("zone_wan"))
        })
    };
    let v4_ok = ipt_drops_all("iptables");
    let v6_ok = ipt_drops_all("ip6tables");
    if v4_ok && v6_ok {
        mk(
            "pass",
            "iptables and ip6tables drop unsolicited inbound traffic on the cellular WAN".into(),
            None,
        )
    } else if v4_ok || v6_ok {
        let missing = if v4_ok { "ip6tables" } else { "iptables" };
        mk(
            "warn",
            format!("No rule drops unsolicited inbound cellular traffic in {missing}"),
            Some("dropbear_lan_only"),
        )
    } else {
        mk(
            "warn",
            "Could not verify that unsolicited inbound traffic on the cellular WAN is dropped (no fw4 input chain, no iptables WAN drop); at most SSH/HTTP/HTTPS are blocked".into(),
            Some("dropbear_lan_only"),
        )
    }
}

fn check_usb_gadget() -> SecurityCheck {
    let marker = Path::new(&crate::paths::p(USB_DISABLED_MARKER)).exists();
    let (udc, _ctrl, _adb) = crate::reconcile::current_usb_gadget_udc();
    if marker && !usb_unbound(&udc) {
        SecurityCheck {
            id: "usb_lockdown".into(),
            title: "USB debug port".into(),
            status: "warn".into(),
            detail: format!("Set to locked, but '{udc}' is still active. It is locked at the next restart"),
            fix_action: Some("lock_usb".into()),
        }
    } else if usb_unbound(&udc) {
        SecurityCheck {
            id: "usb_lockdown".into(),
            title: "USB gadget port locked down".into(),
            status: "pass".into(),
            detail: "USB ConfigFS gadget UDC is unbound (physical USB surface minimized)".into(),
            fix_action: Some("unlock_usb".into()),
        }
    } else {
        // An active gadget (ADB/serial) is the owner's physical recovery and debug path: it
        // needs hands on the unit, so it is reported, not counted against the score.
        SecurityCheck {
            id: "usb_lockdown".into(),
            title: "USB debug port".into(),
            status: "pass".into(),
            detail: format!(
                "USB gadget UDC '{udc}' is active (ADB/serial recovery path; needs physical access). Lock it here if the unit sits somewhere others can reach"
            ),
            fix_action: Some("lock_usb".into()),
        }
    }
}

fn check_kernel_sysctls() -> SecurityCheck {
    let mut drifted = Vec::new();
    for &(path, want) in &[
        ("/proc/sys/kernel/kptr_restrict", "2"),
        ("/proc/sys/kernel/dmesg_restrict", "1"),
        ("/proc/sys/kernel/randomize_va_space", "2"),
        ("/proc/sys/net/ipv4/tcp_syncookies", "1"),
        ("/proc/sys/net/ipv4/conf/all/accept_redirects", "0"),
    ] {
        if let Some(cur) = read_proc_trimmed(path)
            && cur != want
        {
            let key = path.rsplit('/').next().unwrap_or(path);
            drifted.push(format!("{key}={cur} (want {want})"));
        }
    }
    if let Some(rp) = read_proc_trimmed("/proc/sys/net/ipv4/conf/all/rp_filter")
        && rp == "0"
    {
        drifted.push("rp_filter=0 (want 2)".into());
    }
    let pinned = hardened_sysctls_pinned();
    if drifted.is_empty() {
        SecurityCheck {
            id: "kernel_sysctls".into(),
            title: "Kernel security sysctls".into(),
            // Values that are gone after the next restart are not a finished protection.
            status: if pinned { "pass" } else { "warn" }.into(),
            detail: if pinned {
                "kptr_restrict=2, dmesg_restrict=1, ASLR=2, syncookies=1, rp_filter=2, redirects=0 (re-applied at every boot)".into()
            } else {
                "kptr_restrict=2, dmesg_restrict=1, ASLR=2, syncookies=1, rp_filter=2, redirects=0 (in effect now, but lost at the next restart)".into()
            },
            fix_action: (!pinned).then(|| "apply_sysctls".into()),
        }
    } else {
        SecurityCheck {
            id: "kernel_sysctls".into(),
            title: "Kernel security sysctls".into(),
            status: "warn".into(),
            detail: format!("Drifted: {}", drifted.join(", ")),
            fix_action: Some("apply_sysctls".into()),
        }
    }
}

fn check_file_permissions() -> SecurityCheck {
    let mut loose = Vec::new();
    for path in SENSITIVE_FILES {
        let mapped = crate::paths::p(path);
        if let Ok(meta) = fs::metadata(&mapped) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                loose.push(format!("{path} ({mode:04o})"));
            }
            if meta.is_dir()
                && let Ok(entries) = fs::read_dir(&mapped)
            {
                let base = path.trim_end_matches('/');
                for ent in entries.flatten() {
                    if let Ok(em) = ent.metadata() {
                        let emode = em.permissions().mode() & 0o777;
                        if (emode & 0o077) != 0 {
                            let name = ent.file_name();
                            loose.push(format!(
                                "{base}/{} ({emode:04o})",
                                name.to_string_lossy()
                            ));
                        }
                    }
                }
            }
        }
    }
    if loose.is_empty() {
        SecurityCheck {
            id: "file_perms".into(),
            title: "Secret file permissions (0600)".into(),
            status: "pass".into(),
            detail: "All keys, API tokens, ACME/observability/WARP secrets, and authorized_keys are owner-only".into(),
            fix_action: None,
        }
    } else {
        SecurityCheck {
            id: "file_perms".into(),
            title: "Secret file permissions (0600)".into(),
            status: "fail".into(),
            detail: format!("Group/world accessible: {}", loose.join(", ")),
            fix_action: Some("fix_perms".into()),
        }
    }
}

pub fn check_tls_and_https(cert: &crate::acme::ActiveCertInfo, https_redirect: bool) -> (SecurityCheck, SecurityCheck) {
    let tls_check = if cert.source == "acme" {
        let days = cert.days_remaining.unwrap_or(0);
        if days > 14 {
            SecurityCheck {
                id: "tls_cert".into(),
                title: "Trusted ACME TLS certificate".into(),
                status: "pass".into(),
                detail: format!("Active ACME cert ({}) · {days} days remaining", cert.subject),
                fix_action: None,
            }
        } else {
            SecurityCheck {
                id: "tls_cert".into(),
                title: "Trusted ACME TLS certificate".into(),
                status: "warn".into(),
                detail: format!("ACME cert expires soon ({days} days remaining) — renew via ACME"),
                fix_action: None,
            }
        }
    } else {
        SecurityCheck {
            id: "tls_cert".into(),
            title: "Trusted ACME TLS certificate".into(),
            status: "warn".into(),
            detail: format!("Using {} TLS certificate (configure ACME for browser-trusted cert)", cert.source),
            fix_action: None,
        }
    };

    let https_check = if https_redirect {
        SecurityCheck {
            id: "https_hsts".into(),
            title: "HTTPS redirect, HSTS & CSP headers".into(),
            status: "pass".into(),
            detail: "HTTP→HTTPS redirect, HSTS (1y), CSP, COOP, and Referrer-Policy enforced".into(),
            fix_action: None,
        }
    } else {
        SecurityCheck {
            id: "https_hsts".into(),
            title: "HTTPS redirect, HSTS & CSP headers".into(),
            status: "warn".into(),
            detail: "HTTP→HTTPS redirect is disabled (switch it on in Vault & OS, Maintenance)".into(),
            fix_action: None,
        }
    };
    (tls_check, https_check)
}

/// Key type of the certificate being served. RSA is the one to move away
/// from: on this CPU an RSA-2048 handshake measured about 25 ms against under
/// 10 ms for ECDSA, and CellCore issues P-384 itself.
pub fn check_tls_key(kind: crate::http::CertKeyKind, source: &str) -> SecurityCheck {
    use crate::http::CertKeyKind as K;
    let (status, detail, fix_action) = match kind {
        K::EcP384 => ("pass", format!("{} ({source})", kind.label()), None),
        K::EcP256 | K::Ed25519 => (
            "pass",
            format!("{} ({source}); certificates CellCore creates from now on are ECDSA P-384", kind.label()),
            None,
        ),
        K::Rsa(_) => (
            "warn",
            format!(
                "The served certificate has an {} key ({source}): slower sign-in and page loads on this CPU. \
                 Issue an ECDSA P-384 certificate through ACME (System > Certificates) or remove the RSA pair",
                kind.label()
            ),
            None,
        ),
        K::EcOther | K::Unknown => (
            "warn",
            format!("Could not confirm the key type of the served certificate ({source}); expected ECDSA P-384"),
            None,
        ),
    };
    SecurityCheck {
        id: "tls_key".into(),
        title: "TLS certificate key (ECDSA P-384)".into(),
        status: status.into(),
        detail,
        fix_action,
    }
}

/// How the root password is stored. `stored` is the hash field of the root
/// entry in /etc/shadow, `None` when there is no readable entry.
pub fn check_root_hash(stored: Option<&str>) -> SecurityCheck {
    use crate::auth::HashScheme as H;
    let (status, detail) = match stored {
        None => ("warn", "No root entry could be read from /etc/shadow".to_string()),
        Some("") => ("fail", "root has no password: set one in Vault & OS, Password".to_string()),
        Some(h) => match H::of(h) {
            H::Sha512 => ("pass", "root password is stored as sha512-crypt ($6$)".to_string()),
            H::Locked => ("pass", "root password login is disabled (locked entry); sign-in is by SSH key only".to_string()),
            scheme @ (H::Md5 | H::Sha256) => (
                "warn",
                format!(
                    "root password is stored as {} (not $6$): it is re-hashed as sha512-crypt the next time you sign in to the web UI, or change it in Vault & OS, Password",
                    scheme.as_str()
                ),
            ),
            H::Unsupported => (
                "warn",
                "root password uses a hash scheme CellCore cannot verify (not $6$): web sign-in will not work until it is set again with `passwd`".to_string(),
            ),
        },
    };
    SecurityCheck {
        id: "root_hash".into(),
        title: "Root password hash (sha512-crypt)".into(),
        status: status.into(),
        detail,
        fix_action: None,
    }
}

/// The two checks above, read from the device (blocking file reads).
fn check_tls_key_and_root_hash(cert: &crate::acme::ActiveCertInfo) -> [SecurityCheck; 2] {
    let kind = if cert.path.is_empty() {
        crate::http::CertKeyKind::Unknown
    } else {
        crate::http::cert_key_kind_pem_file(std::path::Path::new(&cert.path))
    };
    [check_tls_key(kind, &cert.source), check_root_hash(crate::auth::root_shadow_hash().as_deref())]
}

/// The public key blob inside a Dropbear private host key file: the same
/// length-prefixed fields as on the wire, followed by the private parts.
fn dropbear_public_blob(file: &[u8]) -> Option<Vec<u8>> {
    fn field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (len, tail) = rest.split_first_chunk::<4>()?;
        let (body, tail) = tail.split_at_checked(u32::from_be_bytes(*len) as usize)?;
        *rest = tail;
        Some(body)
    }
    let mut rest = file;
    let kind = field(&mut rest)?;
    let public: Vec<&[u8]> = match kind {
        // seed, then public key
        b"ssh-ed25519" => vec![field(&mut rest)?.get(32..64)?],
        // e, n, then d, p, q
        b"ssh-rsa" => vec![field(&mut rest)?, field(&mut rest)?],
        _ => return None,
    };
    let mut blob = Vec::new();
    for part in std::iter::once(kind).chain(public) {
        blob.extend_from_slice(&u32::try_from(part.len()).ok()?.to_be_bytes());
        blob.extend_from_slice(part);
    }
    Some(blob)
}

/// What `ssh` shows when it asks about an unknown host, so the owner can
/// compare it over HTTPS before trusting a new or regenerated key.
fn host_key_fingerprint(path: &str, file: &[u8]) -> String {
    let openssh_pub = || {
        let line = fs::read_to_string(crate::paths::p(&format!("{path}.pub"))).ok()?;
        crate::admin::access::parse_authorized_keys(&line).0.first().map(|k| k.fingerprint.clone())
    };
    dropbear_public_blob(file)
        .map(|blob| crate::admin::access::blob_fingerprint(&blob))
        .or_else(openssh_pub)
        .unwrap_or_else(|| "fingerprint unavailable".into())
}

fn check_ssh_host_keys() -> SecurityCheck {
    const CANDIDATES: &[(&str, &str, &str)] = &[
        ("ed25519", "/etc/dropbear/dropbear_ed25519_host_key", "/rom/etc/dropbear/dropbear_ed25519_host_key"),
        ("rsa", "/etc/dropbear/dropbear_rsa_host_key", "/rom/etc/dropbear/dropbear_rsa_host_key"),
        ("ed25519", "/etc/ssh/ssh_host_ed25519_key", "/rom/etc/ssh/ssh_host_ed25519_key"),
        ("rsa", "/etc/ssh/ssh_host_rsa_key", "/rom/etc/ssh/ssh_host_rsa_key"),
    ];

    let image_mtime = ["/etc/openwrt_release", "/etc/os-release"]
        .iter()
        .find_map(|rel| fs::metadata(crate::paths::p(rel)).ok().and_then(|m| m.modified().ok()));

    let mut found: Vec<String> = Vec::new();
    let mut has_ed25519 = false;
    let mut rom_cloned: Vec<&str> = Vec::new();
    let mut image_baked: Vec<&str> = Vec::new();
    let mut loose_perms: Vec<&str> = Vec::new();

    for &(kind, path, rom_path) in CANDIDATES {
        let mapped = crate::paths::p(path);
        let Ok(bytes) = fs::read(&mapped) else {
            continue;
        };
        if kind == "ed25519" {
            has_ed25519 = true;
        }
        found.push(format!("{kind} {}", host_key_fingerprint(path, &bytes)));

        if let Ok(meta) = fs::metadata(&mapped) {
            if (meta.permissions().mode() & 0o077) != 0 {
                loose_perms.push(path);
            }
            if let (Ok(key_mtime), Some(img_mtime)) = (meta.modified(), image_mtime) {
                // If the host key mtime is at or within 10 min of the OS release file,
                // it was likely baked into a shared rootfs image rather than generated per device.
                let cutoff = img_mtime.checked_add(Duration::from_secs(600)).unwrap_or(img_mtime);
                if key_mtime <= cutoff {
                    image_baked.push(path);
                }
            }
        }
        if let Ok(rom_bytes) = fs::read(crate::paths::p(rom_path))
            && rom_bytes == bytes
        {
            rom_cloned.push(path);
        }
    }

    if found.is_empty() {
        return SecurityCheck {
            id: "ssh_host_keys".into(),
            title: "Unique SSH host keys".into(),
            status: "warn".into(),
            detail: "No Dropbear or OpenSSH host keys found on disk".into(),
            fix_action: Some("regenerate_ssh_host_keys".into()),
        };
    }

    let fp_summary = found.join(", ");
    if !rom_cloned.is_empty() {
        return SecurityCheck {
            id: "ssh_host_keys".into(),
            title: "Unique SSH host keys".into(),
            status: "fail".into(),
            detail: format!(
                "Host key(s) match read-only ROM image bytes ({}): cloned across flashed devices ({fp_summary})",
                rom_cloned.join(", ")
            ),
            fix_action: Some("regenerate_ssh_host_keys".into()),
        };
    }
    if !image_baked.is_empty() {
        return SecurityCheck {
            id: "ssh_host_keys".into(),
            title: "Unique SSH host keys".into(),
            status: "warn".into(),
            detail: format!(
                "Host key timestamp matches OS release image ({}): may be cloned across devices ({fp_summary})",
                image_baked.join(", ")
            ),
            fix_action: Some("regenerate_ssh_host_keys".into()),
        };
    }
    if !loose_perms.is_empty() {
        return SecurityCheck {
            id: "ssh_host_keys".into(),
            title: "Unique SSH host keys".into(),
            status: "warn".into(),
            detail: format!(
                "Host key permissions too permissive on {} ({fp_summary})",
                loose_perms.join(", ")
            ),
            fix_action: Some("fix_perms".into()),
        };
    }
    if !has_ed25519 {
        return SecurityCheck {
            id: "ssh_host_keys".into(),
            title: "Unique SSH host keys".into(),
            status: "warn".into(),
            detail: format!("No Ed25519 SSH host key present ({fp_summary})"),
            fix_action: Some("regenerate_ssh_host_keys".into()),
        };
    }

    SecurityCheck {
        id: "ssh_host_keys".into(),
        title: "Unique SSH host keys".into(),
        status: "pass".into(),
        detail: format!("Per-device 0600 SSH host keys present ({fp_summary})"),
        fix_action: None,
    }
}

pub fn regenerate_ssh_host_keys() -> Result<String, String> {
    let dir = crate::paths::p("/etc/dropbear");
    if !Path::new(&dir).exists() {
        return Err("/etc/dropbear directory does not exist on this host".into());
    }
    let mut rotated = Vec::new();
    for (algo, file) in [
        ("ed25519", "/etc/dropbear/dropbear_ed25519_host_key"),
        ("rsa", "/etc/dropbear/dropbear_rsa_host_key"),
    ] {
        let dest = crate::paths::p(file);
        let tmp = format!("{dest}.new.{}", std::process::id());
        let _ = fs::remove_file(&tmp);
        let mut args = vec!["-t", algo, "-f", &tmp];
        if algo == "rsa" {
            args.extend_from_slice(&["-s", "2048"]);
        }
        run_hardening_cmd("dropbearkey", &args, Duration::from_secs(15))
            .map_err(|e| format!("dropbearkey failed for {algo}: {e}"))?;
        let key_bytes = fs::read(&tmp)
            .map_err(|e| format!("failed to read regenerated {algo} host key: {e}"))?;
        let _ = fs::remove_file(&tmp);
        crate::state::atomic_write(Path::new(file), &key_bytes, 0o600)
            .map_err(|e| format!("failed to install regenerated {file}: {e}"))?;
        rotated.push(algo);
    }
    let _ = restart_ssh();
    Ok(format!(
        "Regenerated Dropbear host keys ({}) and restarted dropbear. Warning: SSH clients pinning this modem's host key (known_hosts) will fail until updated or migrated to the HTTPS failover API (/api/v1/failover/role, /api/v1/failover/recovery).",
        rotated.join(", ")
    ))
}

fn check_air_cipher(phy: &crate::radio_tuning::PhyDiagnostics) -> SecurityCheck {
    match phy.air_security.as_ref() {
        Some(sec) if sec.null_cipher_alert => SecurityCheck {
            id: "air_cipher".into(),
            title: "Over-the-air cellular encryption".into(),
            status: "fail".into(),
            detail: if sec.unregistered {
                format!(
                    "Null cipher ({}) while RRC CONNECTED and not registered (attach or limited service). \
                     Normal for a moment before security is set up; if it persists, a rogue cell may be holding the modem",
                    sec.cipher_name
                )
            } else {
                format!("Null cipher ({}) detected while RRC CONNECTED", sec.cipher_name)
            },
            fix_action: None,
        },
        // Nothing is encrypted while the radio is idle or has no service, so a
        // null reading then says nothing about the network.
        Some(sec) if sec.cipher_id == 0 => SecurityCheck {
            id: "air_cipher".into(),
            title: "Over-the-air cellular encryption".into(),
            status: "unknown".into(),
            detail: "No cipher in use right now (radio idle or without service)".into(),
            fix_action: None,
        },
        Some(sec) => SecurityCheck {
            id: "air_cipher".into(),
            title: "Over-the-air cellular encryption".into(),
            status: "pass".into(),
            detail: format!("{} · {} (no null-cipher alert)", sec.rat, sec.cipher_name),
            fix_action: None,
        },
        None => SecurityCheck {
            id: "air_cipher".into(),
            title: "Over-the-air cellular encryption".into(),
            status: "unknown".into(),
            detail: "Not yet sampled (awaiting active NR5G/LTE RRC security sample)".into(),
            fix_action: None,
        },
    }
}

pub async fn run_security_audit(app: &AppState) -> SecurityAuditReport {
    let cert = crate::acme::inspect_active_cert().await;
    *app.tls_cert_info.write().await = cert.clone();
    let https_redirect = app.settings.read().await.https_redirect;
    let phy = app.phy_diag.read().await.clone();

    // The checks are independent and mostly wait on short `uci`/`nft` runs,
    // so they run side by side (results keep their fixed order).
    let blocking = crate::paths::spawn_blocking(|| {
        let checks: [fn() -> SecurityCheck; 8] = [
            check_dropbear_lan_only,
            check_dropbear_key_only,
            check_ssh_host_keys,
            check_wan_firewall,
            check_wan_fw4_policy,
            check_usb_gadget,
            check_kernel_sysctls,
            check_file_permissions,
        ];
        std::thread::scope(|sc| {
            let handles: Vec<_> = checks.iter().map(|f| sc.spawn(crate::paths::carry_test_env(*f))).collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect::<Vec<_>>()
        })
    });
    let cert_for_key = cert.clone();
    let key_task = crate::paths::spawn_blocking(move || check_tls_key_and_root_hash(&cert_for_key));
    let (blocking_checks, key_and_hash) = tokio::join!(blocking, key_task);
    let blocking_checks = blocking_checks.unwrap_or_default();

    let (tls_check, https_check) = check_tls_and_https(&cert, https_redirect);
    let air_check = check_air_cipher(&phy);

    let mut checks = blocking_checks;
    checks.push(tls_check);
    if let Ok(two) = key_and_hash {
        checks.extend(two);
    }
    checks.push(https_check);
    checks.push(air_check);

    let total = checks.len();
    let passed = checks.iter().filter(|c| c.status == "pass").count();
    let score_pct = (passed * 100).checked_div(total).unwrap_or(100) as u8;
    SecurityAuditReport {
        score_pct,
        passed,
        total,
        checks,
        opt_in_actions: HARDEN_OPT_IN_ACTIONS,
    }
}

pub fn hardened_sysctls_pinned() -> bool {
    Path::new(&crate::paths::p(HARDENED_SYSCTLS_MARKER)).exists()
}

/// Apply the hardened sysctls and remember the choice, so the boot reconcile
/// re-applies them after every reboot (sysctls do not survive one by themselves).
pub fn apply_and_pin_hardened_sysctls() -> Result<Vec<String>, String> {
    let applied = apply_hardened_sysctls();
    if !hardened_sysctls_pinned() {
        crate::state::atomic_write(Path::new(HARDENED_SYSCTLS_MARKER), b"1\n", 0o600)
            .map_err(|e| format!("sysctls applied, but could not persist the choice: {e}"))?;
    }
    Ok(applied)
}

/// Boot hook: re-apply the hardened sysctls if the owner opted in earlier.
pub fn reapply_pinned_hardened_sysctls() -> Vec<String> {
    if hardened_sysctls_pinned() {
        apply_hardened_sysctls()
    } else {
        Vec::new()
    }
}

pub fn apply_hardened_sysctls() -> Vec<String> {
    let mut applied = Vec::new();
    for &(path, val) in HARDENED_SYSCTLS {
        let mapped = crate::paths::p(path);
        if Path::new(&mapped).exists() {
            let cur = fs::read_to_string(&mapped).unwrap_or_default().trim().to_string();
            if cur != val && fs::write(&mapped, format!("{val}\n")).is_ok() {
                let key = path.rsplit('/').next().unwrap_or(path);
                applied.push(format!("{key}={val}"));
            }
        }
    }
    applied
}

pub fn tighten_sensitive_permissions() -> Vec<String> {
    let mut fixed = Vec::new();
    for path in SENSITIVE_FILES {
        let mapped = crate::paths::p(path);
        if let Ok(meta) = fs::metadata(&mapped) {
            let mode = meta.permissions().mode() & 0o777;
            let target = if meta.is_dir() { 0o700 } else { 0o600 };
            if (mode & 0o077) != 0
                && fs::set_permissions(&mapped, fs::Permissions::from_mode(target)).is_ok()
            {
                fixed.push((*path).to_string());
            }
            if meta.is_dir()
                && let Ok(entries) = fs::read_dir(&mapped)
            {
                let base = path.trim_end_matches('/');
                for ent in entries.flatten() {
                    if let Ok(em) = ent.metadata() {
                        let emode = em.permissions().mode() & 0o777;
                        let etarget = if em.is_dir() { 0o700 } else { 0o600 };
                        if (emode & 0o077) != 0
                            && fs::set_permissions(ent.path(), fs::Permissions::from_mode(etarget))
                                .is_ok()
                        {
                            fixed.push(format!("{base}/{}", ent.file_name().to_string_lossy()));
                        }
                    }
                }
            }
        }
    }
    fixed
}

fn wait_for_tcp_port_listening(port: u16, attempts: usize, step: Duration) -> bool {
    for _ in 0..attempts {
        if matches!(probe_tcp_port_listener(port), Some((true, _))) {
            return true;
        }
        std::thread::sleep(step);
    }
    matches!(probe_tcp_port_listener(port), Some((true, _)))
}

/// Make whichever SSH server is in charge read its settings again.
fn restart_ssh() -> Result<String, String> {
    crate::sshd::reload();
    if crate::sshd::serving() {
        return Ok(String::new());
    }
    run_hardening_cmd("/etc/init.d/dropbear", &["restart"], Duration::from_secs(6))
}

fn rollback_dropbear_interface() {
    let mut cfg = crate::admin::access::load_ssh_config();
    cfg.interface.clear();
    let _ = crate::admin::access::sync_ssh_daemon_config(&cfg);
    let _ = restart_ssh();
}

pub fn bind_dropbear_lan_only() -> Result<String, String> {
    let mut cfg = crate::admin::access::load_ssh_config();
    let port = if cfg.port >= 1 { cfg.port } else { 22 };
    // Always keep Interface UNSET so Dropbear starts unconditionally on every
    // boot, and enforce LAN-only SSH at the kernel firewall layer instead.
    cfg.interface.clear();
    let _ = crate::admin::access::sync_ssh_daemon_config(&cfg);
    apply_wan_ssh_drop_rules(port);
    let _ = restart_ssh();

    if probe_tcp_port_listener(port).is_some()
        && !wait_for_tcp_port_listening(port, 10, Duration::from_millis(250))
    {
        let _ = run_hardening_cmd("/etc/init.d/dropbear", &["start"], Duration::from_secs(6));
    }
    if matches!(probe_tcp_port_listener(port), Some((false, _))) {
        return Err(format!("SSH is closed to the internet, but nothing answers on port {port} now"));
    }

    // Ensure standalone POSIX S99 init safeguard is installed & enabled so Dropbear
    // starts after boot even if cellcored itself is ever absent or stopped.
    let wdog_init = Path::new("/etc/init.d/dropbear-lan-watchdog");
    if Path::new(&crate::paths::p("/etc/init.d")).exists() {
        let script = include_bytes!("../../../scripts/etc/init.d/dropbear-lan-watchdog");
        if crate::state::atomic_write(wdog_init, script, 0o755).is_ok() {
            let _ = run_hardening_cmd("/etc/init.d/dropbear-lan-watchdog", &["enable"], Duration::from_secs(3));
        }
    }
    Ok(format!(
        "Cleared Dropbear Interface (boot-safe), enforced WAN port {port} + 80/443 firewall drop, and verified SSH listening"
    ))
}

/// Reconcile Dropbear after boot: enforce WAN firewall DROP rules (ports SSH/80/443)
/// without redundant `fw4 reload` calls, respect user-configured `Interface` when Dropbear is
/// listening, and only fall back to clearing `Interface` if Dropbear fails to listen after start.
pub fn reconcile_dropbear_listener() -> Option<String> {
    let cfg = crate::admin::access::load_ssh_config();
    let port = if cfg.port >= 1 { cfg.port } else { 22 };
    apply_wan_ssh_drop_rules(port);
    if !Path::new(&crate::paths::p("/etc/init.d/dropbear")).exists() {
        return None;
    }
    if !cfg.enabled {
        return None;
    }
    if !matches!(probe_tcp_port_listener(port), Some((false, _))) {
        return None;
    }

    // Try starting Dropbear first while preserving any user-configured Interface.
    let _ = run_hardening_cmd("/etc/init.d/dropbear", &["start"], Duration::from_secs(6));
    if wait_for_tcp_port_listening(port, 10, Duration::from_millis(250)) {
        return Some(format!(
            "Started Dropbear cleanly on port {port} with WAN firewall drop active"
        ));
    }

    // Last-resort lockout recovery: only clear Interface if Dropbear still refused to listen.
    if !cfg.interface.trim().is_empty() {
        rollback_dropbear_interface();
        if wait_for_tcp_port_listening(port, 10, Duration::from_millis(250)) {
            return Some(format!(
                "Recovered non-listening Dropbear on port {port} by clearing Interface='{}'",
                cfg.interface.trim()
            ));
        }
    }
    Some(format!(
        "Dropbear not listening on port {port} after boot start attempt"
    ))
}

/// Spawn a lightweight post-boot watchdog at t+12s and t+40s so Dropbear pinned
/// to `Interface='lan'` can never suffer the OpenWrt `S11network -> S19dropbear`
/// boot-time SSH lockout bug.
pub fn spawn_dropbear_boot_watchdog(app: AppState) {
    tokio::spawn(async move {
        for delay_secs in [12u64, 28u64] {
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            if let Ok(Some(msg)) = tokio::task::spawn_blocking(reconcile_dropbear_listener).await {
                app.push_daemon_log(format!("security: {msg}"));
                app.audit.event("security", "dropbear-watchdog", msg);
            }
        }
    });
}

fn usb_unbound(udc: &str) -> bool {
    udc.is_empty() || udc == "none" || udc == "disabled"
}

pub fn set_usb_lockdown(lock: bool) -> Result<String, String> {
    let marker = Path::new(USB_DISABLED_MARKER);
    let mapped_marker = crate::paths::p(USB_DISABLED_MARKER);
    if lock {
        crate::state::atomic_write(marker, b"1\n", 0o600)?;
        let udc = crate::paths::p("/sys/kernel/config/usb_gadget/g1/UDC");
        if Path::new(&udc).exists() {
            let _ = fs::write(&udc, "\n");
        }
        let still = crate::reconcile::current_usb_gadget_udc().0;
        if !usb_unbound(&still) {
            return Err(format!("The USB port is still active ({still}); it is locked at the next restart"));
        }
        Ok("USB gadget unbound and locked down across reboots".into())
    } else {
        let _ = fs::remove_file(&mapped_marker);
        let _ = crate::reconcile::run_boot_reconcile(false);
        Ok("USB gadget lock removed and UDC re-enabled".into())
    }
}

pub fn execute_hardening_action(action: &str) -> Result<Vec<String>, String> {
    let mut log = Vec::new();
    match action {
        "dropbear_lan_only" | "dropbear-lan" => {
            log.push(bind_dropbear_lan_only()?);
        }
        "fix_perms" | "fix-perms" => {
            let fixed = tighten_sensitive_permissions();
            if fixed.is_empty() {
                log.push("All sensitive files already have 0600 permissions".into());
            } else {
                log.push(format!("Tightened 0600 permissions on: {}", fixed.join(", ")));
            }
        }
        "apply_sysctls" | "sysctls" => {
            let changed = apply_and_pin_hardened_sysctls()?;
            if changed.is_empty() {
                log.push("Kernel security sysctls already hardened; they are re-applied at every boot".into());
            } else {
                log.push(format!("Applied sysctls (re-applied at every boot): {}", changed.join(", ")));
            }
        }
        "wan_default_deny" | "wan-deny" => {
            log.push(set_wan_default_deny(true)?);
        }
        "wan_default_deny_off" | "wan-deny-off" => {
            log.push(set_wan_default_deny(false)?);
        }
        "dropbear_key_only" | "dropbear-keys" => {
            log.push(set_dropbear_key_only()?);
        }
        "lock_usb" | "lock-usb" => {
            log.push(set_usb_lockdown(true)?);
        }
        "unlock_usb" | "unlock-usb" => {
            log.push(set_usb_lockdown(false)?);
        }
        "regenerate_ssh_host_keys" | "regenerate-ssh-host-keys" => {
            log.push(regenerate_ssh_host_keys()?);
        }
        "harden_all" | "all" => {
            log.push(bind_dropbear_lan_only().unwrap_or_else(|e| e));
            let fixed = tighten_sensitive_permissions();
            if !fixed.is_empty() {
                log.push(format!("Tightened 0600 on: {}", fixed.join(", ")));
            }
            match apply_and_pin_hardened_sysctls() {
                Ok(changed) if !changed.is_empty() => {
                    log.push(format!("Applied sysctls (re-applied at every boot): {}", changed.join(", ")));
                }
                Ok(_) => {}
                Err(e) => log.push(e),
            }
            if log.is_empty() {
                log.push("All recommended hardening controls already active".into());
            }
        }
        other => {
            return Err(format!(
                "unsupported hardening action {other:?} (allowed: dropbear_lan_only, dropbear_key_only, wan_default_deny, wan_default_deny_off, fix_perms, apply_sysctls, lock_usb, unlock_usb, harden_all)"
            ));
        }
    }
    Ok(log)
}

pub async fn get_security_audit(State(ctx): State<HttpCtx>) -> Response {
    let report = run_security_audit(&ctx.app).await;
    Json(serde_json::json!({
        "status": "ok",
        "audit": report,
    }))
    .into_response()
}

pub async fn post_security_harden(
    State(ctx): State<HttpCtx>,
    Json(req): Json<HardenReq>,
) -> Response {
    let act = req.action.clone();
    let res = tokio::task::spawn_blocking(move || execute_hardening_action(&act)).await;
    match res {
        Ok(Ok(actions)) => {
            let summary = actions.join("; ");
            ctx.app.push_daemon_log(format!("security: hardened ({summary})"));
            ctx.app.audit.event("security", "harden", summary.clone());
            let report = run_security_audit(&ctx.app).await;
            Json(serde_json::json!({
                "status": "ok",
                "actions": actions,
                "audit": report,
            }))
            .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "status": "error", "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "status": "error", "error": format!("harden task failed: {e}") })),
        )
            .into_response(),
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("audit");
    match sub {
        "help" | "-h" | "--help" => {
            eprintln!(
                "Usage: cellctl security <audit [--json] | harden <dropbear-lan|dropbear-keys|wan-deny|wan-deny-off|fix-perms|sysctls|lock-usb|unlock-usb|all>>"
            );
            0
        }
        "audit" => {
            let as_json = args.iter().any(|a| a == "--json");
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("security audit runtime error: {e}");
                    return 1;
                }
            };
            let cert = rt.block_on(crate::acme::inspect_active_cert());
            let settings = crate::state::load_settings_from_uci_and_disk();
            let (tls_c, https_c) = check_tls_and_https(&cert, settings.https_redirect);
            let [key_c, hash_c] = check_tls_key_and_root_hash(&cert);
            let checks = vec![
                check_dropbear_lan_only(),
                check_dropbear_key_only(),
                check_ssh_host_keys(),
                check_wan_firewall(),
                check_wan_fw4_policy(),
                check_usb_gadget(),
                check_kernel_sysctls(),
                check_file_permissions(),
                tls_c,
                key_c,
                hash_c,
                https_c,
            ];
            let total = checks.len();
            let passed = checks.iter().filter(|c| c.status == "pass").count();
            let report = SecurityAuditReport {
                score_pct: ((passed * 100) / total.max(1)) as u8,
                passed,
                total,
                checks,
                opt_in_actions: HARDEN_OPT_IN_ACTIONS,
            };
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!("score={}% passed={}/{}", report.score_pct, report.passed, report.total);
                for c in &report.checks {
                    println!("[{:4}] {}: {}", c.status.to_uppercase(), c.id, c.detail);
                }
            }
            0
        }
        "harden" => {
            let target = args.get(1).map(|s| s.as_str()).unwrap_or("all");
            match execute_hardening_action(target) {
                Ok(actions) => {
                    for a in actions {
                        println!("ok=1 action={a}");
                    }
                    0
                }
                Err(e) => {
                    eprintln!("security harden error: {e}");
                    2
                }
            }
        }
        other => {
            eprintln!("unknown security subcommand: {other}");
            eprintln!("Usage: cellctl security <audit [--json] | harden <dropbear-lan|dropbear-keys|wan-deny|wan-deny-off|fix-perms|sysctls|lock-usb|unlock-usb|all>>");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_certificates_and_weak_root_hashes_are_flagged() {
        use crate::http::CertKeyKind as K;
        assert_eq!(check_tls_key(K::EcP384, "acme").status, "pass");
        assert_eq!(check_tls_key(K::EcP256, "self-signed").status, "pass");
        let rsa = check_tls_key(K::Rsa(2048), "acme");
        assert_eq!((rsa.id.as_str(), rsa.status.as_str()), ("tls_key", "warn"));
        assert!(rsa.detail.contains("RSA-2048") && rsa.detail.contains("P-384"), "{}", rsa.detail);
        assert_eq!(check_tls_key(K::Unknown, "uhttpd").status, "warn");

        let sha512 = crate::auth::sha512_crypt(b"pw", "saltsalt", Some(1000));
        assert_eq!(check_root_hash(Some(&sha512)).status, "pass");
        for weak in ["$1$ab12cd34$abcdefghijklmnopqrstuv", "$5$salt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ", "$y$j9T$abc$def"] {
            let c = check_root_hash(Some(weak));
            assert_eq!((c.id.as_str(), c.status.as_str()), ("root_hash", "warn"), "{weak}");
            assert!(c.detail.contains("$6$"), "{}", c.detail);
            assert!(!c.detail.contains(weak), "the hash itself is never shown");
        }
        assert_eq!(check_root_hash(Some("!")).status, "pass");
        assert_eq!(check_root_hash(Some("")).status, "fail");
        assert_eq!(check_root_hash(None).status, "warn");
    }
    use crate::paths::TestSandbox;

    #[test]
    fn wildcard_listeners_are_parsed_from_proc_net_and_guarded_ports_left_out() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n\
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0\n\
   2: 00000000:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0 100 0 0 10 0\n\
   3: 0AE40101:D2F0 0AE40102:01BB 01 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 0\n";
        assert_eq!(parse_wildcard_listeners(tcp, false), vec![(false, 22), (false, 53)]);
        let tcp6 = "  sl  local_address                         remote_address                        st\n\
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0 0 0\n\
   1: 00000000000000000000000001000000:14E9 00000000000000000000000000000000:0000 0A 0 0 0\n";
        assert_eq!(parse_wildcard_listeners(tcp6, false), vec![(false, 443)]);
        let udp = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
  100: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 5 2 0 0\n\
  101: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 6 2 0 0\n\
  102: 00000000:C350 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 7 2 0 0\n\
  103: 0101A8C0:0043 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 8 2 0 0\n";
        assert_eq!(parse_wildcard_listeners(udp, true), vec![(true, 53), (true, 68)]);
        assert!(parse_wildcard_listeners("", false).is_empty());
        assert!(parse_wildcard_listeners("header\ngarbage line\n", true).is_empty());

        let sbx = TestSandbox::new("hardening_listeners");
        sbx.write("/proc/net/tcp", tcp);
        sbx.write("/proc/net/tcp6", tcp6);
        sbx.write("/proc/net/udp", udp);
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            // The port-mode guard drops TCP 22/80/443: those are not reported, the rest is.
            let guarded = ["22".to_string(), "80".to_string(), "443".to_string()];
            assert_eq!(unguarded_wildcard_listeners(&guarded), ["tcp/53", "udp/53", "udp/68"]);
            assert_eq!(
                unguarded_wildcard_listeners(&[]),
                ["tcp/22", "tcp/53", "tcp/443", "udp/53", "udp/68"]
            );
        });
    }

    #[test]
    fn audit_report_names_the_actions_harden_all_never_applies() {
        let report = SecurityAuditReport {
            score_pct: 50,
            passed: 1,
            total: 2,
            checks: Vec::new(),
            opt_in_actions: HARDEN_OPT_IN_ACTIONS,
        };
        let v = serde_json::to_value(&report).unwrap();
        let listed: Vec<&str> = v["optInActions"].as_array().unwrap().iter().filter_map(|a| a.as_str()).collect();
        // The header "harden everything" control must ignore exactly these.
        assert_eq!(
            listed,
            ["wan_default_deny", "dropbear_key_only", "lock_usb", "unlock_usb", "regenerate_ssh_host_keys"]
        );
        // What harden_all does apply is never listed as opt-in.
        for auto in ["dropbear_lan_only", "fix_perms", "apply_sysctls"] {
            assert!(!HARDEN_OPT_IN_ACTIONS.contains(&auto));
        }
    }

    #[test]
    fn tightens_loose_sensitive_file_permissions_to_0600() {
        let sbx = TestSandbox::new("hardening-perms");
        let p = sbx.root.join("etc/cellcore/acme.json");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "{}").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();

        let obs = sbx.root.join("etc/cellcore/observability.json");
        fs::write(&obs, "{}").unwrap();
        fs::set_permissions(&obs, fs::Permissions::from_mode(0o644)).unwrap();

        let msmtp = sbx.root.join("etc/msmtprc");
        fs::write(&msmtp, "password secret\n").unwrap();
        fs::set_permissions(&msmtp, fs::Permissions::from_mode(0o644)).unwrap();

        let warp_dir = sbx.root.join("etc/cellcore/vpn");
        fs::create_dir_all(&warp_dir).unwrap();
        let warp_key = warp_dir.join("account.json");
        fs::write(&warp_key, "{}").unwrap();
        fs::set_permissions(&warp_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&warp_key, fs::Permissions::from_mode(0o644)).unwrap();

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let before = check_file_permissions();
            assert_eq!(before.status, "fail");
            let fixed = tighten_sensitive_permissions();
            assert!(fixed.contains(&"/etc/cellcore/acme.json".to_string()));
            assert!(fixed.contains(&"/etc/cellcore/observability.json".to_string()));
            assert!(fixed.contains(&"/etc/msmtprc".to_string()));
            assert!(fixed.contains(&"/etc/cellcore/vpn/".to_string()));
            assert!(fixed.contains(&"/etc/cellcore/vpn/account.json".to_string()));
            let after = check_file_permissions();
            assert_eq!(after.status, "pass");
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&obs).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&msmtp).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&warp_dir).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(fs::metadata(&warp_key).unwrap().permissions().mode() & 0o777, 0o600);
        });
    }

    #[test]
    fn validates_unknown_hardening_action() {
        assert!(execute_hardening_action("rm_rf").is_err());
    }

    #[test]
    fn inspects_proc_net_tcp_for_dropbear_listener_and_wildcard() {
        let lan_only = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 01E4A8C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234
   1: 01E4A8C0:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1235
";
        assert_eq!(inspect_proc_net_tcp_port(lan_only, 22), (true, false));
        assert_eq!(inspect_proc_net_tcp_port(lan_only, 2222), (false, false));

        let wildcard = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234
";
        assert_eq!(inspect_proc_net_tcp_port(wildcard, 22), (true, true));

        let established_only = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 01E4A8C0:0016 32E4A8C0:C123 01 00000000:00000000 00:00000000 00000000     0        0 1234
";
        assert_eq!(inspect_proc_net_tcp_port(established_only, 22), (false, false));

        let sbx = TestSandbox::new("hardening-proc-tcp");
        let p = sbx.root.join("proc/net/tcp");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, lan_only).unwrap();
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert_eq!(probe_tcp_port_listener(22), Some((true, false)));
            assert_eq!(probe_tcp_port_listener(2222), Some((false, false)));
        });
    }

    #[test]
    fn wan_ssh_drop_rule_verifies_active_port_and_updates_fw3_and_nft() {
        let sbx = TestSandbox::new("hardening-ssh-port");
        fs::create_dir_all(sbx.root.join("etc/nftables.d")).unwrap();
        sbx.write("/etc/firewall.user", "# custom user rules\n");
        sbx.write_exec("/bin/iptables", "#!/bin/sh\nexit 1\n");
        sbx.write_exec("/bin/ip6tables", "#!/bin/sh\nexit 1\n");
        sbx.write_exec("/bin/fw4", "#!/bin/sh\nexit 0\n");
        let nft_file = sbx.root.join("etc/nftables.d/25-cellcore-ssh-lan.nft");
        // This test starts in port mode: the owner opted out of default deny.
        sbx.write("/etc/cellcore/wan_default_deny.off", "1\n");
        // Without live `nft` / `iptables`+`ip6tables`, an .nft file on disk alone MUST NOT pass!
        sbx.write_exec("/bin/nft", "#!/bin/sh\nexit 1\n");

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            apply_wan_ssh_drop_rules(22);
            assert!(
                !has_wan_ssh_drop_rule(22),
                ".nft file on disk alone must not satisfy live kernel firewall check"
            );
            assert_eq!(check_wan_firewall().status, "warn");
        });

        // Now simulate live kernel `nft list chain inet fw4 cellcore_ssh_wan_guard` returning loaded rules.
        sbx.write_exec(
            "/bin/nft",
            &format!("#!/bin/sh\ncat \"{}\"\n", nft_file.display()),
        );

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert!(has_wan_ssh_drop_rule(22));
            assert!(!has_wan_ssh_drop_rule(2222), "stale port 22 rule must not satisfy port 2222");
            // Three blocked TCP ports are not an inbound firewall: the audit must say so
            // and offer the real fix instead of passing on the daemon's own rule.
            let partial = check_wan_firewall();
            assert_eq!(partial.status, "warn");
            assert_eq!(partial.fix_action.as_deref(), Some("wan_default_deny"));
            assert!(partial.detail.contains("only TCP 22/80/443 is blocked"), "{}", partial.detail);

            // Opting into default deny makes it pass, and the choice survives the
            // automatic rewrite done at boot and on SSH port changes.
            execute_hardening_action("wan_default_deny").unwrap();
            let deny = check_wan_firewall();
            assert_eq!(deny.status, "pass", "{}", deny.detail);
            assert!(deny.fix_action.is_none());
            apply_wan_ssh_drop_rules(22);
            assert!(wan_default_deny_configured());
            assert!(has_wan_ssh_drop_rule(22));
            execute_hardening_action("wan-deny-off").unwrap();
            assert!(!wan_default_deny_configured());
            assert_eq!(check_wan_firewall().status, "warn");

            sync_wan_ssh_drop_rules(Some(22), 2222);
            assert!(has_wan_ssh_drop_rule(2222));
            assert!(!has_wan_ssh_drop_rule(22));

            let fw_user = fs::read_to_string(sbx.root.join("etc/firewall.user")).unwrap();
            assert!(fw_user.contains("# custom user rules"));
            assert!(fw_user.contains("--dport 2222 -j DROP"));
            assert!(fw_user.contains("--dport 80 -j DROP"));
            assert!(fw_user.contains("--dport 443 -j DROP"));
            assert!(!fw_user.contains("--dport 22 -j DROP"));
            assert_eq!(fw_user.matches(FW_USER_SSH_BEGIN).count(), 1);

            let nft = fs::read_to_string(&nft_file).unwrap();
            assert!(nft.contains("tcp dport 2222 drop"));
            assert!(nft.contains("tcp dport 80 drop"));
            assert!(nft.contains("tcp dport 443 drop"));
        });
    }

    #[test]
    fn wan_firewall_requires_both_iptables_and_ip6tables_when_nft_absent() {
        let sbx = TestSandbox::new("hardening-ipt-dual");
        sbx.write_exec("/bin/nft", "#!/bin/sh\nexit 1\n");
        sbx.write_exec(
            "/bin/iptables",
            "#!/bin/sh\necho '-A INPUT -i rmnet+ -p tcp --dport 22 -j DROP'\n",
        );
        sbx.write_exec("/bin/ip6tables", "#!/bin/sh\necho '-P INPUT ACCEPT'\n");

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert!(!has_wan_ssh_drop_rule(22), "IPv4-only rule must not satisfy dual-stack check");
            assert_eq!(check_wan_firewall().status, "warn");
        });

        sbx.write_exec(
            "/bin/ip6tables",
            "#!/bin/sh\necho '-A INPUT -i rmnet+ -p tcp --dport 22 -j DROP'\n",
        );
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert!(has_wan_ssh_drop_rule(22));
            // Both families block SSH, but a single port is not a WAN input firewall.
            assert_eq!(check_wan_firewall().status, "warn");
        });

        for bin in ["/bin/iptables", "/bin/ip6tables"] {
            sbx.write_exec(
                bin,
                "#!/bin/sh
echo '-A INPUT -i rmnet+ -p tcp --dport 22 -j DROP'
echo '-A INPUT -i rmnet+ -j DROP'
",
            );
        }
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert_eq!(check_wan_firewall().status, "pass");
        });
    }

    #[test]
    fn wan_guard_classifier_tells_default_deny_from_a_port_list() {
        let ports = build_wan_guard_nft_chain(2222, false);
        let posture = classify_wan_guard_chain(&ports);
        assert!(!posture.default_deny);
        assert_eq!(posture.dropped_tcp_ports, vec!["2222", "80", "443"]);
        assert!(!ports.contains(WAN_DENY_MARKER));

        let deny = build_wan_guard_nft_chain(22, true);
        assert!(classify_wan_guard_chain(&deny).default_deny);
        // Order matters: replies and ICMP are accepted before the terminal drop.
        let replies = deny.find("ct state established,related accept").unwrap();
        let icmp6 = deny.find("icmpv6 type {").unwrap();
        let dhcp6 = deny.find("udp dport 546 accept").unwrap();
        let drop_all = deny.find(WAN_DENY_MARKER).unwrap();
        assert!(replies < drop_all && icmp6 < drop_all && dhcp6 < drop_all);
        assert!(deny.contains("type filter hook input priority -5; policy accept;"));

        // As the kernel prints it, with counters.
        let live = "\t\tiifname { \"rmnet*\", \"wwan*\" } counter packets 4 bytes 240 drop comment \"cellcore: WAN default deny\"\n";
        assert!(classify_wan_guard_chain(live).default_deny);
        // A drop on some other interface, or a conditional drop, is not default deny.
        assert!(!classify_wan_guard_chain("\t\tiifname \"eth1\" drop\n").default_deny);
        assert!(!classify_wan_guard_chain("\t\tiifname \"rmnet*\" udp dport 53 drop\n").default_deny);
        assert!(!classify_wan_guard_chain("\t\tiifname \"rmnet*\" ct state invalid drop\n").default_deny);
    }

    #[test]
    fn fw4_input_posture_follows_zone_and_default_policy() {
        let zoned = concat!(
            "table inet fw4 {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n",
            "\t\tiifname \"lo\" accept\n",
            "\t\tiifname \"br-lan\" jump input_lan comment \"!fw4: Handle lan IPv4/IPv6 input traffic\"\n",
            "\t\tiifname { \"rmnet_data0\", \"rmnet_data1\" } jump input_wan comment \"!fw4: Handle wan IPv4/IPv6 input traffic\"\n",
            "\t}\n}\n",
        );
        assert_eq!(fw4_input_verdict_for_iface(zoned, "rmnet_data1"), Fw4InputVerdict::Zone("input_wan".into()));
        assert_eq!(fw4_input_verdict_for_iface(zoned, "br-lan"), Fw4InputVerdict::Zone("input_lan".into()));
        // Not in a zone: the chain policy decides.
        assert_eq!(fw4_input_verdict_for_iface(zoned, "rmnet_data7"), Fw4InputVerdict::DefaultDrop);

        let accept_all = "table inet fw4 {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tiifname \"br-lan\" jump input_lan\n\t}\n}\n";
        assert_eq!(fw4_input_verdict_for_iface(accept_all, "rmnet_data0"), Fw4InputVerdict::DefaultAccept);
        let reject_tail = "table inet fw4 {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump handle_reject\n\t}\n}\n";
        assert_eq!(fw4_input_verdict_for_iface(reject_tail, "rmnet_data0"), Fw4InputVerdict::DefaultDrop);
        assert_eq!(fw4_input_verdict_for_iface("", "rmnet_data0"), Fw4InputVerdict::Unknown);

        let wan_rejects = "table inet fw4 {\n\tchain input_wan {\n\t\tmeta nfproto ipv4 udp dport 68 counter accept\n\t\tjump reject_from_wan\n\t}\n}\n";
        assert!(fw4_zone_chain_drops(wan_rejects));
        let wan_accepts = "table inet fw4 {\n\tchain input_wan {\n\t\tjump accept_from_wan\n\t}\n}\n";
        assert!(!fw4_zone_chain_drops(wan_accepts));
    }

    const STOCK_FW: &str = "firewall.cfg05dc81=zone
firewall.cfg05dc81.name='wan_all'
firewall.cfg05dc81.input='REJECT'
firewall.cfg05dc81.output='ACCEPT'
firewall.cfg05dc81.forward='REJECT'
firewall.lan=zone
firewall.lan.name='lan'
firewall.lan.network='lan'
firewall.lan.input='ACCEPT'
firewall.lan.forward='ACCEPT'
firewall.cfg0c92bd=rule
firewall.cfg0c92bd.name='Allow-TCP-Input'
firewall.cfg0c92bd.src='wan_all'
firewall.cfg0c92bd.proto='tcp'
firewall.cfg0c92bd.family='ipv4'
firewall.cfg0c92bd.target='ACCEPT'
firewall.cfg0c92bd.enabled='0'
firewall.cfg0d92bd=rule
firewall.cfg0d92bd.name='Allow-TCP-Forward'
firewall.cfg0d92bd.src='wan_all'
firewall.cfg0d92bd.dest='*'
firewall.cfg0d92bd.proto='tcp'
firewall.cfg0d92bd.target='ACCEPT'
firewall.cfg0d92bd.enabled='0'
firewall.ssh=rule
firewall.ssh.name='Allow-SSH-LAN'
firewall.ssh.src='lan'
firewall.ssh.proto='tcp'
firewall.ssh.dest_port='22'
firewall.ssh.target='ACCEPT'
";
    const FWD_DROP: &str = "table inet fw4 {\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tct state established,related accept\n\t\tiifname \"br-lan\" jump forward_lan\n\t\tjump handle_reject\n\t}\n}\n";

    #[test]
    fn the_boot_watchdog_installs_the_same_guard_as_the_daemon() {
        // scripts/etc/init.d/dropbear-lan-watchdog runs without the daemon (and while it
        // is in safe mode); its copy of the rules must not drift from this one.
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/etc/init.d/dropbear-lan-watchdog");
        for (port, deny) in [(22u16, true), (22, false), (2222, true), (80, true), (443, false)] {
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!(". '{script}'; render_wan_guard {port} {}", if deny { 1 } else { 0 }))
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(String::from_utf8_lossy(&out.stdout), build_wan_guard_nft_chain(port, deny), "port {port} deny {deny}");
        }
        let text = fs::read_to_string(script).unwrap();
        assert!(text.contains(WAN_DENY_OFF_MARKER), "the watchdog honours the same opt-out file");
    }

    /// `nft list chain inet fw4 cellcore_ssh_wan_guard` as nftables 1.0.8 prints `body`
    /// (format taken from the staging modem).
    fn nft_listing(body: &str, counters: bool) -> String {
        let mut out = String::from("table inet fw4 {\n");
        for (i, l) in body.lines().enumerate() {
            let l = l.replace("priority -5;", "priority filter - 5;");
            let l = if counters && l.trim_start().starts_with("iifname") {
                l.replacen("} ", "} counter packets 3 bytes 180 ", 1)
            } else {
                l
            };
            out.push_str(&format!("\t{l}{}\n", if l.trim_start().starts_with("iifname") { format!(" # handle {}", i + 10) } else { String::new() }));
        }
        out.push_str("}\n");
        out
    }

    #[test]
    fn the_guard_is_reloaded_when_the_live_chain_differs_from_the_include() {
        let body = build_wan_guard_nft_chain(22, true);
        assert_eq!(normalise_wan_guard_rules(&nft_listing(&body, false)), normalise_wan_guard_rules(&body));
        assert_eq!(normalise_wan_guard_rules(&nft_listing(&body, true)), normalise_wan_guard_rules(&body));
        // The default-deny marker is still there, but a rule was deleted by hand.
        let partial: String = body.lines().filter(|l| !l.contains("WAN ICMP errors")).map(|l| format!("{l}\n")).collect();
        assert!(partial.contains(WAN_DENY_MARKER));
        // A rule edited by hand behind its unchanged comment.
        let edited = body.replace("icmp type { destination-unreachable,", "icmp type { echo-request, destination-unreachable,");

        for (live, want_reload) in [
            (Some(nft_listing(&body, true)), false),
            (Some(nft_listing(&partial, false)), true),
            (Some(nft_listing(&edited, false)), true),
            (Some(nft_listing(&build_wan_guard_nft_chain(22, false), false)), true),
            (None, true),
        ] {
            let sbx = TestSandbox::new("hardening-guard-live");
            let root = sbx.root.display().to_string();
            sbx.write("/etc/nftables.d/25-cellcore-ssh-lan.nft", &body);
            if let Some(live) = &live {
                sbx.write("/live.txt", live);
            }
            sbx.write_exec(
                "/bin/nft",
                &format!("#!/bin/sh\n[ \"$2\" = table ] && exit 0\n[ -f {root}/live.txt ] || exit 1\ncat {root}/live.txt\n"),
            );
            sbx.write_exec("/bin/fw4", &format!("#!/bin/sh\necho \"$1\" >> {root}/fw4.log\n"));
            crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
                assert_eq!(install_wan_guard_include(&body), Ok(want_reload), "{live:?}");
            });
            let log = fs::read_to_string(sbx.root.join("fw4.log")).unwrap_or_default();
            assert_eq!(log.contains("reload"), want_reload, "{live:?}: {log}");
        }
    }

    #[test]
    fn the_boot_watchdog_reloads_a_chain_whose_rules_differ() {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/etc/init.d/dropbear-lan-watchdog");
        let body = build_wan_guard_nft_chain(22, true);
        let partial: String = body.lines().filter(|l| !l.contains("WAN ICMP errors")).map(|l| format!("{l}\n")).collect();
        let boot_guard_listing = |inner: &str, counters: bool| {
            nft_listing(inner, counters).replace("table inet fw4 {", "table inet cellcore_boot_guard {")
        };

        // 1. When `table inet cellcore` is NOT yet loaded, watchdog installs/heals standalone
        //    `table inet cellcore_boot_guard` without ever touching `table inet fw4`.
        for (live, want_load) in [
            (boot_guard_listing(&body, true), false),
            (boot_guard_listing(&partial, true), true),
            (boot_guard_listing(&build_wan_guard_nft_chain(22, false), false), true),
            (String::new(), true),
        ] {
            let sbx = TestSandbox::new("watchdog-guard-live");
            let root = sbx.root.display().to_string();
            sbx.write("/live.txt", &live);
            sbx.write_exec(
                "/bin/nft",
                &format!(
                    "#!/bin/sh\ncase \"$*\" in\n'list table inet cellcore') exit 1;;\n'list chain inet cellcore_boot_guard cellcore_ssh_wan_guard') [ -s {root}/live.txt ] || exit 1; cat {root}/live.txt;;\n'-f -') cat > {root}/loaded.txt;;\n*) echo \"UNEXPECTED: $*\" >> {root}/unexpected.log; exit 1;;\nesac\n"
                ),
            );
            sbx.write_exec("/bin/fw4", &format!("#!/bin/sh\necho \"$*\" >> {root}/fw4.log\nexit 0\n"));
            sbx.write_exec("/bin/logger", "#!/bin/sh\nexit 0\n");
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!(". '{script}'; install_wan_guard 22 1"))
                .env("PATH", format!("{root}/bin:/usr/bin:/bin"))
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let loaded = fs::read_to_string(sbx.root.join("loaded.txt")).ok();
            assert_eq!(loaded.is_some(), want_load, "{live}");
            if let Some(l) = loaded {
                assert!(l.contains("table inet cellcore_boot_guard\nflush table inet cellcore_boot_guard\n"), "{l}");
                assert!(l.contains(&body), "{l}");
                assert!(!l.contains("fw4"), "boot guard must never touch fw4: {l}");
            }
            assert!(!sbx.root.join("fw4.log").exists(), "watchdog must never invoke fw4");
            assert!(!sbx.root.join("unexpected.log").exists());
        }

        // 2. When `table inet cellcore` IS loaded with `cellcore:wan-mgmt-lock`, watchdog is a
        //    strict no-op (never loads `cellcore_boot_guard`, never touches `fw4`).
        let sbx = TestSandbox::new("watchdog-cellcore-active");
        let root = sbx.root.display().to_string();
        sbx.write_exec(
            "/bin/nft",
            &format!(
                "#!/bin/sh\ncase \"$*\" in\n'list table inet cellcore') exit 0;;\n'list chain inet cellcore input') echo 'iifname {{ \"rmnet*\", \"wwan*\" }} tcp dport {{ 22, 80, 443 }} drop comment \"cellcore:wan-mgmt-lock\"';;\n'-f -') cat > {root}/loaded.txt;;\n*) echo \"UNEXPECTED: $*\" >> {root}/unexpected.log; exit 1;;\nesac\n"
            ),
        );
        sbx.write_exec("/bin/fw4", &format!("#!/bin/sh\necho \"$*\" >> {root}/fw4.log\nexit 0\n"));
        sbx.write_exec("/bin/logger", "#!/bin/sh\nexit 0\n");
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(". '{script}'; install_wan_guard 22 1"))
            .env("PATH", format!("{root}/bin:/usr/bin:/bin"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(!sbx.root.join("loaded.txt").exists(), "must not load boot guard when table inet cellcore is active");
        assert!(!sbx.root.join("fw4.log").exists(), "must never invoke fw4");
    }

    #[test]
    fn cellcore_table_passes_wan_audit_and_suppresses_all_fw4_reloads() {
        let rendered = crate::dataplane::firewall_nft::render_nft_ruleset(
            &crate::dataplane::firewall_nft::FirewallConfig::default(),
            crate::dataplane::firewall_nft::ApplyRuntimeContext::default(),
        );
        // Simulate kernel `nft list chain inet cellcore input` formatting (counters, handles, service names).
        let input_listing = concat!(
            "table inet cellcore {\n",
            "\tchain input {\n",
            "\t\ttype filter hook input priority filter; policy drop;\n",
            "\t\tiifname \"lo\" accept # handle 2\n",
            "\t\tiifname { \"rmnet*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\" } tcp dport { ssh, http, https } counter packets 3 bytes 180 drop comment \"cellcore:wan-mgmt-lock\" # handle 12\n",
            "\t\tiifname { \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\" } counter packets 9 bytes 540 drop comment \"cellcore:wan-default-drop\" # handle 15\n",
            "\t}\n",
            "}\n",
        );
        let posture = parse_cellcore_input_chain(input_listing);
        assert!(posture.present);
        assert!(posture.wan_mgmt_lock);
        assert!(posture.wan_default_drop);
        assert!(posture.policy_drop);
        assert_eq!(posture.dropped_tcp_ports, vec![22, 80, 443]);

        // Also parse rendered output directly (numeric ports).
        let rendered_posture = parse_cellcore_input_chain(&rendered);
        assert!(rendered_posture.present && rendered_posture.wan_mgmt_lock && rendered_posture.wan_default_drop);
        assert_eq!(rendered_posture.dropped_tcp_ports, vec![22, 80, 443]);

        // fw4 listing must NOT be mistaken for table inet cellcore.
        let fw4_input = "table inet fw4 {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n";
        assert!(!parse_cellcore_input_chain(fw4_input).present);

        // Live sandbox with `table inet cellcore` active (both OpenWrt with /etc/nftables.d and Yocto without it):
        // - `has_wan_ssh_drop_rule(22)` is true, `has_wan_ssh_drop_rule(2222)` is false
        // - `check_wan_firewall()` and `check_wan_fw4_policy()` both PASS
        // - `reconcile_dropbear_listener()` and `apply_wan_ssh_drop_rules(22)` NEVER call `fw4`,
        //   NEVER write `/etc/nftables.d/*`, and NEVER call `uci`!
        let sbx = TestSandbox::new("hardening-cellcore-unified");
        let root = sbx.root.display().to_string();
        fs::create_dir_all(sbx.root.join("etc/nftables.d")).unwrap();
        sbx.write("/cellcore_table.txt", &rendered);
        sbx.write("/cellcore_input.txt", input_listing);
        sbx.write_exec(
            "/bin/nft",
            &format!(
                "#!/bin/sh\ncase \"$*\" in\n'list chain inet cellcore input') cat {root}/cellcore_input.txt;;\n'list table inet cellcore') cat {root}/cellcore_table.txt;;\n*) exit 1;;\nesac\n"
            ),
        );
        sbx.write_exec("/bin/fw4", &format!("#!/bin/sh\necho \"$*\" >> {root}/fw4.log\nexit 0\n"));
        sbx.write_exec("/bin/uci", &format!("#!/bin/sh\necho \"$*\" >> {root}/uci.log\nexit 0\n"));
        sbx.write_exec("/bin/iptables", &format!("#!/bin/sh\necho \"$*\" >> {root}/ipt.log\nexit 0\n"));
        sbx.write_exec("/bin/ip6tables", &format!("#!/bin/sh\necho \"$*\" >> {root}/ipt.log\nexit 0\n"));
        sbx.write(
            "/proc/net/tcp",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000 0 0 1234\n",
        );

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert!(has_wan_ssh_drop_rule(22));
            assert!(!has_wan_ssh_drop_rule(2222));
            let c_ssh = check_dropbear_lan_only();
            assert_eq!(c_ssh.status, "pass", "{}", c_ssh.detail);
            let c_fw = check_wan_firewall();
            assert_eq!(c_fw.status, "pass", "{}", c_fw.detail);
            let c_pol = check_wan_fw4_policy();
            assert_eq!(c_pol.status, "pass", "{}", c_pol.detail);

            assert_eq!(reconcile_dropbear_listener(), None);
            assert_eq!(install_wan_guard_include("dummy"), Ok(false));
        });

        assert!(!sbx.root.join("fw4.log").exists(), "must never invoke fw4 when table inet cellcore is active");
        assert!(!sbx.root.join("uci.log").exists(), "must never invoke uci when table inet cellcore is active");
        assert!(!sbx.root.join("ipt.log").exists(), "must never invoke iptables when table inet cellcore is active");
        assert!(
            !sbx.root.join("etc/nftables.d/25-cellcore-ssh-lan.nft").exists(),
            "must never write /etc/nftables.d/* when table inet cellcore is active"
        );
    }

    #[test]
    fn fw4_audit_fails_on_enabled_wan_allow_rules_accepting_zones_and_an_open_forward_chain() {
        // The stock Quectel layout: Allow-* rules exist but are disabled, LAN rules are fine.
        assert!(fw4_wan_policy_findings(STOCK_FW, "", Some(FWD_DROP)).is_empty());
        // The same rules enabled.
        let enabled = STOCK_FW.replace("firewall.cfg0c92bd.enabled='0'\n", "").replace("firewall.cfg0d92bd.enabled='0'\n", "");
        let f = fw4_wan_policy_findings(&enabled, "", Some(FWD_DROP));
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f[0].contains("'Allow-TCP-Input' accepts input tcp from zone 'wan_all'"), "{f:?}");
        assert!(f[1].contains("'Allow-TCP-Forward' forwards tcp"), "{f:?}");
        // A rule from any zone.
        let any = format!("{STOCK_FW}firewall.x=rule\nfirewall.x.src='*'\nfirewall.x.target='ACCEPT'\nfirewall.x.dest_port='8080'\n");
        assert!(fw4_wan_policy_findings(&any, "", Some(FWD_DROP)).iter().any(|s| s.contains("port 8080 from zone '*'")));
        // DROP/REJECT rules are not findings.
        let drop = format!("{STOCK_FW}firewall.y=rule\nfirewall.y.src='wan'\nfirewall.y.target='DROP'\n");
        assert!(fw4_wan_policy_findings(&drop, "", Some(FWD_DROP)).is_empty());
        // A custom zone that holds the cellular device, directly or through its network, with input ACCEPT.
        let dev_zone = format!("{STOCK_FW}firewall.c=zone\nfirewall.c.name='cell'\nfirewall.c.device='rmnet_data0'\nfirewall.c.input='ACCEPT'\n");
        assert!(fw4_wan_policy_findings(&dev_zone, "", Some(FWD_DROP)).iter().any(|s| s.contains("zone 'cell' has input ACCEPT")));
        let net_zone = format!("{STOCK_FW}firewall.c=zone\nfirewall.c.name='cell'\nfirewall.c.network='wwan' 'wwan6'\nfirewall.c.forward='ACCEPT'\n");
        let net = "network.wwan=interface\nnetwork.wwan.device='rmnet_data0'\nnetwork.wwan.proto='static'\n";
        assert!(fw4_wan_policy_findings(&net_zone, net, Some(FWD_DROP)).iter().any(|s| s.contains("zone 'cell' has forward ACCEPT")));
        assert!(fw4_wan_policy_findings(&net_zone, "", Some(FWD_DROP)).is_empty(), "a LAN-only zone is not cellular");
        // Forward chain: policy accept with no terminal drop fails; a reject tail passes.
        let open = FWD_DROP.replace("policy drop", "policy accept").replace("\t\tjump handle_reject\n", "");
        assert!(fw4_wan_policy_findings(STOCK_FW, "", Some(&open)).iter().any(|s| s.contains("forward chain")));
        let tail = FWD_DROP.replace("policy drop", "policy accept");
        assert!(fw4_wan_policy_findings(STOCK_FW, "", Some(&tail)).is_empty());
        // Unreadable forward chain (no fw4): not judged here.
        assert!(fw4_wan_policy_findings(STOCK_FW, "", None).is_empty());
    }

    #[test]
    fn fw4_policy_check_reads_nft_without_uci() {
        let sbx = TestSandbox::new("hardening-fw4-policy");
        let root = sbx.root.display().to_string();
        sbx.write(
            "/cc.txt",
            "table inet cellcore {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority 0; policy drop;\n\t}\n}\n",
        );
        sbx.write_exec("/bin/nft", &format!("#!/bin/sh\ncat {root}/cc.txt\n"));
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let c = check_wan_fw4_policy();
            assert_eq!(c.status, "pass", "{}", c.detail);
        });
    }

    #[test]
    fn default_deny_is_the_default_and_accepts_only_replies_icmp_errors_nd_and_dhcpv6() {
        let deny = build_wan_guard_nft_chain(22, true);
        let rules: Vec<&str> = deny.lines().filter(|l| l.contains("iifname")).collect();
        let accepts: Vec<&str> = rules.iter().copied().filter(|l| l.contains(" accept")).collect();
        assert_eq!(accepts.len(), 4, "{deny}");
        assert!(accepts[0].contains("ct state established,related accept"));
        assert!(accepts[1].contains("icmp type { destination-unreachable, time-exceeded, parameter-problem } accept"));
        assert!(accepts[2].contains("icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept"));
        assert!(accepts[3].contains("meta nfproto ipv6 udp sport 547 udp dport 546 accept"));
        assert!(!deny.contains("echo-request") && !deny.contains("l4proto icmp accept"), "no blanket ICMP");
        assert!(rules.last().unwrap().contains("drop comment \"cellcore: WAN default deny\""));
        assert!(classify_wan_guard_chain(&deny).default_deny);

        let sbx = TestSandbox::new("hardening-deny-default");
        fs::create_dir_all(sbx.root.join("etc/nftables.d")).unwrap();
        let fw4_log = sbx.root.join("fw4.log");
        sbx.write_exec("/bin/fw4", &format!("#!/bin/sh\necho \"$*\" >> {}\nexit 0\n", fw4_log.display()));
        sbx.write_exec("/bin/uci", "#!/bin/sh\nexit 1\n");
        sbx.write_exec("/bin/iptables", "#!/bin/sh\nexit 0\n");
        sbx.write_exec("/bin/ip6tables", "#!/bin/sh\nexit 0\n");
        let guard = sbx.root.join("etc/nftables.d/25-cellcore-ssh-lan.nft");
        // A port-mode include from an earlier build, no opt-out: replaced by default deny,
        // checked before the reload; Dropbear not even installed.
        fs::write(&guard, build_wan_guard_nft_chain(22, false)).unwrap();
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert!(wan_default_deny_configured());
            let _ = reconcile_dropbear_listener();
            assert_eq!(fs::read_to_string(&guard).unwrap(), build_wan_guard_nft_chain(22, true));
            assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\nreload\n");
            // unchanged rules: no second reload
            let _ = reconcile_dropbear_listener();
            assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\nreload\n");
            // the owner's opt-out is kept across the boot rewrite
            set_wan_default_deny(false).unwrap();
            assert!(sbx.root.join("etc/cellcore/wan_default_deny.off").exists());
            let _ = reconcile_dropbear_listener();
            assert_eq!(fs::read_to_string(&guard).unwrap(), build_wan_guard_nft_chain(22, false));
            set_wan_default_deny(true).unwrap();
            assert!(!sbx.root.join("etc/cellcore/wan_default_deny.off").exists());
        });
        // fw4 refuses the include: the port guard is kept instead of no guard.
        sbx.write_exec("/bin/fw4", &format!("#!/bin/sh\necho \"$*\" >> {}\n[ \"$1\" = check ] && grep -q 'default deny' {} && exit 1\nexit 0\n", fw4_log.display(), guard.display()));
        fs::remove_file(&guard).unwrap();
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let _ = reconcile_dropbear_listener();
            assert_eq!(fs::read_to_string(&guard).unwrap(), build_wan_guard_nft_chain(22, false));
        });
    }

    #[test]
    fn wan_firewall_audit_passes_on_fw4_zone_reject_and_default_deny_is_validated_first() {
        let sbx = TestSandbox::new("hardening-fw4-zone");
        fs::create_dir_all(sbx.root.join("etc/nftables.d")).unwrap();
        sbx.write(
            "/input.txt",
            "table inet fw4 {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiifname \"rmnet_data0\" jump input_wan\n\t}\n}\n",
        );
        sbx.write(
            "/input_wan.txt",
            "table inet fw4 {\n\tchain input_wan {\n\t\tjump reject_from_wan\n\t}\n}\n",
        );
        let root = sbx.root.display().to_string();
        sbx.write_exec(
            "/bin/nft",
            &format!(
                "#!/bin/sh\ncase \"$5\" in\n  input) cat {root}/input.txt;;\n  input_wan) cat {root}/input_wan.txt;;\n  *) exit 1;;\nesac\n"
            ),
        );
        let fw4_log = sbx.root.join("fw4.log");
        sbx.write_exec(
            "/bin/fw4",
            &format!("#!/bin/sh\necho \"$*\" >> {}\n[ \"$1\" = check ] && exit 1\nexit 0\n", fw4_log.display()),
        );
        sbx.write_exec("/bin/uci", "#!/bin/sh\nexit 1\n");
        let guard_file = sbx.root.join("etc/nftables.d/25-cellcore-ssh-lan.nft");
        fs::write(&guard_file, build_wan_guard_nft_chain(22, false)).unwrap();

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let c = check_wan_firewall();
            assert_eq!(c.status, "pass", "{}", c.detail);
            assert!(c.detail.contains("input_wan"), "{}", c.detail);

            // fw4 refuses the new include: nothing is reloaded and the old file is back.
            let err = set_wan_default_deny(true).unwrap_err();
            assert!(err.contains("previous rules kept"), "{err}");
            assert_eq!(fs::read_to_string(&guard_file).unwrap(), build_wan_guard_nft_chain(22, false));
            assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\n");
        });

        // Zone that accepts input: the audit must not pass.
        sbx.write(
            "/input_wan.txt",
            "table inet fw4 {\n\tchain input_wan {\n\t\tjump accept_from_wan\n\t}\n}\n",
        );
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let c = check_wan_firewall();
            assert_eq!(c.status, "warn");
            assert_eq!(c.fix_action.as_deref(), Some("wan_default_deny"));
        });
    }

    #[test]
    fn key_only_fix_is_refused_without_an_authorized_key_and_sysctls_are_pinned() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk0m1Qv3J9d0ZqT5l7o8u9w2x4y6z8A1B3C5D7E9F0G owner@laptop";
        assert_eq!(count_valid_authorized_keys(""), 0);
        assert_eq!(count_valid_authorized_keys("# just a comment\n\n"), 0);
        assert_eq!(count_valid_authorized_keys("ssh-ed25519 tooshort\n"), 0);
        assert_eq!(count_valid_authorized_keys("not a key at all AAAAC3NzaC1lZDI1NTE5AAAAIHk0m1Qv3J9d0ZqT5l7o8u9w2x4y\n"), 0);
        assert_eq!(count_valid_authorized_keys(key), 1);
        assert_eq!(
            count_valid_authorized_keys(&format!("no-port-forwarding {key}\n# c\n{key}\n")),
            2
        );

        let sbx = TestSandbox::new("hardening-keyonly");
        sbx.write_exec("/etc/init.d/dropbear", "#!/bin/sh\nexit 0\n");
        sbx.write("/etc/dropbear/authorized_keys", "# empty\n");
        sbx.write("/proc/sys/kernel/kptr_restrict", "0\n");
        sbx.write("/proc/sys/net/ipv4/tcp_syncookies", "1\n");
        fs::create_dir_all(sbx.root.join("etc/cellcore")).unwrap();

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let chk = check_dropbear_key_only();
            assert_eq!(chk.status, "warn");
            assert!(chk.fix_action.is_none(), "no fix may be offered while no key is installed");
            let err = execute_hardening_action("dropbear_key_only").unwrap_err();
            assert!(err.contains("no usable public key"), "{err}");
            assert!(crate::admin::access::load_ssh_config().password_auth);

            fs::write(sbx.root.join("etc/dropbear/authorized_keys"), format!("{key}\n")).unwrap();
            assert_eq!(check_dropbear_key_only().fix_action.as_deref(), Some("dropbear_key_only"));
            execute_hardening_action("dropbear-keys").unwrap();
            let cfg = crate::admin::access::load_ssh_config();
            assert!(!cfg.password_auth);
            assert!(!cfg.root_password_auth);

            // Sysctls: nothing is re-applied at boot until the owner applied them once.
            assert!(reapply_pinned_hardened_sysctls().is_empty());
            assert_eq!(fs::read_to_string(sbx.root.join("proc/sys/kernel/kptr_restrict")).unwrap(), "0\n");
            execute_hardening_action("apply_sysctls").unwrap();
            assert!(hardened_sysctls_pinned());
            assert_eq!(fs::read_to_string(sbx.root.join("proc/sys/kernel/kptr_restrict")).unwrap(), "2\n");
            // A reboot resets the value; the boot hook puts it back.
            fs::write(sbx.root.join("proc/sys/kernel/kptr_restrict"), "0\n").unwrap();
            assert_eq!(reapply_pinned_hardened_sysctls(), vec!["kptr_restrict=2".to_string()]);
            assert_eq!(fs::read_to_string(sbx.root.join("proc/sys/kernel/kptr_restrict")).unwrap(), "2\n");
        });
    }

    #[test]
    fn forced_command_and_no_pty_keys_do_not_satisfy_interactive_ssh_guard() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk0m1Qv3J9d0ZqT5l7o8u9w2x4y6z8A1B3C5D7E9F0G ops@host";
        let forced = format!("command=\"/usr/sbin/backup --run\",no-port-forwarding {key}\n");
        let no_pty = format!("no-pty,no-agent-forwarding {key}\n");
        let restricted = format!("restrict {key}\n");
        let restricted_with_pty = format!("restrict,pty {key}\n");

        assert_eq!(count_authorized_keys_detail(&forced), (0, 1));
        assert_eq!(count_valid_authorized_keys(&forced), 0);
        assert_eq!(count_authorized_keys_detail(&no_pty), (0, 1));
        assert_eq!(count_valid_authorized_keys(&no_pty), 0);
        assert_eq!(count_authorized_keys_detail(&restricted), (0, 1));
        assert_eq!(count_valid_authorized_keys(&restricted), 0);
        assert_eq!(count_authorized_keys_detail(&restricted_with_pty), (1, 0));

        let mixed = format!("{forced}{no_pty}no-port-forwarding {key}\n");
        assert_eq!(count_authorized_keys_detail(&mixed), (1, 2));
        assert_eq!(count_valid_authorized_keys(&mixed), 1);

        // set_dropbear_key_only refuses when only a forced-command key is present.
        let sbx = TestSandbox::new("hardening-restricted-key");
        sbx.write("/etc/dropbear/authorized_keys", &forced);
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let err = set_dropbear_key_only().unwrap_err();
            assert!(err.contains("restricted/forced-command"), "{err}");
        });
    }

    #[test]
    fn sanitize_tcp_port_clamps_invalid_values_to_22() {
        assert_eq!(sanitize_tcp_port(None), 22);
        assert_eq!(sanitize_tcp_port(Some("")), 22);
        assert_eq!(sanitize_tcp_port(Some("0")), 22);
        assert_eq!(sanitize_tcp_port(Some("65536")), 22);
        assert_eq!(sanitize_tcp_port(Some("-1")), 22);
        assert_eq!(sanitize_tcp_port(Some("+2222")), 22);
        assert_eq!(sanitize_tcp_port(Some("22; drop")), 22);
        assert_eq!(sanitize_tcp_port(Some("ssh")), 22);
        assert_eq!(sanitize_tcp_port(Some("1")), 1);
        assert_eq!(sanitize_tcp_port(Some(" 2222 \n")), 2222);
        assert_eq!(sanitize_tcp_port(Some("65535")), 65535);
    }

    #[test]
    fn dropbear_watchdog_preserves_interface_when_listening_and_avoids_redundant_fw4_reloads() {
        let sbx = TestSandbox::new("hardening-watchdog");
        fs::create_dir_all(sbx.root.join("etc/nftables.d")).unwrap();
        let fw4_log = sbx.root.join("fw4.log");
        sbx.write_exec("/etc/init.d/dropbear", "#!/bin/sh\nexit 0\n");
        sbx.write_exec("/bin/iptables", "#!/bin/sh\nexit 0\n");
        sbx.write_exec("/bin/ip6tables", "#!/bin/sh\nexit 0\n");
        sbx.write_exec(
            "/bin/fw4",
            &format!("#!/bin/sh\necho \"$*\" >> {}\nexit 0\n", fw4_log.display()),
        );
        sbx.write(
            "/etc/cellcore/ssh.json",
            r#"{"id":"main","enabled":true,"port":22,"passwordAuth":true,"rootPasswordAuth":true,"interface":"lan"}"#,
        );
        sbx.write(
            "/proc/net/tcp",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 01E4A8C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234\n",
        );

        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            // First watchdog pass installs nft rule (1 fw4 reload), preserves Interface='lan'.
            assert_eq!(reconcile_dropbear_listener(), None);
            // Second watchdog pass sees unchanged nft rule -> ZERO additional fw4 reloads!
            assert_eq!(reconcile_dropbear_listener(), None);
        });

        let reloads = fs::read_to_string(&fw4_log).unwrap_or_default();
        assert_eq!(reloads.lines().filter(|l| *l == "reload").count(), 1, "fw4 reload must not run twice: {reloads}");
        assert_eq!(reloads.lines().next(), Some("check"), "the include is checked before the reload: {reloads}");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert_eq!(
                crate::admin::access::load_ssh_config().interface,
                "lan",
                "watchdog must not clear user-configured Interface while Dropbear is listening"
            );
        });
    }

    #[test]
    fn check_ssh_host_keys_flags_rom_cloned_and_reports_fingerprints() {
        let sbx = TestSandbox::new("hardening-ssh-host-keys");
        // A Dropbear key file (type, then 32-byte seed + public key). The expected
        // fingerprint is what `ssh-keygen -l` prints for this public key.
        let public = "AAAAC3NzaC1lZDI1NTE5AAAAII+ec37WO7irMKBC3IT9JGx0w0FNY30ASlXkWbeQ58yU";
        let blob = crate::admin::access::b64_decode(public).unwrap();
        let mut file = blob[..15].to_vec();
        file.extend_from_slice(&64u32.to_be_bytes());
        file.extend_from_slice(&[7u8; 32]);
        file.extend_from_slice(&blob[19..]);
        assert_eq!(dropbear_public_blob(&file).as_deref(), Some(&blob[..]));
        for cut in 0..file.len() {
            assert!(dropbear_public_blob(&file[..cut]).is_none(), "truncated at {cut}");
        }
        for root in ["", "/rom"] {
            let path = sbx.root.join(format!("{root}/etc/dropbear/dropbear_ed25519_host_key").trim_start_matches('/'));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, &file).unwrap();
        }
        let _ = fs::set_permissions(
            sbx.root.join("etc/dropbear/dropbear_ed25519_host_key"),
            fs::Permissions::from_mode(0o600),
        );
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let c = check_ssh_host_keys();
            assert_eq!(c.id, "ssh_host_keys");
            assert_eq!(c.status, "fail");
            assert_eq!(c.fix_action.as_deref(), Some("regenerate_ssh_host_keys"));
            assert!(c.detail.contains("ed25519 SHA256:+rqNEj7HowrBelQCvTDE9Xcm+8iem1h2zN8QVfYEitE"), "{}", c.detail);
        });

        let _ = fs::remove_file(sbx.root.join("rom/etc/dropbear/dropbear_ed25519_host_key"));
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let c = check_ssh_host_keys();
            assert_eq!(c.status, "pass", "{}", c.detail);
            assert!(c.fix_action.is_none());
        });

        // Unsampled air cipher must report "unknown", never "pass".
        let empty_phy = crate::radio_tuning::PhyDiagnostics::default();
        let air = check_air_cipher(&empty_phy);
        assert_eq!(air.status, "unknown");

        // Nor may a null reading on an idle radio; in a connection it fails.
        let mut phy = crate::radio_tuning::PhyDiagnostics {
            air_security: Some(crate::radio_tuning::AirSecurityInfo {
                rat: "NR5G".into(),
                cipher_id: 0,
                cipher_name: "NEA0 (Null)".into(),
                integrity_id: 0,
                integrity_name: String::new(),
                null_cipher_alert: false,
                unregistered: false,
            }),
            ..Default::default()
        };
        assert_eq!(check_air_cipher(&phy).status, "unknown");
        let sec = phy.air_security.as_mut().unwrap();
        sec.null_cipher_alert = true;
        assert_eq!(check_air_cipher(&phy).status, "fail");
        let sec = phy.air_security.as_mut().unwrap();
        (sec.null_cipher_alert, sec.cipher_id) = (false, 2);
        assert_eq!(check_air_cipher(&phy).status, "pass");
    }
}
