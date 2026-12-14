use std::{
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

use crate::{
    admin::exec::{ExecOpts, KIB, run},
    netlink,
};

use super::*;

#[derive(Debug, Clone, Default)]
pub(super) struct NativeNatState {
    pub(super) iface: String,
    pub(super) link_mtu: u32,
    pub(super) dmz_ip: Option<Ipv4Addr>,
    /// Managed atomically by `table inet cellcore` (`firewall_nft`).
    pub(super) cellcore_table: bool,
    pub(super) nft_table: bool,
    /// The native table carries the software flowtable.
    pub(super) flow_offload: bool,
    pub(super) fw4_forward: bool,
    pub(super) ipt_nat: bool,
    pub(super) ipt_forward: bool,
    pub(super) ip6t_forward: bool,
    pub(super) ipt_mss_out_arg: Option<String>,
    pub(super) ipt_mss_in_arg: Option<String>,
    pub(super) ip6t_mss_out_arg: Option<String>,
    pub(super) ip6t_mss_in_arg: Option<String>,
}

/// Validate a `Native`-mode routed DMZ IPv4 target (e.g. `192.168.1.2` for a downstream router).
pub(crate) fn validate_dmz_ip(raw: &str) -> Result<Ipv4Addr, String> {
    let ip: Ipv4Addr = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid dmzIp {raw:?} (expected IPv4 address)"))?;
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
    {
        return Err(format!("refusing non-routable dmzIp {ip}"));
    }
    Ok(ip)
}


pub(super) fn mwan3_is_active() -> bool {
    Path::new(&crate::paths::p("/etc/init.d/mwan3")).exists()
        && (Path::new(&crate::paths::p("/var/run/mwan3")).is_dir()
            || Path::new(&crate::paths::p("/tmp/run/mwan3")).is_dir())
}

pub(crate) fn should_re_stop_vendor_cm(
    already_stopped: bool,
    qcmap_running: bool,
    netmgrd_running: bool,
) -> (bool, bool) {
    let late = already_stopped && (qcmap_running || netmgrd_running);
    (!already_stopped || late, late)
}

pub(super) async fn stop_mwan3_if_active() -> bool {
    if !mwan3_is_active() {
        return false;
    }
    let _ = run("/etc/init.d/mwan3", &["stop"], ExecOpts::new(25, 16 * KIB)).await;
    true
}

pub(super) async fn start_mwan3() {
    let init = "/etc/init.d/mwan3";
    if Path::new(&crate::paths::p(init)).exists() {
        let _ = run(init, &["start"], ExecOpts::new(25, 16 * KIB)).await;
    }
}

/// True when an nft interface pattern (`"rmnet_data1"`, `"rmnet_data*"`, `"rmnet*"`) matches `iface`.
pub(crate) fn nft_ifname_pattern_matches(pattern: &str, iface: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => !prefix.is_empty() && iface.starts_with(prefix),
        None => pattern == iface,
    }
}

/// Interface patterns a rule matches positively with `keyword` (`oifname` / `iifname`):
/// a single quoted name, a wildcard, or an anonymous set (possibly wrapped over several
/// lines). Negated matches (`oifname != ...`) are not coverage and yield nothing.
pub(crate) fn nft_rule_ifname_patterns(rule_text: &str, keyword: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = rule_text;
    while let Some(pos) = rest.find(keyword) {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        let after = &rest[pos + keyword.len()..];
        rest = after;
        if !before_ok || !after.starts_with(char::is_whitespace) {
            continue;
        }
        let body = after.trim_start();
        if body.starts_with("!=") {
            continue;
        }
        let scope = if let Some(set) = body.strip_prefix('{') {
            match set.find('}') {
                Some(end) => &set[..end],
                None => set,
            }
        } else if let Some(quoted) = body.strip_prefix('"') {
            match quoted.find('"') {
                Some(end) => &body[..end + 2],
                None => continue,
            }
        } else {
            continue;
        };
        let mut parts = scope.split('"');
        // Odd-indexed pieces of a split on `"` are the quoted strings.
        parts.next();
        while let Some(name) = parts.next() {
            if !name.is_empty() {
                out.push(name.to_string());
            }
            parts.next();
        }
    }
    out
}

/// Whether any rule in `chain_text` (as printed by `nft list chain`) matches traffic
/// leaving through `iface`, including wildcard and set matches.
pub(crate) fn fw4_chain_covers_iface(chain_text: &str, iface: &str) -> bool {
    nft_rule_ifname_patterns(chain_text, "oifname")
        .iter()
        .any(|p| nft_ifname_pattern_matches(p, iface))
}

/// What has to change in fw4's `accept_to_wan` chain for LAN -> `iface` forwarding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Fw4ForwardPlan {
    /// fw4's own rules already accept forwarding to `iface`; ours is not needed.
    pub covered_by_fw4: bool,
    /// Our `qm_native` rule for `iface` is already in the chain.
    pub native_present: bool,
    /// `qm_native` rules to delete: other interface, duplicate, or redundant.
    pub stale_handles: Vec<u64>,
}

impl Fw4ForwardPlan {
    pub(crate) fn needs_add(&self) -> bool {
        !self.covered_by_fw4 && !self.native_present
    }

    /// Whether the daemon is the one providing the accept rule (so it must persist it).
    pub(crate) fn native_owned(&self) -> bool {
        !self.covered_by_fw4
    }
}

/// Decide, from `nft -a list chain inet fw4 accept_to_wan`, what is missing or stale.
/// Adds nothing when the rule is already there, so repeated heals never stack duplicates.
pub(crate) fn plan_native_fw4_forward(chain_text: &str, iface: &str) -> Fw4ForwardPlan {
    let mut plan = Fw4ForwardPlan::default();
    let mut native: Vec<(u64, bool)> = Vec::new();
    for line in chain_text.lines() {
        // Only a rule that accepts counts (fw4's "ct state invalid ... drop" guard does not).
        let covers = fw4_chain_covers_iface(line, iface)
            && line.split_whitespace().any(|t| t == "accept");
        if line.contains("comment \"qm_native\"") {
            if let Some(h) = extract_qm_native_nft_handles(line).first() {
                native.push((*h, covers));
            } else if covers {
                // Listed without handles: present, but nothing we can delete by handle.
                plan.native_present = true;
            }
        } else if covers {
            plan.covered_by_fw4 = true;
        }
    }
    for (handle, covers) in native {
        if covers && !plan.covered_by_fw4 && !plan.native_present {
            plan.native_present = true;
        } else {
            plan.stale_handles.push(handle);
        }
    }
    plan
}

/// nft commands (one per line) that bring `accept_to_wan` in line with `plan`.
pub(crate) fn build_native_fw4_forward_ops(plan: &Fw4ForwardPlan, iface: &str) -> Result<String, String> {
    netlink::validate_managed_iface(iface)?;
    let mut s = String::new();
    for h in &plan.stale_handles {
        s.push_str(&format!("delete rule inet fw4 accept_to_wan handle {h}\n"));
    }
    if plan.needs_add() {
        s.push_str(&format!(
            "add rule inet fw4 accept_to_wan oifname \"{iface}\" counter accept comment \"qm_native\"\n"
        ));
    }
    Ok(s)
}

/// fw4 include (`/etc/nftables.d`, loaded inside `table inet fw4`) that re-creates the
/// native forward-accept rule on every `fw4 reload`/restart, whoever triggers it.
pub(crate) fn build_native_fw4_include(iface: &str) -> Result<String, String> {
    netlink::validate_managed_iface(iface)?;
    Ok(format!(
        "# Managed by cellcored (native dataplane). Keeps LAN -> {iface} forwarding across fw4 reloads.\n\
         chain accept_to_wan {{\n\
         \toifname \"{iface}\" counter accept comment \"qm_native\"\n\
         }}\n"
    ))
}

/// How the native table is (re)built inside the single nft transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NatTableMode {
    /// `add table` + `flush table`: rules are replaced, chains are kept.
    Flush,
    /// `add table` + `delete table` + `add table`: also drops objects such as a flowtable.
    Recreate,
}

/// One atomic nft script for the native table: MSS clamp, optional masquerade,
/// optional routed DMZ DNAT target (`dmz_ip`) and, when `flow_offload` is set,
/// a software flowtable between `br-lan` and `iface`.
/// Loading it replaces the previous rules in the same transaction, so there is no
/// moment at which forwarding runs without NAT or the clamp.
pub(crate) fn build_native_nat_nft_script_with_dmz(
    iface: &str,
    include_masq: bool,
    link_mtu: u32,
    flow_offload: bool,
    mode: NatTableMode,
    dmz_ip: Option<Ipv4Addr>,
) -> Result<String, String> {
    netlink::validate_managed_iface(iface)?;
    let mtu = link_mtu.clamp(1280, 1500);
    let mut s = match mode {
        NatTableMode::Flush => "add table inet qm_native_nat\n\
             flush table inet qm_native_nat\n"
            .to_string(),
        NatTableMode::Recreate => "add table inet qm_native_nat\n\
             delete table inet qm_native_nat\n\
             add table inet qm_native_nat\n"
            .to_string(),
    };
    if flow_offload {
        s.push_str(&format!(
            "add flowtable inet qm_native_nat qm_ft {{ hook ingress priority filter; devices = {{ \"br-lan\", \"{iface}\" }}; }}\n"
        ));
    }
    s.push_str(
        "add chain inet qm_native_nat forward { type filter hook forward priority mangle; policy accept; }\n",
    );
    if mtu < 1500 {
        let mss4 = mtu - 40;
        let mss6 = mtu - 60;
        s.push_str(&format!(
            "add rule inet qm_native_nat forward oifname \"{iface}\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > {mss4} tcp option maxseg size set {mss4}\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > {mss4} tcp option maxseg size set {mss4}\n\
             add rule inet qm_native_nat forward oifname \"{iface}\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > {mss6} tcp option maxseg size set {mss6}\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > {mss6} tcp option maxseg size set {mss6}\n"
        ));
    } else {
        // Align with firewall_nft::compute_mss_ceilings(None) (1432/1412 for cellular path MTU ~1472).
        s.push_str(&format!(
            "add rule inet qm_native_nat forward oifname \"{iface}\" tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1432 tcp option maxseg size set 1432\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1412 tcp option maxseg size set 1412\n"
        ));
    }
    if let Some(target) = dmz_ip {
        s.push_str(&format!(
            "add rule inet qm_native_nat forward iifname \"{iface}\" ip daddr {target} ct state new,established,related accept\n"
        ));
    }
    if flow_offload {
        // After the clamp rules: SYNs are clamped first, only established flows are offloaded.
        s.push_str(&format!(
            "add rule inet qm_native_nat forward iifname \"br-lan\" oifname \"{iface}\" meta l4proto {{ tcp, udp }} ct state established flow add @qm_ft\n\
             add rule inet qm_native_nat forward iifname \"{iface}\" oifname \"br-lan\" meta l4proto {{ tcp, udp }} ct state established flow add @qm_ft\n"
        ));
    }
    if let Some(target) = dmz_ip {
        s.push_str(&format!(
            "add chain inet qm_native_nat prerouting {{ type nat hook prerouting priority dstnat + 10; policy accept; }}\n\
             add rule inet qm_native_nat prerouting iifname \"{iface}\" meta nfproto ipv4 dnat ip to {target}\n"
        ));
    }
    if include_masq {
        s.push_str(&format!(
            "add chain inet qm_native_nat postrouting {{ type nat hook postrouting priority srcnat + 10; policy accept; }}\n\
             add rule inet qm_native_nat postrouting oifname \"{iface}\" meta nfproto ipv4 masquerade\n"
        ));
    }
    Ok(s)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn build_native_nat_nft_script_ext(
    iface: &str,
    include_masq: bool,
    link_mtu: u32,
    flow_offload: bool,
    mode: NatTableMode,
) -> Result<String, String> {
    build_native_nat_nft_script_with_dmz(iface, include_masq, link_mtu, flow_offload, mode, None)
}

/// Unused 1990s `fw4` ALG `ct helper` bindings pruned when `high-throughput` kernel tuning is active.
pub(crate) const LEGACY_ALG_CT_HELPERS: &[&str] = &[
    "amanda",
    "irc",
    "Q.931",
    "RAS",
    "sane",
    "netbios-ns",
    "tftp",
];

/// True iff `nft list table ip[6] filter` contains *exclusively* the single
/// `INPUT` chain with legacy `wwan*`/`rmnet*` TCP dport `{22, 80, 443}` drop
/// rules and zero extra chains (such as `QCMAP_FORWARD`, `MGW1_WAN_IN`,
/// `FORWARD`, or `OUTPUT`).
pub(crate) fn legacy_filter_table_is_exclusively_wan_guard(table_text: &str) -> bool {
    let mut chains: Vec<String> = Vec::new();
    let mut in_input = false;
    let mut input_rule_count = 0usize;

    for raw in table_text.lines() {
        let t = raw.trim();
        if t.is_empty()
            || t.starts_with("table ip filter")
            || t.starts_with("table ip6 filter")
            || t == "}"
        {
            if t == "}" && in_input {
                in_input = false;
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("chain ") {
            let name = rest.split_whitespace().next().unwrap_or("");
            chains.push(name.to_string());
            in_input = name == "INPUT";
            continue;
        }
        if !in_input {
            // Any directive/set/rule outside `chain INPUT` disqualifies deletion.
            return false;
        }
        if t.starts_with("type ") && t.contains("hook input") {
            continue;
        }
        // Every rule inside `INPUT` must be a wwan*/rmnet* tcp dport {22, 80, 443} drop.
        let has_wan_iface = t.contains("wwan") || t.contains("rmnet");
        let has_tcp_dport = t.contains("tcp dport");
        let has_drop = t.ends_with("drop") || t.contains(" drop ") || t.contains(" drop #");
        let has_guard_port = t.contains("22") || t.contains("80") || t.contains("443");
        if !(has_wan_iface && has_tcp_dport && has_drop && has_guard_port) {
            return false;
        }
        input_rule_count += 1;
    }

    chains.len() == 1 && chains[0] == "INPUT" && input_rule_count > 0
}

/// Detect redundant `table ip filter` / `table ip6 filter` duplicates when
/// `inet fw4` `cellcore_ssh_wan_guard` is already active AND each legacy table
/// contains exclusively the single `INPUT` WAN guard chain.
pub(crate) fn detect_redundant_legacy_filter_tables(
    fw4_text: &str,
    ip_filter_text: Option<&str>,
    ip6_filter_text: Option<&str>,
) -> (bool, bool) {
    if !fw4_text.contains("cellcore_ssh_wan_guard") {
        return (false, false);
    }
    let drop_ip = ip_filter_text.is_some_and(legacy_filter_table_is_exclusively_wan_guard);
    let drop_ip6 = ip6_filter_text.is_some_and(legacy_filter_table_is_exclusively_wan_guard);
    (drop_ip, drop_ip6)
}

/// Extract `# handle <N>` values for unused 1990s ALG `ct helper` rules inside an `fw4` chain.
pub(crate) fn extract_legacy_alg_ct_helper_handles(chain_text: &str) -> Vec<u64> {
    let mut handles = Vec::new();
    for line in chain_text.lines() {
        if !line.contains("ct helper set") {
            continue;
        }
        let matches_legacy = LEGACY_ALG_CT_HELPERS.iter().any(|h| {
            let quoted = format!("\"{h}\"");
            line.contains(&quoted)
                || line.to_ascii_lowercase().contains(&quoted.to_ascii_lowercase())
        });
        if !matches_legacy {
            continue;
        }
        if let Some(h) = line
            .split("# handle ")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
        {
            handles.push(h);
        }
    }
    handles
}

/// Build an atomic `nft -f -` script deleting legacy ALG `ct helper` rules from `inet fw4 <chain>`.
pub(crate) fn build_prune_legacy_alg_ops(chain_name: &str, handles: &[u64]) -> String {
    let mut out = String::new();
    for h in handles {
        out.push_str(&format!("delete rule inet fw4 {chain_name} handle {h}\n"));
    }
    out
}

/// Remove redundant `table ip filter` and `table ip6 filter` tables when
/// `inet cellcore` (`cellcore:wan-mgmt-lock`) or `inet fw4` (`cellcore_ssh_wan_guard`)
/// is active.
pub(crate) async fn cleanup_redundant_legacy_filter_tables(warnings: &mut Vec<String>) -> (bool, bool) {
    if !Path::new(&crate::paths::p(NFT_BIN)).exists() {
        return (false, false);
    }
    let tables_text = match run(NFT_BIN, &["list", "tables"], ExecOpts::new(5, 16 * KIB)).await {
        Ok(out) if out.ok() => out.stdout_str(),
        _ => return (false, false),
    };
    let guard_active = if tables_text.lines().any(|l| l.trim() == "table inet cellcore") {
        run(NFT_BIN, &["list", "chain", "inet", "cellcore", "input"], ExecOpts::new(5, 32 * KIB))
            .await
            .ok()
            .filter(|o| o.ok())
            .is_some_and(|o| o.stdout_str().contains("cellcore:wan-mgmt-lock"))
    } else {
        false
    };
    let fw4_text = if guard_active {
        "cellcore_ssh_wan_guard".to_string()
    } else {
        match run(NFT_BIN, &["list", "table", "inet", "fw4"], ExecOpts::new(5, 64 * KIB)).await {
            Ok(out) if out.ok() => out.stdout_str(),
            _ => return (false, false),
        }
    };
    if !fw4_text.contains("cellcore_ssh_wan_guard") {
        return (false, false);
    }
    let ip_filter_text = if tables_text.lines().any(|l| l.trim() == "table ip filter") {
        run(NFT_BIN, &["list", "table", "ip", "filter"], ExecOpts::new(5, 32 * KIB))
            .await
            .ok()
            .filter(|o| o.ok())
            .map(|o| o.stdout_str())
    } else {
        None
    };
    let ip6_filter_text = if tables_text.lines().any(|l| l.trim() == "table ip6 filter") {
        run(NFT_BIN, &["list", "table", "ip6", "filter"], ExecOpts::new(5, 32 * KIB))
            .await
            .ok()
            .filter(|o| o.ok())
            .map(|o| o.stdout_str())
    } else {
        None
    };
    let (drop_ip, drop_ip6) = detect_redundant_legacy_filter_tables(
        &fw4_text,
        ip_filter_text.as_deref(),
        ip6_filter_text.as_deref(),
    );
    let mut dropped_ip = false;
    let mut dropped_ip6 = false;
    if drop_ip {
        match run(NFT_BIN, &["delete", "table", "ip", "filter"], ExecOpts::new(5, 16 * KIB)).await {
            Ok(out) if out.ok() => dropped_ip = true,
            Ok(out) => warnings.push(format!("delete table ip filter: {}", out.err_summary("nft"))),
            Err(e) => warnings.push(format!("delete table ip filter exec: {e}")),
        }
    }
    if drop_ip6 {
        match run(NFT_BIN, &["delete", "table", "ip6", "filter"], ExecOpts::new(5, 16 * KIB)).await {
            Ok(out) if out.ok() => dropped_ip6 = true,
            Ok(out) => warnings.push(format!("delete table ip6 filter: {}", out.err_summary("nft"))),
            Err(e) => warnings.push(format!("delete table ip6 filter exec: {e}")),
        }
    }
    (dropped_ip, dropped_ip6)
}

/// Auto-prune unused 1990s `fw4` ALG `ct helper` bindings when `high-throughput` kernel tuning is active.
pub(crate) async fn prune_legacy_fw4_alg_helpers(warnings: &mut Vec<String>) -> usize {
    if !Path::new(&crate::paths::p(NFT_BIN)).exists() {
        return 0;
    }
    let mut pruned = 0usize;
    for chain in ["helper", "ct_helper"] {
        let Ok(out) = run(
            NFT_BIN,
            &["-a", "list", "chain", "inet", "fw4", chain],
            ExecOpts::new(5, 32 * KIB),
        )
        .await
        else {
            continue;
        };
        if !out.ok() {
            continue;
        }
        let handles = extract_legacy_alg_ct_helper_handles(&out.stdout_str());
        if handles.is_empty() {
            continue;
        }
        let ops = build_prune_legacy_alg_ops(chain, &handles);
        match nft_load(ops).await {
            Ok(()) => pruned += handles.len(),
            Err(e) => warnings.push(format!("prune fw4 {chain} legacy ALGs: {e}")),
        }
    }
    pruned
}

/// Why software flow offload is refused for this configuration, if it is.
pub(crate) fn flow_offload_refusal(preserve_ipa_offload: bool, ippt: bool, sfe_loaded: bool) -> Option<&'static str> {
    if preserve_ipa_offload {
        Some("flow offload not applied: IPA hardware offload (preserveIpaOffload) already carries forwarded flows")
    } else if ippt {
        Some("flow offload not applied: not supported together with IP Passthrough (ippt)")
    } else if sfe_loaded {
        Some("flow offload not applied: Qualcomm SFE fastpath is loaded")
    } else {
        None
    }
}

pub(crate) fn extract_qm_native_nft_handles(chain_text: &str) -> Vec<u64> {
    chain_text
        .lines()
        .filter(|line| line.contains("comment \"qm_native\""))
        .filter_map(|line| {
            line.split("# handle ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|n| n.parse::<u64>().ok())
        })
        .collect()
}

pub(crate) fn ipt_oif_covers_iface(rules_text: &str, iface: &str) -> bool {
    rules_text.lines().any(|line| {
        let toks: Vec<&str> = line.split_whitespace().collect();
        toks.windows(2).any(|w| w[0] == "-o" && w[1] == iface)
    })
}

pub(crate) fn ipt_tcpmss_covers_dir(rules_text: &str, dir_flag: &str, iface: &str) -> bool {
    rules_text.lines().any(|line| {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let has_dir = toks.windows(2).any(|w| w[0] == dir_flag && w[1] == iface);
        let has_tcpmss = toks.windows(2).any(|w| w[0] == "-j" && w[1] == "TCPMSS");
        has_dir && has_tcpmss
    })
}

/// Checks whether iptables/ip6tables `mangle FORWARD` rules cover TCPMSS clamping for `iface`
/// on both outbound (`-o`) and inbound (`-i`) paths (ignoring non-TCPMSS rules such as TTL/HL).
pub(crate) fn ipt_rules_cover_iface(rules_text: &str, iface: &str) -> bool {
    ipt_tcpmss_covers_dir(rules_text, "-o", iface)
        && ipt_tcpmss_covers_dir(rules_text, "-i", iface)
}

pub(super) const NFT_BIN: &str = "/usr/sbin/nft";
pub(super) const NATIVE_FW4_INCLUDE_PATH: &str = "/etc/nftables.d/30-cellcore-native-forward.nft";

pub(super) fn native_nat_state_is_empty(st: &NativeNatState) -> bool {
    !(st.cellcore_table
        || st.nft_table
        || st.fw4_forward
        || st.ipt_nat
        || st.ipt_forward
        || st.ip6t_forward
        || st.ipt_mss_out_arg.is_some()
        || st.ipt_mss_in_arg.is_some()
        || st.ip6t_mss_out_arg.is_some()
        || st.ip6t_mss_in_arg.is_some())
}

pub(super) async fn nft_load(script: String) -> Result<(), String> {
    match run(NFT_BIN, &["-f", "-"], ExecOpts::new(5, 16 * KIB).stdin(script.into_bytes())).await {
        Ok(out) if out.ok() => Ok(()),
        Ok(out) => Err(out.err_summary("nft")),
        Err(e) => Err(format!("exec: {e}")),
    }
}

/// `None` when fw4's `accept_to_wan` chain cannot be read (fw4 not loaded): nothing to plan against.
pub(super) async fn read_native_fw4_forward_plan(iface: &str) -> Option<Fw4ForwardPlan> {
    match run(NFT_BIN, &["-a", "list", "chain", "inet", "fw4", "accept_to_wan"], ExecOpts::new(5, 32 * KIB)).await {
        Ok(out) if out.ok() => Some(plan_native_fw4_forward(&out.stdout_str(), iface)),
        _ => None,
    }
}

pub(super) fn remove_native_fw4_include() -> bool {
    fs::remove_file(crate::paths::p(NATIVE_FW4_INCLUDE_PATH)).is_ok()
}

/// Keep the fw4 include that re-creates the native forward-accept rule on every fw4
/// reload. Written only when its content changes, and only kept if `fw4 check` accepts
/// the resulting ruleset: a refused include is removed again, and the periodic heal
/// remains the (slower) way the rule comes back after a reload.
pub(super) async fn ensure_native_fw4_include(nh: &mut NativeHandles, iface: &str, warnings: &mut Vec<String>) -> bool {
    let path = crate::paths::p(NATIVE_FW4_INCLUDE_PATH);
    let Some(dir) = Path::new(&path).parent().map(Path::to_path_buf) else {
        return false;
    };
    if !dir.is_dir() {
        return false;
    }
    let Ok(body) = build_native_fw4_include(iface) else {
        return false;
    };
    if fs::read_to_string(&path).is_ok_and(|cur| cur == body) {
        return true;
    }
    if nh.fw4_include_refused_for.as_deref() == Some(iface) {
        return false;
    }
    if let Err(e) = crate::state::atomic_write(Path::new(&path), body.as_bytes(), 0o644) {
        warnings.push(format!("native fw4 include: {e}"));
        return false;
    }
    let checked = match run("fw4", &["check"], ExecOpts::new(30, 64 * KIB)).await {
        Ok(out) if out.ok() => Ok(()),
        Ok(out) => Err(out.err_summary("fw4 check")),
        Err(e) => Err(format!("fw4 check: {e}")),
    };
    match checked {
        Ok(()) => {
            nh.fw4_include_refused_for = None;
            true
        }
        Err(e) => {
            let _ = fs::remove_file(&path);
            nh.fw4_include_refused_for = Some(iface.to_string());
            warnings.push(format!(
                "native fw4 include not installed ({e}); the forward rule is re-added by the periodic heal after a firewall reload"
            ));
            false
        }
    }
}

/// Install (or refresh) NAT, the MSS clamp and LAN -> WAN forward acceptance for `iface`.
///
/// On nftables everything goes in as ONE transaction: the native table is replaced, stale
/// `qm_native` accept rules are deleted and the current one is added, all or nothing.
/// Nothing is torn down first, so a refresh never opens a window in which forwarding
/// runs without masquerade or the clamp. A transaction rejected because fw4 reloaded
/// under it is retried once against the fresh chain; after that the table and the
/// forward rule are loaded as two transactions (still without deleting the table first).
/// The persistent fw4 include is handled separately by `sync_native_fw4_include`.
pub(super) async fn apply_native_nat(
    nh: &mut NativeHandles,
    iface: &str,
    want_masq: bool,
    link_mtu: u32,
    want_flow_offload: bool,
    dmz_ip: Option<Ipv4Addr>,
    warnings: &mut Vec<String>,
) {
    if let Err(e) = netlink::validate_managed_iface(iface) {
        warnings.push(format!("native NAT skipped: {e}"));
        return;
    }
    let mtu = link_mtu.clamp(1280, 1500);
    if Path::new(&crate::paths::p(NFT_BIN)).exists() {
        let mut fw_cfg = super::firewall_nft::load_firewall_config();
        if fw_cfg.enabled {
            // Single atomic firewall owner: delete any stale duplicate qm_native_nat table
            // and legacy fw4 include, then delegate to `table inet cellcore` with live MTU/IPPT/DMZ.
            let _ = run(NFT_BIN, &["delete", "table", "inet", "qm_native_nat"], ExecOpts::new(5, 16 * KIB)).await;
            remove_native_fw4_include();
            if let Some(ip) = dmz_ip {
                fw_cfg.dmz_ip = Some(ip.to_string());
            }
            let mut rt = super::firewall_nft::current_runtime_context();
            rt.wan_mtu = Some(mtu as u16);
            match super::firewall_nft::apply_firewall_atomic(&fw_cfg, rt).await {
                Ok(()) => {
                    nh.native_nat = Some(NativeNatState {
                        iface: iface.to_string(),
                        link_mtu: mtu,
                        dmz_ip,
                        cellcore_table: true,
                        ..Default::default()
                    });
                }
                Err(e) => warnings.push(format!("cellcore firewall apply: {e}")),
            }
            return;
        }
        apply_native_nat_nft(nh, iface, want_masq, mtu, want_flow_offload, dmz_ip, warnings).await;
    } else if Path::new(&crate::paths::p("/usr/sbin/iptables")).exists() {
        apply_native_nat_iptables(nh, iface, want_masq, mtu, warnings).await;
    }
}

pub(super) async fn apply_native_nat_nft(
    nh: &mut NativeHandles,
    iface: &str,
    want_masq: bool,
    mtu: u32,
    want_flow_offload: bool,
    dmz_ip: Option<Ipv4Addr>,
    warnings: &mut Vec<String>,
) {
    let prev = nh.native_nat.take();
    let mut st = NativeNatState {
        iface: iface.to_string(),
        link_mtu: mtu,
        dmz_ip,
        ..Default::default()
    };
    let include_masq = if want_masq {
        let covered = match run(NFT_BIN, &["list", "chain", "inet", "fw4", "srcnat"], ExecOpts::new(5, 32 * KIB)).await {
            Ok(out) if out.ok() => fw4_chain_covers_iface(&out.stdout_str(), iface),
            _ => false,
        };
        !covered
    } else {
        false
    };
    let mut plan = read_native_fw4_forward_plan(iface).await;
    let ops_for = |plan: &Option<Fw4ForwardPlan>| {
        plan.as_ref()
            .and_then(|p| build_native_fw4_forward_ops(p, iface).ok())
            .unwrap_or_default()
    };
    let mut fwd_ops = ops_for(&plan);
    // A flowtable that stays as it is can be kept across a rule refresh; anything else
    // (first load, interface change, flowtable going away) rebuilds the table in place.
    let keep_flowtable = want_flow_offload
        && prev.as_ref().is_some_and(|p| p.flow_offload && p.iface == iface);
    let mode = if keep_flowtable { NatTableMode::Flush } else { NatTableMode::Recreate };

    let mut fwd_done = false;
    let mut first_err = None;
    match build_native_nat_nft_script_with_dmz(iface, include_masq, mtu, want_flow_offload, mode, dmz_ip) {
        Ok(script) => match nft_load(format!("{script}{fwd_ops}")).await {
            Ok(()) => {
                st.nft_table = true;
                st.flow_offload = want_flow_offload;
                fwd_done = true;
            }
            Err(e) => {
                // The rule handles come from a listing read before the load. If fw4 reloaded
                // in between they are gone and the kernel rejects the whole transaction:
                // read the chain again and, if it changed, send the same transaction once more.
                let fresh = read_native_fw4_forward_plan(iface).await;
                let fresh_ops = ops_for(&fresh);
                if fresh_ops != fwd_ops {
                    plan = fresh;
                    fwd_ops = fresh_ops;
                    match nft_load(format!("{script}{fwd_ops}")).await {
                        Ok(()) => {
                            st.nft_table = true;
                            st.flow_offload = want_flow_offload;
                            fwd_done = true;
                        }
                        Err(e2) => first_err = Some(e2),
                    }
                } else {
                    first_err = Some(e);
                }
            }
        },
        Err(e) => warnings.push(format!("native NAT/MSS script: {e}")),
    }
    if let Some(err) = first_err {
        if want_flow_offload {
            warnings.push(format!(
                "flow offload not applied (flowtable refused: {err}); forwarding uses the standard path"
            ));
            if let Ok(script) =
                build_native_nat_nft_script_with_dmz(iface, include_masq, mtu, false, NatTableMode::Recreate, dmz_ip)
                && nft_load(format!("{script}{fwd_ops}")).await.is_ok()
            {
                st.nft_table = true;
                fwd_done = true;
            }
        }
        if !st.nft_table {
            // Step-by-step fallback: the table by itself, then the forward rule by itself.
            // The table script replaces the old table inside its own transaction, so an
            // existing masquerade/clamp stays in force until the new one is loaded.
            match build_native_nat_nft_script_with_dmz(iface, include_masq, mtu, false, NatTableMode::Recreate, dmz_ip) {
                Ok(script) => match nft_load(script).await {
                    Ok(()) => st.nft_table = true,
                    Err(e) => warnings.push(format!("native NAT/MSS nft: {e} (transaction: {err})")),
                },
                Err(e) => warnings.push(format!("native NAT/MSS script: {e}")),
            }
            plan = read_native_fw4_forward_plan(iface).await;
            if let Some(p) = plan.as_ref() {
                match build_native_fw4_forward_ops(p, iface) {
                    Ok(ops) if ops.is_empty() => fwd_done = true,
                    Ok(ops) => match nft_load(ops).await {
                        Ok(()) => fwd_done = true,
                        Err(e) => warnings.push(format!("native fw4 forward: {e}")),
                    },
                    Err(e) => warnings.push(format!("native fw4 forward: {e}")),
                }
            }
        }
    }

    match plan.as_ref() {
        Some(p) => {
            st.fw4_forward = p.native_owned() && (fwd_done || p.native_present);
            // Writing the include is left to `sync_native_fw4_include`, after the route.
            if !st.fw4_forward && p.covered_by_fw4 {
                remove_native_fw4_include();
            }
        }
        // fw4 is not loaded right now: leave the include alone, the heal re-evaluates.
        None => st.fw4_forward = prev.as_ref().is_some_and(|p| p.fw4_forward && p.iface == iface),
    }

    nh.native_nat = if native_nat_state_is_empty(&st) { prev } else { Some(st) };
}

/// Bring the persistent fw4 include in line with the applied forward rule. Kept out of
/// `apply_native_nat` because that runs before the default route is installed and
/// `fw4 check` renders and validates the whole ruleset (seconds, 30 s if fw4 hangs):
/// callers run this once the bearer is already forwarding.
pub(super) async fn sync_native_fw4_include(nh: &mut NativeHandles, warnings: &mut Vec<String>) {
    let Some(iface) = nh
        .native_nat
        .as_ref()
        .filter(|st| st.fw4_forward)
        .map(|st| st.iface.clone())
    else {
        return;
    };
    ensure_native_fw4_include(nh, &iface, warnings).await;
}

pub(super) async fn apply_native_nat_iptables(
    nh: &mut NativeHandles,
    iface: &str,
    want_masq: bool,
    mtu: u32,
    warnings: &mut Vec<String>,
) {
    let ipt_bin = "/usr/sbin/iptables";
    let ip6t_bin = "/usr/sbin/ip6tables";
    // Rules are only removed when they would be wrong (other interface or MTU). Otherwise
    // what is already installed stays in place and only missing rules are appended.
    let reusable = nh
        .native_nat
        .as_ref()
        .is_some_and(|p| p.iface == iface && p.link_mtu == mtu && !p.nft_table);
    if !reusable {
        teardown_native_nat(nh, warnings).await;
    }
    let mut st = nh.native_nat.take().unwrap_or_else(|| NativeNatState {
        iface: iface.to_string(),
        link_mtu: mtu,
        ..Default::default()
    });
    if !want_masq && st.ipt_nat {
        let _ = run(
            ipt_bin,
            &["-t", "nat", "-D", "POSTROUTING", "-o", iface, "-m", "comment", "--comment", "qm_native", "-j", "MASQUERADE"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
        st.ipt_nat = false;
    }

    {
        if want_masq
            && let Ok(out) = run(ipt_bin, &["-t", "nat", "-S", "POSTROUTING"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
            && !ipt_oif_covers_iface(&out.stdout_str(), iface)
        {
            match run(
                ipt_bin,
                &["-t", "nat", "-A", "POSTROUTING", "-o", iface, "-m", "comment", "--comment", "qm_native", "-j", "MASQUERADE"],
                ExecOpts::new(5, 16 * KIB),
            )
            .await
            {
                Ok(r) if r.ok() => st.ipt_nat = true,
                Ok(r) => warnings.push(format!("native NAT iptables: {}", r.err_summary("iptables"))),
                Err(e) => warnings.push(format!("native NAT iptables exec: {e}")),
            }
        }
        if let Ok(out) = run(ipt_bin, &["-t", "filter", "-S", "zone_wan_dest_accept"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
            && !ipt_oif_covers_iface(&out.stdout_str(), iface)
        {
            match run(
                ipt_bin,
                &["-t", "filter", "-A", "zone_wan_dest_accept", "-o", iface, "-m", "comment", "--comment", "qm_native", "-j", "ACCEPT"],
                ExecOpts::new(5, 16 * KIB),
            )
            .await
            {
                Ok(r) if r.ok() => st.ipt_forward = true,
                Ok(r) => warnings.push(format!("native forward iptables: {}", r.err_summary("iptables"))),
                Err(e) => warnings.push(format!("native forward iptables exec: {e}")),
            }
        }
        if Path::new(&crate::paths::p(ip6t_bin)).exists()
            && let Ok(out) = run(ip6t_bin, &["-t", "filter", "-S", "zone_wan_dest_accept"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
            && !ipt_oif_covers_iface(&out.stdout_str(), iface)
        {
            match run(
                ip6t_bin,
                &["-t", "filter", "-A", "zone_wan_dest_accept", "-o", iface, "-m", "comment", "--comment", "qm_native", "-j", "ACCEPT"],
                ExecOpts::new(5, 16 * KIB),
            )
            .await
            {
                Ok(r) if r.ok() => st.ip6t_forward = true,
                Ok(r) => warnings.push(format!("native forward ip6tables: {}", r.err_summary("ip6tables"))),
                Err(e) => warnings.push(format!("native forward ip6tables exec: {e}")),
            }
        }
        if let Ok(out) = run(ipt_bin, &["-t", "mangle", "-S", "FORWARD"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
        {
            let rules = out.stdout_str();
            let need_out = !ipt_tcpmss_covers_dir(&rules, "-o", iface);
            let need_in = !ipt_tcpmss_covers_dir(&rules, "-i", iface);
            if mtu < 1500 {
                let mss4 = (mtu - 40).to_string();
                if need_out {
                    let r_out = run(
                        ipt_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", &mss4],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_out.is_ok_and(|r| r.ok()) {
                        st.ipt_mss_out_arg = Some(mss4.clone());
                    }
                }
                if need_in {
                    let r_in = run(
                        ipt_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-i", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", &mss4],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_in.is_ok_and(|r| r.ok()) {
                        st.ipt_mss_in_arg = Some(mss4);
                    }
                }
            } else {
                if need_out {
                    let r_out = run(
                        ipt_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_out.is_ok_and(|r| r.ok()) {
                        st.ipt_mss_out_arg = Some("pmtu".into());
                    }
                }
                if need_in {
                    let r_in = run(
                        ipt_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-i", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_in.is_ok_and(|r| r.ok()) {
                        st.ipt_mss_in_arg = Some("pmtu".into());
                    }
                }
            }
        }
        if Path::new(&crate::paths::p(ip6t_bin)).exists()
            && let Ok(out) = run(ip6t_bin, &["-t", "mangle", "-S", "FORWARD"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
        {
            let rules = out.stdout_str();
            let need_out = !ipt_tcpmss_covers_dir(&rules, "-o", iface);
            let need_in = !ipt_tcpmss_covers_dir(&rules, "-i", iface);
            if mtu < 1500 {
                let mss6 = (mtu - 60).to_string();
                if need_out {
                    let r_out = run(
                        ip6t_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", &mss6],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_out.is_ok_and(|r| r.ok()) {
                        st.ip6t_mss_out_arg = Some(mss6.clone());
                    }
                }
                if need_in {
                    let r_in = run(
                        ip6t_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-i", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", &mss6],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_in.is_ok_and(|r| r.ok()) {
                        st.ip6t_mss_in_arg = Some(mss6);
                    }
                }
            } else {
                if need_out {
                    let r_out = run(
                        ip6t_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_out.is_ok_and(|r| r.ok()) {
                        st.ip6t_mss_out_arg = Some("pmtu".into());
                    }
                }
                if need_in {
                    let r_in = run(
                        ip6t_bin,
                        &["-t", "mangle", "-A", "FORWARD", "-i", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await;
                    if r_in.is_ok_and(|r| r.ok()) {
                        st.ip6t_mss_in_arg = Some("pmtu".into());
                    }
                }
            }
        }
    }

    if !native_nat_state_is_empty(&st) {
        nh.native_nat = Some(st);
    }
}

pub(super) async fn delete_ipt_mss_rule(bin: &str, dir_flag: &str, iface: &str, mss_arg: &str) {
    if mss_arg == "pmtu" {
        let _ = run(
            bin,
            &["-t", "mangle", "-D", "FORWARD", dir_flag, iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    } else {
        let _ = run(
            bin,
            &["-t", "mangle", "-D", "FORWARD", dir_flag, iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "qm_native", "-j", "TCPMSS", "--set-mss", mss_arg],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    }
}

pub(super) async fn teardown_native_nat(nh: &mut NativeHandles, warnings: &mut Vec<String>) {
    let Some(st) = nh.native_nat.take() else {
        return;
    };
    let nft_bin = "/usr/sbin/nft";
    let ipt_bin = "/usr/sbin/iptables";
    let ip6t_bin = "/usr/sbin/ip6tables";
    if st.nft_table || st.flow_offload {
        let _ = run(nft_bin, &["delete", "table", "inet", "qm_native_nat"], ExecOpts::new(5, 16 * KIB)).await;
    }
    if st.fw4_forward {
        match run(nft_bin, &["-a", "list", "chain", "inet", "fw4", "accept_to_wan"], ExecOpts::new(5, 32 * KIB)).await {
            Ok(out) if out.ok() => {
                for h in extract_qm_native_nft_handles(&out.stdout_str()) {
                    let hs = h.to_string();
                    match run(
                        nft_bin,
                        &["delete", "rule", "inet", "fw4", "accept_to_wan", "handle", &hs],
                        ExecOpts::new(5, 16 * KIB),
                    )
                    .await
                    {
                        Ok(r) if !r.ok() => warnings.push(format!("delete fw4 rule {hs}: {}", r.err_summary("nft"))),
                        Err(e) => warnings.push(format!("delete fw4 rule {hs}: {e}")),
                        _ => {}
                    }
                }
            }
            Ok(out) => warnings.push(format!("list fw4 accept_to_wan: {}", out.err_summary("nft"))),
            Err(e) => warnings.push(format!("list fw4 accept_to_wan exec: {e}")),
        }
    }
    if st.ipt_nat {
        let _ = run(
            ipt_bin,
            &["-t", "nat", "-D", "POSTROUTING", "-o", &st.iface, "-m", "comment", "--comment", "qm_native", "-j", "MASQUERADE"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    }
    if st.ipt_forward {
        let _ = run(
            ipt_bin,
            &["-t", "filter", "-D", "zone_wan_dest_accept", "-o", &st.iface, "-m", "comment", "--comment", "qm_native", "-j", "ACCEPT"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    }
    if st.ip6t_forward {
        let _ = run(
            ip6t_bin,
            &["-t", "filter", "-D", "zone_wan_dest_accept", "-o", &st.iface, "-m", "comment", "--comment", "qm_native", "-j", "ACCEPT"],
            ExecOpts::new(5, 16 * KIB),
        )
        .await;
    }
    if let Some(ref mss_arg) = st.ipt_mss_out_arg {
        delete_ipt_mss_rule(ipt_bin, "-o", &st.iface, mss_arg).await;
    }
    if let Some(ref mss_arg) = st.ipt_mss_in_arg {
        delete_ipt_mss_rule(ipt_bin, "-i", &st.iface, mss_arg).await;
    }
    if let Some(ref mss_arg) = st.ip6t_mss_out_arg {
        delete_ipt_mss_rule(ip6t_bin, "-o", &st.iface, mss_arg).await;
    }
    if let Some(ref mss_arg) = st.ip6t_mss_in_arg {
        delete_ipt_mss_rule(ip6t_bin, "-i", &st.iface, mss_arg).await;
    }
}

/// Parse `iptables -S <chain>` output and build `-D ...` delete argv lists for any
/// orphaned rules carrying `--comment qm_native` (or `--comment "qm_native"`).
pub(crate) fn extract_qm_native_ipt_delete_args(rules_text: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for line in rules_text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("-A ") {
            continue;
        }
        if !trimmed.contains("--comment qm_native") && !trimmed.contains("--comment \"qm_native\"") {
            continue;
        }
        let mut args = Vec::new();
        for tok in trimmed.split_whitespace() {
            let clean = tok.trim_matches('"');
            if args.is_empty() && clean == "-A" {
                args.push("-D".to_string());
            } else {
                args.push(clean.to_string());
            }
        }
        if args.len() >= 2 {
            out.push(args);
        }
    }
    out
}

/// Remove any orphaned `qm_native` nftables / iptables / ip6tables rules left behind
/// by a previous crash before re-applying or restoring vendor mode (all non-blocking).
pub(crate) async fn cleanup_orphaned_native_firewall_rules(warnings: &mut Vec<String>, leaving_native: bool) {
    let nft_bin = "/usr/sbin/nft";
    if leaving_native {
        // Native mode is being left: fw4 must stop re-creating the forward rule on reload.
        remove_native_fw4_include();
    }
    let ipt_bin = "/usr/sbin/iptables";
    let ip6t_bin = "/usr/sbin/ip6tables";

    if Path::new(&crate::paths::p(nft_bin)).exists() {
        let _ = run(nft_bin, &["delete", "table", "inet", "qm_native_nat"], ExecOpts::new(5, 16 * KIB)).await;
        if let Ok(out) = run(nft_bin, &["-a", "list", "chain", "inet", "fw4", "accept_to_wan"], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
        {
            for h in extract_qm_native_nft_handles(&out.stdout_str()) {
                let hs = h.to_string();
                if let Ok(r) = run(
                    nft_bin,
                    &["delete", "rule", "inet", "fw4", "accept_to_wan", "handle", &hs],
                    ExecOpts::new(5, 16 * KIB),
                )
                .await
                    && !r.ok()
                {
                    warnings.push(format!("orphan fw4 handle {hs}: {}", r.err_summary("nft")));
                }
            }
        }
    }

    for (bin, table, chain) in [
        (ipt_bin, "nat", "POSTROUTING"),
        (ipt_bin, "filter", "zone_wan_dest_accept"),
        (ipt_bin, "mangle", "FORWARD"),
        (ip6t_bin, "filter", "zone_wan_dest_accept"),
        (ip6t_bin, "mangle", "FORWARD"),
    ] {
        if !Path::new(&crate::paths::p(bin)).exists() {
            continue;
        }
        if let Ok(out) = run(bin, &["-t", table, "-S", chain], ExecOpts::new(5, 32 * KIB)).await
            && out.ok()
        {
            for del_tail in extract_qm_native_ipt_delete_args(&out.stdout_str()) {
                let mut argv: Vec<&str> = vec!["-t", table];
                argv.extend(del_tail.iter().map(String::as_str));
                let _ = run(bin, &argv, ExecOpts::new(5, 16 * KIB)).await;
            }
        }
    }
}

/// Put back whatever part of the native firewall state is missing, and nothing else:
/// a lost forward-accept rule (fw4 reload) is re-added by itself, without touching the
/// NAT/MSS table; the table is only reloaded when it is gone or the MTU changed.
pub(super) async fn heal_native_firewall_if_needed(
    nh: &mut NativeHandles,
    iface: &str,
    want_masq: bool,
    link_mtu: u32,
    want_flow_offload: bool,
    dmz_ip: Option<Ipv4Addr>,
    warnings: &mut Vec<String>,
) -> bool {
    let ipt_bin = "/usr/sbin/iptables";
    let ip6t_bin = "/usr/sbin/ip6tables";
    let mtu_changed = nh
        .native_nat
        .as_ref()
        .is_some_and(|st| st.link_mtu != link_mtu.clamp(1280, 1500));
    let dmz_changed = nh
        .native_nat
        .as_ref()
        .is_some_and(|st| st.dmz_ip != dmz_ip);
    if Path::new(&crate::paths::p(NFT_BIN)).exists() {
        if super::firewall_nft::load_firewall_config().enabled {
            let table_missing = run("nft", &["list", "table", "inet", "cellcore"], ExecOpts::new(5, 16 * KIB))
                .await
                .is_ok_and(|o| !o.ok());
            let not_yet_cellcore = nh.native_nat.as_ref().is_none_or(|st| !st.cellcore_table);
            if table_missing || mtu_changed || dmz_changed || not_yet_cellcore {
                apply_native_nat(nh, iface, want_masq, link_mtu, want_flow_offload, dmz_ip, warnings).await;
                return true;
            }
            return false;
        }
        let table_missing = run(NFT_BIN, &["list", "table", "inet", "qm_native_nat"], ExecOpts::new(5, 16 * KIB))
            .await
            .is_ok_and(|o| !o.ok());
        if table_missing || mtu_changed || dmz_changed {
            apply_native_nat(nh, iface, want_masq, link_mtu, want_flow_offload, dmz_ip, warnings).await;
            sync_native_fw4_include(nh, warnings).await;
            return true;
        }
        let Some(plan) = read_native_fw4_forward_plan(iface).await else {
            return false;
        };
        let ops = match build_native_fw4_forward_ops(&plan, iface) {
            Ok(ops) => ops,
            Err(e) => {
                warnings.push(format!("native fw4 forward: {e}"));
                return false;
            }
        };
        let mut healed = false;
        let mut owned = plan.native_owned() && plan.native_present;
        if !ops.is_empty() {
            match nft_load(ops).await {
                Ok(()) => {
                    healed = true;
                    owned = plan.native_owned();
                }
                Err(e) => warnings.push(format!("native fw4 forward: {e}")),
            }
        }
        if owned {
            ensure_native_fw4_include(nh, iface, warnings).await;
        } else if plan.covered_by_fw4 {
            remove_native_fw4_include();
        }
        if let Some(st) = nh.native_nat.as_mut() {
            st.fw4_forward = owned;
        }
        return healed;
    }
    let missing = if Path::new(&crate::paths::p(ipt_bin)).exists() {
        let fwd_missing = match run(ipt_bin, &["-t", "filter", "-S", "zone_wan_dest_accept"], ExecOpts::new(5, 32 * KIB)).await {
            Ok(o) if o.ok() => !ipt_oif_covers_iface(&o.stdout_str(), iface),
            _ => false,
        };
        let fwd6_missing = if Path::new(&crate::paths::p(ip6t_bin)).exists() {
            match run(ip6t_bin, &["-t", "filter", "-S", "zone_wan_dest_accept"], ExecOpts::new(5, 32 * KIB)).await {
                Ok(o) if o.ok() => !ipt_oif_covers_iface(&o.stdout_str(), iface),
                _ => false,
            }
        } else {
            false
        };
        let mss_missing = match run(ipt_bin, &["-t", "mangle", "-S", "FORWARD"], ExecOpts::new(5, 32 * KIB)).await {
            Ok(o) if o.ok() => !ipt_rules_cover_iface(&o.stdout_str(), iface),
            _ => false,
        };
        let mss6_missing = if Path::new(&crate::paths::p(ip6t_bin)).exists() {
            match run(ip6t_bin, &["-t", "mangle", "-S", "FORWARD"], ExecOpts::new(5, 32 * KIB)).await {
                Ok(o) if o.ok() => !ipt_rules_cover_iface(&o.stdout_str(), iface),
                _ => false,
            }
        } else {
            false
        };
        fwd_missing || fwd6_missing || mss_missing || mss6_missing
    } else {
        false
    };
    if missing || mtu_changed {
        // The iptables path appends only the rules that are absent.
        apply_native_nat(nh, iface, want_masq, link_mtu, want_flow_offload, dmz_ip, warnings).await;
    }
    missing || mtu_changed
}


pub(super) async fn stop_vendor_cm_daemons() {
    for init in [
        "/etc/init.d/QCMAP_ConnectionManagerd.init",
        "/etc/init.d/netmgrd",
        "/etc/init.d/QCMAP_ConnectionManager",
    ] {
        let p = crate::paths::p(init);
        if Path::new(&p).exists() {
            let _ = run(init, &["stop"], ExecOpts::new(15, 16 * KIB)).await;
        }
    }
}

pub(super) async fn start_vendor_cm_daemons() {
    for init in [
        "/etc/init.d/netmgrd",
        "/etc/init.d/QCMAP_ConnectionManagerd.init",
        "/etc/init.d/QCMAP_ConnectionManager",
    ] {
        let p = crate::paths::p(init);
        if Path::new(&p).exists() {
            let _ = run(init, &["start"], ExecOpts::new(15, 16 * KIB)).await;
        }
    }
}


/// Whether a refresh of the native firewall state replaces it in place (one nft
/// transaction) so that it must not be torn down first. Only the nftables path does;
/// the iptables rules are added one by one and are removed before a re-apply.
pub(super) fn native_nat_refresh_is_atomic() -> bool {
    Path::new(&crate::paths::p(NFT_BIN)).exists()
}


pub(crate) fn build_conntrack_eviction_args(
    prev_v4: Option<&str>,
    v4_changed: bool,
    prev_v6_key: Option<&(String, u8)>,
    prev_v6_ip: Option<&str>,
    v6_changed: bool,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    // Only flush conntrack entries bound to a *previous* WAN address/prefix when the bearer re-IPs
    // or recovers from SSR; never run global `conntrack -F` (which drops LAN management SSH sessions!).
    if v4_changed
        && let Some(old_ip) = prev_v4
        && old_ip.parse::<Ipv4Addr>().is_ok()
    {
        cmds.push(vec!["-D".into(), "-q".into(), old_ip.into()]);
        cmds.push(vec!["-D".into(), "-s".into(), old_ip.into()]);
    }
    if v6_changed {
        let mut flushed_v6 = false;
        if let Some((prefix64, plen)) = prev_v6_key {
            let prefix_net = format!("{prefix64}::");
            if prefix_net.parse::<Ipv6Addr>().is_ok() && *plen <= 128 {
                let cidr = format!("{prefix_net}/{plen}");
                cmds.push(vec!["-D".into(), "-f".into(), "ipv6".into(), "-s".into(), cidr.clone()]);
                cmds.push(vec!["-D".into(), "-f".into(), "ipv6".into(), "-q".into(), cidr]);
                flushed_v6 = true;
            }
        }
        if !flushed_v6
            && let Some(old_v6) = prev_v6_ip
            && old_v6.parse::<Ipv6Addr>().is_ok()
        {
            cmds.push(vec!["-D".into(), "-f".into(), "ipv6".into(), "-s".into(), old_v6.into()]);
            cmds.push(vec!["-D".into(), "-f".into(), "ipv6".into(), "-q".into(), old_v6.into()]);
        }
    }
    cmds
}

pub(super) async fn flush_stale_wan_conntrack_and_reload_odhcpd(
    prev_v4: Option<&str>,
    v4_changed: bool,
    prev_v6_key: Option<&(String, u8)>,
    prev_v6_ip: Option<&str>,
    v6_changed: bool,
) -> bool {
    let cmds = build_conntrack_eviction_args(prev_v4, v4_changed, prev_v6_key, prev_v6_ip, v6_changed);
    if !cmds.is_empty() {
        for bin in ["/usr/sbin/conntrack", "/sbin/conntrack"] {
            if Path::new(&crate::paths::p(bin)).exists() {
                for argv in &cmds {
                    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                    let _ = run(bin, &refs, ExecOpts::new(3, 16 * KIB)).await;
                }
                break;
            }
        }
    }
    // Reload `odhcpd` on both initial Native IPv6 prefix attach (`prev_v6_key.is_none()`)
    // and subsequent prefix changes so LAN clients receive RA/DHCPv6 immediately.
    if v6_changed {
        reload_odhcpd_if_present().await
    } else {
        false
    }
}


/// Whether the opt-in flowtable should be installed for this configuration; says why not.
pub(super) fn effective_flow_offload(cfg: &DataplaneConfig, warnings: &mut Vec<String>) -> bool {
    if !cfg.flow_offload {
        return false;
    }
    match flow_offload_refusal(cfg.preserve_ipa_offload, cfg.ippt, is_sfe_loaded()) {
        Some(why) => {
            warnings.push(why.to_string());
            false
        }
        None => true,
    }
}

