//! Keep-or-revert for MBN (carrier configuration) changes.
//!
//! An MBN `Select` or `Deactivate` only takes effect when the modem restarts,
//! and while it restarts the AT channel is gone. So a trial of an MBN change
//! restarts the modem itself ([`restart_modem`]: QMI DMS offline then reset,
//! the same path as the AT wedge recovery), and the keep window only starts
//! once the modem answers again and the link has had a fair chance (see the
//! stages in [`crate::revert`]).
//!
//! The inverse of a change is never "undo the command" (`Deactivate` has no
//! inverse): it is "re-select what was loaded before", from the
//! [`MbnSnapshot`] taken before the first write, followed by another restart
//! when the loaded configuration differs from it.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{
    parsers::{MbnProfile, parse_mbn_list},
    qmi::{SVC_PDC, pdc, qrtr},
    revert::Trial,
    smd::Priority,
    state::AppState,
};

/// The MBN state that a trial records and restores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct MbnSnapshot {
    /// `AT+QMBNCFG="AutoSel"`: the modem picks the configuration from the SIM.
    pub auto_sel: bool,
    /// The profile selected for the next restart (empty: none).
    pub selected: String,
    /// The profile the modem loaded (empty: none).
    pub activated: String,
}

impl MbnSnapshot {
    /// The same selection and AutoSel. What is *loaded* only changes at a
    /// restart, so it does not decide whether someone changed the setting.
    pub fn same_setting(&self, other: &MbnSnapshot) -> bool {
        self.auto_sel == other.auto_sel && self.selected == other.selected
    }

    pub fn describe(&self) -> String {
        let loaded = if self.activated.is_empty() { "none".to_string() } else { self.activated.clone() };
        let selected = if self.selected.is_empty() { "none".to_string() } else { self.selected.clone() };
        format!("loaded {loaded}, selected {selected}, AutoSel {}", if self.auto_sel { "on" } else { "off" })
    }
}

/// What a request asks of the MBN configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MbnAction {
    AutoSel(bool),
    Select(String),
    Deactivate,
}

impl MbnAction {
    pub fn command(&self) -> String {
        match self {
            MbnAction::AutoSel(on) => format!("AT+QMBNCFG=\"AutoSel\",{}", u8::from(*on)),
            MbnAction::Select(name) => format!("AT+QMBNCFG=\"Select\",\"{name}\""),
            MbnAction::Deactivate => "AT+QMBNCFG=\"Deactivate\"".to_string(),
        }
    }

    /// The setting after this action (what is loaded does not change until a restart).
    pub fn target(&self, cur: &MbnSnapshot) -> MbnSnapshot {
        let mut t = cur.clone();
        match self {
            MbnAction::AutoSel(on) => t.auto_sel = *on,
            MbnAction::Select(name) => t.selected = name.clone(),
            MbnAction::Deactivate => t.selected.clear(),
        }
        t
    }
}

#[derive(Debug, Clone)]
enum PdcError {
    Unavailable(String),
    Dispatched { uncertain: bool, msg: String },
}

async fn open_pdc_client() -> Result<(std::sync::Arc<qrtr::QrtrServiceClient>, tokio::sync::mpsc::Receiver<crate::qmi::QmiIndication>), PdcError> {
    let bus = qrtr::shared_bus().map_err(|e| PdcError::Unavailable(format!("QRTR bus unavailable: {e}")))?;
    let (ind_tx, ind_rx) = tokio::sync::mpsc::channel(16);
    let client = bus
        .open_service(SVC_PDC, "PDC-mbn", ind_tx, Duration::from_secs(3))
        .await
        .map_err(|e| PdcError::Unavailable(format!("QMI PDC service unavailable: {e}")))?;
    Ok((client, ind_rx))
}

async fn resolve_pdc_config_name(
    client: &dyn crate::qmi::QmiClient,
    ind_rx: &mut tokio::sync::mpsc::Receiver<crate::qmi::QmiIndication>,
    id: &[u8],
    fallback_hex: &str,
    token: u32,
) -> (String, String) {
    match pdc::get_config_info(client, ind_rx, pdc::PDC_CONFIG_TYPE_SOFTWARE, id, token).await {
        Ok(info) => {
            let name = info
                .description
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| fallback_hex.to_string());
            let version = info
                .version
                .map(|v| format!("0x{v:08X}"))
                .unwrap_or_default();
            (name, version)
        }
        Err(_) => (fallback_hex.to_string(), String::new()),
    }
}

/// List software MBN profiles over pure-Rust `AF_QIPCRTR` `QMI_PDC` (`0x24`).
/// Returns `Err` when `QMI_PDC` is unavailable or returns duplicate/ambiguous records.
pub async fn list_profiles_pdc() -> Result<Vec<MbnProfile>, String> {
    let (client, mut ind_rx) = open_pdc_client().await.map_err(|e| match e {
        PdcError::Unavailable(m) | PdcError::Dispatched { msg: m, .. } => m,
    })?;
    let listed = pdc::list_configs(client.as_ref(), &mut ind_rx, pdc::PDC_CONFIG_TYPE_SOFTWARE, 1)
        .await
        .map_err(|e| format!("PDC list_configs: {e}"))?;
    if listed.is_empty() {
        return Err("QMI PDC reported no software MBN configs".into());
    }
    let selected = pdc::get_selected_config(client.as_ref(), &mut ind_rx, pdc::PDC_CONFIG_TYPE_SOFTWARE, 2)
        .await
        .map_err(|e| format!("PDC get_selected_config: {e}"))?;
    let mut profiles = Vec::with_capacity(listed.len());
    let mut seen_ids: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (idx, cfg) in listed.iter().enumerate() {
        if !seen_ids.insert(cfg.id.clone()) {
            return Err("QMI PDC returned duplicate MBN config IDs".into());
        }
        let token = 10u32.saturating_add(idx as u32);
        let (name, version) = resolve_pdc_config_name(
            client.as_ref(),
            &mut ind_rx,
            &cfg.id,
            &cfg.id_hex,
            token,
        )
        .await;
        if !seen_names.insert(name.to_ascii_lowercase()) {
            return Err(format!("QMI PDC returned duplicate MBN config name '{name}'"));
        }
        let is_active = selected.active_id.as_deref() == Some(cfg.id.as_slice());
        let is_selected = selected.pending_id.as_deref() == Some(cfg.id.as_slice())
            || (selected.pending_id.is_none() && is_active);
        profiles.push(MbnProfile {
            index: idx as i32,
            selected: is_selected,
            activated: is_active,
            name,
            version,
            date: String::new(),
        });
    }
    Ok(profiles)
}

async fn read_autosel_strict(app: &AppState) -> Result<bool, String> {
    let auto = app
        .smd
        .exec("AT+QMBNCFG=\"AutoSel\"", Priority::Interactive, Duration::from_secs(4))
        .await
        .map_err(|e| format!("MBN AutoSel: {e}"))?;
    if !auto.ok {
        return Err(format!("MBN AutoSel refused: {}", auto.body.trim()));
    }
    parse_autosel(&auto.body)
        .ok_or_else(|| format!("MBN AutoSel ambiguous or unreadable: {}", auto.body.trim()))
}

async fn pdc_read_snapshot(app: &AppState) -> Result<MbnSnapshot, PdcError> {
    let (client, mut ind_rx) = open_pdc_client().await?;
    let listed = pdc::list_configs(client.as_ref(), &mut ind_rx, pdc::PDC_CONFIG_TYPE_SOFTWARE, 1)
        .await
        .map_err(|e| PdcError::Dispatched {
            uncertain: false,
            msg: format!("PDC list_configs: {e}"),
        })?;
    if listed.is_empty() {
        return Err(PdcError::Dispatched {
            uncertain: false,
            msg: "QMI PDC reported no MBN profiles".into(),
        });
    }
    let mut seen_ids: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    for cfg in &listed {
        if !seen_ids.insert(cfg.id.clone()) {
            return Err(PdcError::Dispatched {
                uncertain: false,
                msg: "QMI PDC reported duplicate MBN profile IDs".into(),
            });
        }
    }
    let sel = pdc::get_selected_config(client.as_ref(), &mut ind_rx, pdc::PDC_CONFIG_TYPE_SOFTWARE, 2)
        .await
        .map_err(|e| PdcError::Dispatched {
            uncertain: false,
            msg: format!("PDC get_selected_config: {e}"),
        })?;

    let activated = match (sel.active_id.as_deref(), sel.active_id_hex.as_deref()) {
        (Some(id), Some(hex_id)) => {
            resolve_pdc_config_name(client.as_ref(), &mut ind_rx, id, hex_id, 3)
                .await
                .0
        }
        _ => String::new(),
    };
    let selected = match (sel.pending_id.as_deref(), sel.pending_id_hex.as_deref()) {
        (Some(id), Some(hex_id)) => {
            resolve_pdc_config_name(client.as_ref(), &mut ind_rx, id, hex_id, 4)
                .await
                .0
        }
        _ => activated.clone(),
    };
    // PDC has no AutoSel flag: require unambiguous AT+QMBNCFG="AutoSel" readback
    // rather than treating PDC selection as AutoSel evidence.
    let auto_sel = read_autosel_strict(app)
        .await
        .map_err(|msg| PdcError::Dispatched {
            uncertain: false,
            msg,
        })?;

    Ok(MbnSnapshot {
        auto_sel,
        selected,
        activated,
    })
}

async fn pdc_select_and_activate(name: &str) -> Result<String, PdcError> {
    let (client, mut ind_rx) = open_pdc_client().await?;
    let listed = pdc::list_configs(client.as_ref(), &mut ind_rx, pdc::PDC_CONFIG_TYPE_SOFTWARE, 1)
        .await
        .map_err(|e| PdcError::Dispatched {
            uncertain: false,
            msg: format!("PDC list_configs: {e}"),
        })?;

    let mut matched_id: Option<Vec<u8>> = None;
    let mut seen_ids: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (idx, cfg) in listed.iter().enumerate() {
        if !seen_ids.insert(cfg.id.clone()) {
            return Err(PdcError::Dispatched {
                uncertain: false,
                msg: "QMI PDC returned duplicate MBN config IDs".into(),
            });
        }
        let token = 10u32.saturating_add(idx as u32);
        let (desc, _) = resolve_pdc_config_name(
            client.as_ref(),
            &mut ind_rx,
            &cfg.id,
            &cfg.id_hex,
            token,
        )
        .await;
        if !seen_names.insert(desc.to_ascii_lowercase()) {
            return Err(PdcError::Dispatched {
                uncertain: false,
                msg: format!("QMI PDC returned duplicate MBN config name '{desc}'"),
            });
        }
        if cfg.id_hex.eq_ignore_ascii_case(name) || desc.eq_ignore_ascii_case(name) {
            if matched_id.is_some() {
                return Err(PdcError::Dispatched {
                    uncertain: false,
                    msg: format!("PDC config '{name}' matches multiple profiles"),
                });
            }
            matched_id = Some(cfg.id.clone());
        }
    }
    let id = matched_id.ok_or_else(|| PdcError::Dispatched {
        uncertain: false,
        msg: format!("PDC config '{name}' not found"),
    })?;
    pdc::set_selected_config(client.as_ref(), pdc::PDC_CONFIG_TYPE_SOFTWARE, &id, 100)
        .await
        .map_err(|e| PdcError::Dispatched {
            uncertain: true,
            msg: format!("PDC set_selected_config: {e}"),
        })?;
    pdc::activate_config(client.as_ref(), pdc::PDC_CONFIG_TYPE_SOFTWARE, 101)
        .await
        .map_err(|e| PdcError::Dispatched {
            uncertain: true,
            msg: format!("PDC activate_config: {e}"),
        })?;
    Ok(format!("QMI PDC selected and activated {name}"))
}

async fn pdc_deactivate() -> Result<String, PdcError> {
    let (client, _ind_rx) = open_pdc_client().await?;
    pdc::deactivate_config(client.as_ref(), pdc::PDC_CONFIG_TYPE_SOFTWARE, 102)
        .await
        .map_err(|e| PdcError::Dispatched {
            uncertain: true,
            msg: format!("PDC deactivate_config: {e}"),
        })?;
    Ok("QMI PDC deactivated software config".into())
}

/// Strictly parse AT `AT+QMBNCFG="List"` output, rejecting damaged flags,
/// `ERROR` replies, duplicate profile names, conflicting selections (>1), or
/// conflicting activations (>1).
pub(crate) fn parse_mbn_list_strict(body: &str) -> Result<Vec<MbnProfile>, String> {
    use crate::parsers::{clean_at_lines_iter, split_csv_fields, unquote};

    for raw in body.lines() {
        let up = raw.trim().to_ascii_uppercase();
        if up == "ERROR"
            || up.starts_with("+CME ERROR")
            || up.starts_with("+CMS ERROR")
            || up == "COMMAND NOT SUPPORT"
        {
            return Err("MBN list reply contained ERROR".into());
        }
    }
    let mut out = Vec::new();
    let mut seen_names = std::collections::HashSet::new();
    let mut selected_count = 0usize;
    let mut activated_count = 0usize;
    for line in clean_at_lines_iter(body) {
        let Some(rest) = line.strip_prefix("+QMBNCFG:") else {
            continue;
        };
        let f = split_csv_fields(rest);
        let tag = f.first().map(|s| s.trim().trim_matches('"')).unwrap_or("");
        if !tag.eq_ignore_ascii_case("list") {
            continue;
        }
        let Some(index) = f.get(1).and_then(|s| s.trim().parse::<i32>().ok()) else {
            return Err(format!("damaged MBN index in line: {line}"));
        };
        let sel = match f.get(2).and_then(|s| s.trim().parse::<i32>().ok()) {
            Some(0) => false,
            Some(1) => {
                selected_count += 1;
                true
            }
            _ => return Err(format!("damaged MBN selected flag in line: {line}")),
        };
        let act = match f.get(3).and_then(|s| s.trim().parse::<i32>().ok()) {
            Some(0) => false,
            Some(1) => {
                activated_count += 1;
                true
            }
            _ => return Err(format!("damaged MBN activated flag in line: {line}")),
        };
        let name = unquote(f.get(4).map(String::as_str));
        if name.is_empty() {
            return Err(format!("missing MBN profile name in line: {line}"));
        }
        if !seen_names.insert(name.to_ascii_lowercase()) {
            return Err(format!("duplicate MBN profile name '{name}'"));
        }
        if selected_count > 1 {
            return Err("conflicting multiple selected MBN profiles".into());
        }
        if activated_count > 1 {
            return Err("conflicting multiple activated MBN profiles".into());
        }
        out.push(MbnProfile {
            index,
            selected: sel,
            activated: act,
            name,
            version: unquote(f.get(5).map(String::as_str)),
            date: unquote(f.get(6).map(String::as_str)),
        });
    }
    let _ = parse_mbn_list; // retain baseline helper compatibility
    if out.is_empty() {
        return Err("the modem reported no MBN profiles".into());
    }
    Ok(out)
}

/// Apply an MBN action, preferring pure-Rust `QMI_PDC` over `AF_QIPCRTR`.
/// Falls back to `AT+QMBNCFG` ONLY when `QMI_PDC` is unavailable; failure
/// after PDC dispatch never replays over AT.
pub async fn apply_action(app: &AppState, action: &MbnAction) -> Result<String, (bool, String)> {
    match action {
        MbnAction::Select(name) => match pdc_select_and_activate(name).await {
            Ok(msg) => return Ok(msg),
            Err(PdcError::Dispatched { uncertain, msg }) => return Err((uncertain, msg)),
            Err(PdcError::Unavailable(_)) => {}
        },
        MbnAction::Deactivate => match pdc_deactivate().await {
            Ok(msg) => return Ok(msg),
            Err(PdcError::Dispatched { uncertain, msg }) => return Err((uncertain, msg)),
            Err(PdcError::Unavailable(_)) => {}
        },
        MbnAction::AutoSel(_) => {}
    }
    let cmd = action.command();
    match app.smd.exec(cmd.clone(), Priority::Interactive, Duration::from_secs(8)).await {
        Ok(r) if r.ok => Ok(r.body),
        Ok(r) => Err((false, format!("The modem refused {cmd}: {}", r.body.trim()))),
        Err(e) => Err((true, format!("{cmd} was not confirmed by the modem: {e}"))),
    }
}

/// Read the MBN list and AutoSel, preferring `QMI_PDC` over `AF_QIPCRTR` and
/// falling back to `AT+QMBNCFG` only when `QMI_PDC` is unavailable.
pub async fn read(app: &AppState) -> Result<MbnSnapshot, String> {
    match pdc_read_snapshot(app).await {
        Ok(snap) => return Ok(snap),
        Err(PdcError::Dispatched { msg, .. }) => return Err(msg),
        Err(PdcError::Unavailable(_)) => {}
    }
    let list = app
        .smd
        .exec("AT+QMBNCFG=\"List\"", Priority::Interactive, Duration::from_secs(5))
        .await
        .map_err(|e| format!("MBN list: {e}"))?;
    if !list.ok {
        return Err(format!("MBN list refused: {}", list.body.trim()));
    }
    let profiles = parse_mbn_list_strict(&list.body)?;
    let auto_sel = read_autosel_strict(app).await?;
    Ok(MbnSnapshot {
        auto_sel,
        selected: profiles.iter().find(|m| m.selected).map(|m| m.name.clone()).unwrap_or_default(),
        activated: profiles.iter().find(|m| m.activated).map(|m| m.name.clone()).unwrap_or_default(),
    })
}

/// `+QMBNCFG: "AutoSel",<0|1>` parsed strictly (rejecting ERROR or conflicting lines).
pub fn parse_autosel(body: &str) -> Option<bool> {
    let mut found: Option<bool> = None;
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
        let Some(rest) = trimmed.strip_prefix("+QMBNCFG:") else {
            continue;
        };
        let mut parts = rest.split(',').map(str::trim);
        let key = parts.next()?.trim_matches('"');
        if !key.eq_ignore_ascii_case("AutoSel") {
            continue;
        }
        let val = match parts.next()?.trim_matches('"') {
            "1" => true,
            "0" => false,
            _ => return None,
        };
        if parts.next().is_some() || found.is_some() {
            return None;
        }
        found = Some(val);
    }
    found
}

/// Restart the modem so a selected MBN is loaded. Production: QMI DMS offline
/// then reset, as the AT wedge recovery does. Test builds send a marker
/// command to the fake modem instead.
pub async fn restart_modem(app: &AppState) -> Result<(), String> {
    #[cfg(test)]
    {
        match app.smd.exec(crate::fakeat::RESTART_CMD, Priority::Interactive, Duration::from_secs(5)).await {
            Ok(r) if r.ok => Ok(()),
            Ok(r) => Err(format!("restart refused: {}", r.body.trim())),
            Err(e) => Err(e.to_string()),
        }
    }
    #[cfg(not(test))]
    {
        let _ = app;
        crate::at_recovery::qmi_modem_reset().await
    }
}

/// Whether the configuration the modem loaded after a restart is the one the
/// change asked for. `None` when it is; otherwise what it loaded instead.
pub fn unverified_after_restart(target: &MbnSnapshot, observed: &MbnSnapshot) -> Option<String> {
    if target.auto_sel != observed.auto_sel {
        return Some(format!("AutoSel reads {} after the restart", if observed.auto_sel { "on" } else { "off" }));
    }
    // With AutoSel on the modem picks from the SIM: any loaded profile is its own choice.
    if target.auto_sel || observed.activated == target.selected {
        return None;
    }
    Some(if observed.activated.is_empty() {
        format!("the modem loaded no carrier configuration (expected {})", if target.selected.is_empty() { "none" } else { &target.selected })
    } else if target.selected.is_empty() {
        format!("the modem still loaded {} after Deactivate", observed.activated)
    } else {
        format!("the modem loaded {} instead of {}", observed.activated, target.selected)
    })
}

/// Outcome of the first half of an MBN revert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MbnRevert {
    /// Nothing more to do (list of commands sent).
    Done(Vec<String>),
    /// The previous setting is selected again and the modem is restarting to
    /// load it; the revert finishes once it answers.
    Restarting(Vec<String>),
    /// The MBN setting was changed by someone else since the trial began.
    Superseded(String),
    Failed(String),
}

/// Put the previous MBN setting back: AutoSel, then re-select the profile
/// that was loaded before (or `Deactivate` when none was), then restart the
/// modem if what it has loaded now is not that profile.
pub async fn revert_send(app: &AppState, trial: &Trial<MbnSnapshot>) -> MbnRevert {
    let prev = &trial.previous;
    let cur = match read(app).await {
        Ok(c) => c,
        Err(e) => return MbnRevert::Failed(format!("the MBN state could not be read: {e}")),
    };
    // Restore what was *loaded*: a selection that was only pending before the
    // trial was never in effect.
    let want = MbnSnapshot { auto_sel: prev.auto_sel, selected: prev.activated.clone(), activated: prev.activated.clone() };
    if cur.same_setting(&want) && cur.activated == want.activated {
        return MbnRevert::Done(Vec::new());
    }
    if !trial.partial && !cur.same_setting(&trial.applied) && !cur.same_setting(prev) && !cur.same_setting(&want) {
        return MbnRevert::Superseded(format!("the carrier configuration is now {} (changed since the trial began)", cur.describe()));
    }
    let mut cmds = Vec::new();
    // Skip any setting already confirmed restored on the modem, even on partial retry.
    if cur.auto_sel != want.auto_sel {
        cmds.push(MbnAction::AutoSel(want.auto_sel));
    }
    if cur.selected != want.selected {
        cmds.push(if want.selected.is_empty() { MbnAction::Deactivate } else { MbnAction::Select(want.selected.clone()) });
    }
    let mut sent = Vec::new();
    for a in &cmds {
        let cmd = a.command();
        match apply_action(app, a).await {
            Ok(_) => sent.push(cmd),
            Err((_, msg)) => return MbnRevert::Failed(msg),
        }
    }
    if !cmds.is_empty() {
        let confirmed = match read(app).await {
            Ok(c) => c,
            Err(e) => {
                return MbnRevert::Failed(format!(
                    "the MBN state could not be re-read to confirm revert before restart: {e}"
                ));
            }
        };
        if confirmed.auto_sel != want.auto_sel || confirmed.selected != want.selected {
            return MbnRevert::Failed(format!(
                "MBN readback before restart did not confirm revert (got {}; expected selected={}, AutoSel={})",
                confirmed.describe(),
                if want.selected.is_empty() { "none" } else { &want.selected },
                if want.auto_sel { "on" } else { "off" }
            ));
        }
        if confirmed.activated == want.activated {
            return MbnRevert::Done(sent);
        }
    }
    if cur.activated == want.activated {
        // The previous profile is still the loaded one: the selection is back
        // for the next restart and nothing has to restart now.
        return MbnRevert::Done(sent);
    }
    match restart_modem(app).await {
        Ok(()) => MbnRevert::Restarting(sent),
        Err(e) => MbnRevert::Failed(format!("the previous carrier configuration is selected again, but the modem could not be restarted to load it: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(auto: bool, sel: &str, act: &str) -> MbnSnapshot {
        MbnSnapshot { auto_sel: auto, selected: sel.into(), activated: act.into() }
    }

    #[test]
    fn autosel_parses_and_actions_target_the_setting_only() {
        assert_eq!(parse_autosel("+QMBNCFG: \"AutoSel\",1"), Some(true));
        assert_eq!(parse_autosel("\r\n+QMBNCFG: \"AutoSel\",0\r\n"), Some(false));
        assert_eq!(parse_autosel("OK"), None);
        let cur = snap(true, "A", "A");
        assert_eq!(MbnAction::Select("B".into()).target(&cur), snap(true, "B", "A"), "loaded only changes at a restart");
        assert_eq!(MbnAction::Deactivate.target(&cur), snap(true, "", "A"));
        assert_eq!(MbnAction::AutoSel(false).target(&cur), snap(false, "A", "A"));
        assert_eq!(MbnAction::Select("B".into()).command(), "AT+QMBNCFG=\"Select\",\"B\"");
    }

    #[test]
    fn a_restart_is_verified_against_what_was_asked() {
        assert_eq!(unverified_after_restart(&snap(false, "B", "A"), &snap(false, "B", "B")), None);
        assert!(unverified_after_restart(&snap(false, "B", "A"), &snap(false, "B", "A")).unwrap().contains("loaded A instead of B"));
        assert!(unverified_after_restart(&snap(false, "", "A"), &snap(false, "", "A")).unwrap().contains("after Deactivate"));
        assert_eq!(unverified_after_restart(&snap(false, "", "A"), &snap(false, "", "")), None);
        // AutoSel on: the modem's own pick from the SIM is what was asked for.
        assert_eq!(unverified_after_restart(&snap(true, "A", "A"), &snap(true, "", "C")), None);
        assert!(unverified_after_restart(&snap(true, "A", "A"), &snap(false, "A", "A")).is_some());
    }
}
