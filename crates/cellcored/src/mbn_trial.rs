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

async fn open_pdc_client() -> Result<(std::sync::Arc<qrtr::QrtrServiceClient>, tokio::sync::mpsc::Receiver<crate::qmi::QmiIndication>), String> {
    let bus = qrtr::shared_bus().map_err(|e| format!("QRTR bus unavailable: {e}"))?;
    let (ind_tx, ind_rx) = tokio::sync::mpsc::channel(16);
    let client = bus
        .open_service(SVC_PDC, "PDC-mbn", ind_tx, Duration::from_secs(3))
        .await
        .map_err(|e| format!("QMI PDC service unavailable: {e}"))?;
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
/// Returns `Err` when `QMI_PDC` is unavailable so callers can fall back to `AT+QMBNCFG`.
pub async fn list_profiles_pdc() -> Result<Vec<MbnProfile>, String> {
    let (client, mut ind_rx) = open_pdc_client().await?;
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
    for (idx, cfg) in listed.iter().enumerate() {
        let token = 10u32.saturating_add(idx as u32);
        let (name, version) = resolve_pdc_config_name(
            client.as_ref(),
            &mut ind_rx,
            &cfg.id,
            &cfg.id_hex,
            token,
        )
        .await;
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

async fn pdc_read_snapshot(app: &AppState) -> Result<MbnSnapshot, String> {
    let (client, mut ind_rx) = open_pdc_client().await?;
    let listed = pdc::list_configs(client.as_ref(), &mut ind_rx, pdc::PDC_CONFIG_TYPE_SOFTWARE, 1)
        .await
        .map_err(|e| format!("PDC list_configs: {e}"))?;
    if listed.is_empty() {
        return Err("QMI PDC reported no MBN profiles".into());
    }
    let sel = pdc::get_selected_config(client.as_ref(), &mut ind_rx, pdc::PDC_CONFIG_TYPE_SOFTWARE, 2)
        .await
        .map_err(|e| format!("PDC get_selected_config: {e}"))?;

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
    // AutoSel is a Quectel AT-only knob; query it best-effort without failing PDC reads.
    let auto_sel = app
        .smd
        .exec("AT+QMBNCFG=\"AutoSel\"", Priority::Interactive, Duration::from_secs(3))
        .await
        .ok()
        .filter(|r| r.ok)
        .and_then(|r| parse_autosel(&r.body))
        .unwrap_or(false);

    Ok(MbnSnapshot {
        auto_sel,
        selected,
        activated,
    })
}

async fn pdc_select_and_activate(name: &str) -> Result<String, String> {
    let (client, mut ind_rx) = open_pdc_client().await?;
    let listed = pdc::list_configs(client.as_ref(), &mut ind_rx, pdc::PDC_CONFIG_TYPE_SOFTWARE, 1)
        .await
        .map_err(|e| format!("PDC list_configs: {e}"))?;

    let mut matched_id: Option<Vec<u8>> = None;
    for (idx, cfg) in listed.iter().enumerate() {
        if cfg.id_hex.eq_ignore_ascii_case(name) {
            matched_id = Some(cfg.id.clone());
            break;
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
        if desc.eq_ignore_ascii_case(name) {
            matched_id = Some(cfg.id.clone());
            break;
        }
    }
    let id = matched_id.ok_or_else(|| format!("PDC config '{name}' not found"))?;
    pdc::set_selected_config(client.as_ref(), pdc::PDC_CONFIG_TYPE_SOFTWARE, &id, 100)
        .await
        .map_err(|e| format!("PDC set_selected_config: {e}"))?;
    pdc::activate_config(client.as_ref(), pdc::PDC_CONFIG_TYPE_SOFTWARE, 101)
        .await
        .map_err(|e| format!("PDC activate_config: {e}"))?;
    Ok(format!("QMI PDC selected and activated {name}"))
}

async fn pdc_deactivate() -> Result<String, String> {
    let (client, _ind_rx) = open_pdc_client().await?;
    pdc::deactivate_config(client.as_ref(), pdc::PDC_CONFIG_TYPE_SOFTWARE, 102)
        .await
        .map_err(|e| format!("PDC deactivate_config: {e}"))?;
    Ok("QMI PDC deactivated software config".into())
}

/// Apply an MBN action, preferring pure-Rust `QMI_PDC` over `AF_QIPCRTR` and
/// falling back to `AT+QMBNCFG` only when `QMI_PDC` is unavailable.
pub async fn apply_action(app: &AppState, action: &MbnAction) -> Result<String, (bool, String)> {
    match action {
        MbnAction::Select(name) => {
            if let Ok(msg) = pdc_select_and_activate(name).await {
                return Ok(msg);
            }
        }
        MbnAction::Deactivate => {
            if let Ok(msg) = pdc_deactivate().await {
                return Ok(msg);
            }
        }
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
/// falling back to `AT+QMBNCFG` when `QMI_PDC` is unavailable.
pub async fn read(app: &AppState) -> Result<MbnSnapshot, String> {
    if let Ok(snap) = pdc_read_snapshot(app).await {
        return Ok(snap);
    }
    let list = app
        .smd
        .exec("AT+QMBNCFG=\"List\"", Priority::Interactive, Duration::from_secs(5))
        .await
        .map_err(|e| format!("MBN list: {e}"))?;
    if !list.ok {
        return Err(format!("MBN list refused: {}", list.body.trim()));
    }
    let profiles = parse_mbn_list(&list.body);
    if profiles.is_empty() {
        return Err("the modem reported no MBN profiles".into());
    }
    let auto = app
        .smd
        .exec("AT+QMBNCFG=\"AutoSel\"", Priority::Interactive, Duration::from_secs(4))
        .await
        .map_err(|e| format!("MBN AutoSel: {e}"))?;
    let auto_sel = parse_autosel(&auto.body).filter(|_| auto.ok).ok_or_else(|| format!("MBN AutoSel unreadable: {}", auto.body.trim()))?;
    Ok(MbnSnapshot {
        auto_sel,
        selected: profiles.iter().find(|m| m.selected).map(|m| m.name.clone()).unwrap_or_default(),
        activated: profiles.iter().find(|m| m.activated).map(|m| m.name.clone()).unwrap_or_default(),
    })
}

/// `+QMBNCFG: "AutoSel",<0|1>`.
pub fn parse_autosel(body: &str) -> Option<bool> {
    body.lines().find_map(|l| {
        let rest = l.trim().strip_prefix("+QMBNCFG:")?;
        match rest.rsplit(',').next()?.trim() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        }
    })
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
    if cur.auto_sel != want.auto_sel || trial.partial {
        cmds.push(MbnAction::AutoSel(want.auto_sel));
    }
    if cur.selected != want.selected || trial.partial {
        cmds.push(if want.selected.is_empty() { MbnAction::Deactivate } else { MbnAction::Select(want.selected.clone()) });
    }
    let mut sent = Vec::new();
    for a in cmds {
        let cmd = a.command();
        match apply_action(app, &a).await {
            Ok(_) => sent.push(cmd),
            Err((_, msg)) => return MbnRevert::Failed(msg),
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
