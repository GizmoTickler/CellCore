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

use crate::{parsers::parse_mbn_list, revert::Trial, smd::Priority, state::AppState};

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

/// Read the MBN list and AutoSel. `Err` when the modem does not answer both,
/// or reports no profiles at all (a modem that is still starting up).
pub async fn read(app: &AppState) -> Result<MbnSnapshot, String> {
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
        match app.smd.exec(cmd.clone(), Priority::Interactive, Duration::from_secs(8)).await {
            Ok(r) if r.ok => sent.push(cmd),
            Ok(r) => return MbnRevert::Failed(format!("the modem refused {cmd}: {}", r.body.trim())),
            Err(e) => return MbnRevert::Failed(format!("{cmd} was not confirmed by the modem: {e}")),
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
