use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::{
    auth::now_secs,
    http::HttpCtx,
    parsers::{parse_neighbor_cells, parse_qnw_band_list, parse_qscan_entries},
    smd::Priority,
    state::{AppState, format_now_hms},
    telemetry::refresh_modem_snapshot,
};

use super::{SETTINGS_JSON_PATH, cellular::post_sim_slot, err_resp};

pub async fn get_bands(State(ctx): State<HttpCtx>) -> Response {
    if let Some(cached) = radio_cache(&ctx.app, |c| fresh_read(&c.bands_read)) {
        crate::obs::perf::record_read_cache_hit();
        return Json(cached).into_response();
    }
    crate::obs::perf::record_read_cache_miss();
    let epoch_before = modem_read_cache_epoch(&ctx.app);
    let cmds = vec![
        ("AT+QNWPREFCFG=\"policy_band\"".into(), Duration::from_secs(4)),
        ("AT+QNWPREFCFG=\"lte_band\"".into(), Duration::from_secs(4)),
        ("AT+QNWPREFCFG=\"nsa_nr5g_band\"".into(), Duration::from_secs(4)),
        ("AT+QNWPREFCFG=\"nr5g_band\"".into(), Duration::from_secs(4)),
    ];
    let Ok(res) = ctx.app.smd.exec_batch(cmds, Priority::Interactive).await else {
        return err_resp(StatusCode::BAD_GATEWAY, "AT queue error");
    };
    let s = |i: usize| res.get(i).and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
    let all_ok = res.len() == 4 && res.iter().all(|r| r.as_ref().is_ok_and(|r| r.ok));
    if res.first().is_some_and(|r| r.as_ref().is_ok_and(|r| r.ok)) && s(0).contains("+QNWPREFCFG") {
        // The supported set: the policy report plus what is configured right now.
        let reported = [s(0), s(1), s(2), s(3)].join("\n");
        radio_cache(&ctx.app, |c| c.policy_band = Some(reported));
    }
    // `null`, not an empty list, for what the modem did not answer: an empty list means "none".
    let list = |i: usize, key: &str| {
        res.get(i).and_then(|r| r.as_ref().ok()).filter(|r| r.ok).map(|r| parse_qnw_band_list(&r.body, key))
    };
    let payload = serde_json::json!({
        "lteBands": list(1, "lte_band"),
        "nsaNr5gBands": list(2, "nsa_nr5g_band"),
        "nr5gBands": list(3, "nr5g_band"),
        "policyRaw": s(0),
        "widenedForFailover": crate::telemetry::widened_for_failover(),
    });
    if all_ok {
        radio_cache(&ctx.app, |c| {
            if c.read_epoch == epoch_before {
                c.bands_read = Some((payload.clone(), Instant::now()));
            }
        });
    }
    Json(payload).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BandLockReq {
    lte_bands: Vec<String>,
    nsa_nr5g_bands: Vec<String>,
    nr5g_bands: Vec<String>,
    /// Optional network mode applied together with the bands (checked as one
    /// change, written after the bands).
    #[serde(default)]
    mode_pref: Option<String>,
    #[serde(default)]
    nr5g_disable_mode: Option<i32>,
    /// Keep-or-revert: apply on trial and restore the previous bands and
    /// mode unless POST /api/v1/cellular/revert/confirm arrives within this
    /// many seconds (see [`crate::revert`]).
    #[serde(default)]
    confirm_seconds: Option<u32>,
    /// `true`: the same with the default window (90 s).
    #[serde(default)]
    commit_confirm: Option<bool>,
}

/// A band-lock RAT. NSA NR rides on an LTE anchor; SA NR stands alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BandRat {
    Lte,
    NsaNr5g,
    SaNr5g,
}

impl BandRat {
    pub fn key(self) -> &'static str {
        match self {
            BandRat::Lte => "lte_band",
            BandRat::NsaNr5g => "nsa_nr5g_band",
            BandRat::SaNr5g => "nr5g_band",
        }
    }
    pub(crate) fn label(self) -> &'static str {
        match self {
            BandRat::Lte => "LTE",
            BandRat::NsaNr5g => "NR5G-NSA",
            BandRat::SaNr5g => "NR5G-SA",
        }
    }
}

/// 3GPP band numbers, used when the modem does not report its own list
/// (E-UTRA bands 1..108 per TS 36.101; NR FR1 n1..n113 and FR2 n257..n263 per TS 38.101).
pub fn is_known_band(rat: BandRat, n: u16) -> bool {
    match rat {
        BandRat::Lte => (1..=108).contains(&n),
        BandRat::NsaNr5g | BandRat::SaNr5g => (1..=113).contains(&n) || (257..=263).contains(&n),
    }
}

/// The RATs the modem may use under `mode_pref` / `nr5g_disable_mode`
/// (0 = none disabled, 1 = SA disabled, 2 = NSA disabled). `mode_pref` is any
/// value [`crate::radio::mode_rats`] understands (AUTO, LTE, NR5G and their
/// ':' combinations); NSA needs both LTE (anchor) and NR. An unknown mode
/// counts every RAT as active (strictest).
pub fn active_band_rats(mode_pref: &str, nr5g_disable: i32) -> Vec<BandRat> {
    let sa = nr5g_disable != 1;
    let nsa = nr5g_disable != 2;
    let (lte, nr) = crate::radio::mode_rats(mode_pref).unwrap_or((true, true));
    let mut v = Vec::new();
    if lte {
        v.push(BandRat::Lte);
    }
    if lte && nr && nsa {
        v.push(BandRat::NsaNr5g);
    }
    if nr && sa {
        v.push(BandRat::SaNr5g);
    }
    v
}

/// Validate one requested band list: digits only, a band the modem reports
/// (or, without a modem list, a 3GPP band), deduplicated, in request order.
pub fn clean_band_list(rat: BandRat, arr: &[String], supported: Option<&[String]>) -> Result<Vec<String>, String> {
    if arr.len() > 128 {
        return Err(format!("Too many {} bands", rat.label()));
    }
    let mut clean: Vec<String> = Vec::new();
    for b in arr {
        let t = b.trim();
        if t.is_empty() || t.len() > 3 || !t.bytes().all(|c| c.is_ascii_digit()) {
            return Err(format!("Invalid band ID: {t}"));
        }
        let n: u16 = t.parse().map_err(|_| format!("Invalid band ID: {t}"))?;
        let canon = n.to_string();
        let known = match supported {
            Some(list) if !list.is_empty() => list.iter().any(|s| s == &canon),
            _ => is_known_band(rat, n),
        };
        if !known {
            return Err(format!("{} band {canon} is not supported by this modem", rat.label()));
        }
        if !clean.contains(&canon) {
            clean.push(canon);
        }
    }
    Ok(clean)
}

/// Refuse a radio configuration the modem could not use. The invariant: the
/// mode allows at least one RAT (`NR5G` with SA disabled allows none), and no
/// RAT the mode allows is left without a band (writing `0` there takes that
/// RAT, and possibly the whole WAN, off the air). Together they guarantee at
/// least one usable RAT that has at least one band.
pub fn check_bands_cover_mode(
    lte: &[String],
    nsa: &[String],
    sa: &[String],
    mode_pref: &str,
    nr5g_disable: i32,
) -> Result<(), String> {
    let active = active_band_rats(mode_pref, nr5g_disable);
    let mode = mode_pref.trim().to_ascii_uppercase();
    if active.is_empty() {
        let off = match nr5g_disable {
            1 => "5G SA",
            2 => "5G NSA",
            _ => "every RAT it uses",
        };
        return Err(format!(
            "Network mode {mode} with {off} disabled leaves the modem no network it can use. Enable {off} or choose another network mode"
        ));
    }
    let empty: Vec<&str> = active
        .into_iter()
        .filter(|r| match r {
            BandRat::Lte => lte.is_empty(),
            BandRat::NsaNr5g => nsa.is_empty(),
            BandRat::SaNr5g => sa.is_empty(),
        })
        .map(BandRat::label)
        .collect();
    if empty.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Select at least one band for {} (network mode {mode}): an empty list would leave the modem without a usable band",
            empty.join(", "),
        ))
    }
}

/// What the band-lock checks know about the modem: the supported-band report
/// (`policy_band`) and the last mode read or written. Kept per daemon
/// (AppState). The mode is only a fallback for when the modem cannot be read
/// before a write; it is dropped whenever anything else may have changed it.
#[derive(Debug, Default)]
pub struct RadioCache {
    policy_band: Option<String>,
    mode: Option<(String, i32)>,
    /// Write-through cached modem-backed GET payloads (cleared on writes, console AT, or revert).
    /// Read these three through [`fresh_read`]: they expire after [`READ_CACHE_TTL`].
    pub(crate) bands_read: Option<(serde_json::Value, Instant)>,
    pub(crate) mode_read: Option<(serde_json::Value, Instant)>,
    pub(crate) cell_lock_read: Option<((String, String, String), Instant)>,
    pub(crate) lan_at_read: Option<(bool, Vec<String>)>,
    pub(crate) read_epoch: u64,
    pub(crate) tuning_epoch: u64,
    /// A radio change on trial (keep-or-revert): see [`crate::revert`].
    pub(crate) revert: crate::revert::RevertState,
}

/// Backstop age for the cached modem reads. The daemon's own writes invalidate
/// them at once; this bounds how long a change made outside it (another AT
/// port, the network) can go unseen. Only a request ever re-reads.
pub(crate) const READ_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

/// The cached value, unless it is missing or older than [`READ_CACHE_TTL`].
fn fresh_read<T: Clone>(slot: &Option<(T, Instant)>) -> Option<T> {
    slot.as_ref().filter(|(_, at)| at.elapsed() < READ_CACHE_TTL).map(|(v, _)| v.clone())
}

pub(crate) fn radio_cache<R>(app: &AppState, f: impl FnOnce(&mut RadioCache) -> R) -> R {
    let mut g = app.radio.lock().unwrap_or_else(|p| p.into_inner());
    f(&mut g)
}

pub(crate) fn modem_read_cache_epoch(app: &AppState) -> u64 {
    radio_cache(app, |c| c.read_epoch)
}

/// Invalidate all write-through modem-backed GET caches (bands, mode, cell-lock, LAN AT, tuning).
pub(crate) fn invalidate_modem_read_caches(app: &AppState) {
    radio_cache(app, |c| {
        c.bands_read = None;
        c.mode_read = None;
        c.cell_lock_read = None;
        c.lan_at_read = None;
        c.read_epoch = c.read_epoch.wrapping_add(1);
    });
}

/// RAII guard that invalidates all modem read caches when a mutating handler exits
/// (including early-return error paths after partial modem writes).
pub(crate) struct ReadCacheInvalidateGuard<'a>(pub &'a AppState);

impl Drop for ReadCacheInvalidateGuard<'_> {
    fn drop(&mut self) {
        invalidate_modem_read_caches(self.0);
    }
}

/// Forget the cached mode (e.g. after a raw AT command may have changed it).
pub fn forget_radio_mode(app: &AppState) {
    radio_cache(app, |c| {
        c.mode = None;
        c.bands_read = None;
        c.mode_read = None;
        c.cell_lock_read = None;
        c.lan_at_read = None;
        c.read_epoch = c.read_epoch.wrapping_add(1);
    });
}

/// Called for every raw AT command (HTTP console, IPC: cellctl, menu,
/// r10-modem-ctl): anything that writes radio configuration or resets the
/// modem may change the mode or cached read state.
pub fn note_raw_at_command(app: &AppState, command: &str) {
    if crate::radio::is_radio_write(command) || command.contains('=') {
        forget_radio_mode(app);
    }
}

/// The supported-band report learnt from the last GET /cellular/bands.
pub fn reported_bands(app: &AppState) -> String {
    radio_cache(app, |c| c.policy_band.clone()).unwrap_or_default()
}

/// Unknown: AUTO with nothing disabled, which requires every RAT to keep a band.
pub(super) fn cached_mode(app: &AppState) -> (String, i32) {
    radio_cache(app, |c| c.mode.clone()).unwrap_or_else(|| ("AUTO".into(), 0))
}

pub(super) fn note_mode(app: &AppState, mode: String, disable: i32) {
    radio_cache(app, |c| c.mode = Some((mode, disable)));
}

pub(crate) fn parse_mode_pref(body: &str) -> Option<String> {
    body.lines()
        .find(|l| l.contains("mode_pref"))
        .and_then(|l| l.split(',').nth(1))
        .map(|s| s.trim().trim_matches('"').to_ascii_uppercase())
        .filter(|s| !s.is_empty())
}

pub(crate) fn parse_nr5g_disable(body: &str) -> Option<i32> {
    body.lines()
        .find(|l| l.contains("nr5g_disable_mode"))
        .and_then(|l| l.split(',').nth(1))
        .and_then(|s| s.trim().parse::<i32>().ok())
}

/// First failed band command, if any (transport error or modem ERROR).
pub fn band_batch_failure(results: &[Result<crate::smd::AtResponse, String>]) -> Option<String> {
    results.iter().find_map(|r| match r {
        Err(e) => Some(format!("Band lock failed: {e}")),
        Ok(res) if !res.ok => Some(format!("Modem rejected {}: {}", res.command, res.body)),
        Ok(_) => None,
    })
}

/// The band lists and network mode, as one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioConfig {
    pub lte: Vec<String>,
    pub nsa: Vec<String>,
    pub sa: Vec<String>,
    pub mode: String,
    pub disable: i32,
}

impl RadioConfig {
    fn list_mut(&mut self, rat: BandRat) -> &mut Vec<String> {
        match rat {
            BandRat::Lte => &mut self.lte,
            BandRat::NsaNr5g => &mut self.nsa,
            BandRat::SaNr5g => &mut self.sa,
        }
    }

    pub fn check(&self) -> Result<(), String> {
        check_bands_cover_mode(&self.lte, &self.nsa, &self.sa, &self.mode, self.disable)
    }

    /// The same configuration on the modem: band lists as sets, mode_pref
    /// value ignoring case.
    pub fn same(&self, other: &RadioConfig) -> bool {
        use crate::radio::same_list;
        same_list(&self.lte, &other.lte)
            && same_list(&self.nsa, &other.nsa)
            && same_list(&self.sa, &other.sa)
            && self.mode.eq_ignore_ascii_case(&other.mode)
            && self.disable == other.disable
    }

    /// As reported in a failure response (`finalState`).
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "lteBands": self.lte,
            "nsaNr5gBands": self.nsa,
            "nr5gBands": self.sa,
            "modePref": self.mode,
            "nr5gDisableMode": self.disable,
        })
    }

    /// One line for messages and logs.
    pub fn describe(&self) -> String {
        let l = |v: &[String]| if v.is_empty() { "none".to_string() } else { v.join(":") };
        format!(
            "LTE {}, NR5G-NSA {}, NR5G-SA {}, mode_pref {}, nr5g_disable_mode {}",
            l(&self.lte),
            l(&self.nsa),
            l(&self.sa),
            self.mode,
            self.disable
        )
    }

    pub(crate) fn apply(&mut self, step: &RadioStep) {
        match step {
            RadioStep::Bands(rat, list) => *self.list_mut(*rat) = list.clone(),
            RadioStep::Mode(m) => self.mode = m.clone(),
            RadioStep::Disable(d) => self.disable = *d,
        }
    }
}

pub(super) const BAND_RATS: [BandRat; 3] = [BandRat::Lte, BandRat::NsaNr5g, BandRat::SaNr5g];

/// One QNWPREFCFG write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadioStep {
    Bands(BandRat, Vec<String>),
    Mode(String),
    Disable(i32),
}

impl RadioStep {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            RadioStep::Bands(rat, _) => rat.key(),
            RadioStep::Mode(_) => "mode_pref",
            RadioStep::Disable(_) => "nr5g_disable_mode",
        }
    }

    pub(crate) fn command(&self) -> String {
        match self {
            RadioStep::Bands(rat, list) => {
                let v = if list.is_empty() { "0".to_string() } else { list.join(":") };
                format!("AT+QNWPREFCFG=\"{}\",{v}", rat.key())
            }
            RadioStep::Mode(m) => format!("AT+QNWPREFCFG=\"mode_pref\",{m}"),
            RadioStep::Disable(d) => format!("AT+QNWPREFCFG=\"nr5g_disable_mode\",{d}"),
        }
    }
}

/// Order the writes of a radio change so that, starting from `cur` (or the
/// strictest assumption when `None`), every intermediate state keeps the
/// invariant ([`RadioConfig::check`]): first the non-empty band lists (they
/// never take a band away from a RAT that has one), then the mode (`mode_pref` /
/// `nr5g_disable_mode` in whichever order keeps the state in between valid),
/// and only then the lists that become empty. When `cur` is `Some`, no-op
/// steps that leave `state` unchanged (`next.same(&state)`) are dropped.
pub fn plan_radio_steps_from(
    cur: Option<&RadioConfig>,
    bands: Option<&[Vec<String>; 3]>,
    mode: Option<&str>,
    disable: Option<i32>,
) -> Vec<RadioStep> {
    let mut steps: Vec<RadioStep> = Vec::new();
    if let Some(lists) = bands {
        for (rat, list) in BAND_RATS.iter().zip(lists) {
            if !list.is_empty() {
                steps.push(RadioStep::Bands(*rat, list.clone()));
            }
        }
    }
    let mut widened = cur.cloned().unwrap_or_else(|| RadioConfig {
        lte: Vec::new(),
        nsa: Vec::new(),
        sa: Vec::new(),
        mode: "AUTO".to_string(),
        disable: 0,
    });
    for s in &steps {
        widened.apply(s);
    }
    let mut mode_steps: Vec<RadioStep> = mode.map(|m| RadioStep::Mode(m.to_string())).into_iter().collect();
    mode_steps.extend(disable.map(RadioStep::Disable));
    if mode_steps.len() == 2 {
        let midway_ok = |first: &RadioStep| {
            let mut s = widened.clone();
            s.apply(first);
            s.check().is_ok()
        };
        if !midway_ok(&mode_steps[0]) && midway_ok(&mode_steps[1]) {
            mode_steps.swap(0, 1);
        }
    }
    steps.extend(mode_steps);
    if let Some(lists) = bands {
        for (rat, list) in BAND_RATS.iter().zip(lists) {
            if list.is_empty() {
                steps.push(RadioStep::Bands(*rat, Vec::new()));
            }
        }
    }
    let Some(known_cur) = cur else {
        return steps;
    };
    let mut state = known_cur.clone();
    let mut out = Vec::with_capacity(steps.len());
    for step in steps {
        let mut next = state.clone();
        next.apply(&step);
        if !next.same(&state) {
            out.push(step);
            state = next;
        }
    }
    out
}

pub fn plan_radio_steps(cur: &RadioConfig, bands: Option<&[Vec<String>; 3]>, mode: Option<&str>, disable: Option<i32>) -> Vec<RadioStep> {
    plan_radio_steps_from(Some(cur), bands, mode, disable)
}

/// Read the band lists and the mode from the modem. The bool is false when
/// the `mode_pref` value is not one [`crate::radio::mode_rats`] understands;
/// `mode` preserves `raw_mode` so a request setting `modePref` repairs it
/// instead of looking like a no-op (while `RadioConfig::check` treats unknown
/// modes under the strictest assumption). Err: a key could not be read at all.
/// An understood mode is remembered.
pub(crate) async fn read_radio_fields(app: &AppState) -> Result<(RadioConfig, bool), String> {
    let keys = ["lte_band", "nsa_nr5g_band", "nr5g_band", "mode_pref", "nr5g_disable_mode"];
    let cmds = keys.iter().map(|k| (format!("AT+QNWPREFCFG=\"{k}\""), Duration::from_secs(4))).collect();
    let res = app.smd.exec_batch(cmds, Priority::Interactive).await?;
    let mut bodies = Vec::new();
    for (k, r) in keys.iter().zip(&res) {
        match r {
            Ok(r) if r.ok => bodies.push(r.body.clone()),
            Ok(r) => return Err(format!("{k}: {}", r.body.trim())),
            Err(e) => return Err(format!("{k}: {e}")),
        }
    }
    if bodies.len() != keys.len() {
        return Err("incomplete reply".into());
    }
    let raw_mode = parse_mode_pref(&bodies[3]).ok_or("unreadable mode_pref")?;
    let disable = parse_nr5g_disable(&bodies[4]).ok_or("unreadable nr5g_disable_mode")?;
    let known = crate::radio::mode_rats(&raw_mode).is_some();
    if known {
        note_mode(app, raw_mode.clone(), disable);
    }
    let cfg = RadioConfig {
        lte: parse_qnw_band_list(&bodies[0], "lte_band"),
        nsa: parse_qnw_band_list(&bodies[1], "nsa_nr5g_band"),
        sa: parse_qnw_band_list(&bodies[2], "nr5g_band"),
        mode: raw_mode,
        disable,
    };
    Ok((cfg, known))
}

/// Error response for a radio change that stopped at a failed write: 422 when
/// the modem answered ERROR, 502 when the command did not complete. It says
/// what was applied, whether the failed write itself landed, and what the
/// daemon then found on the modem and did about it (`rollback`).
pub(super) fn radio_write_failure(what: &str, f: &crate::radio::Failure) -> Response {
    use crate::radio::Outcome;
    let status = if matches!(f.outcome, Outcome::Refused(_)) { StatusCode::UNPROCESSABLE_ENTITY } else { StatusCode::BAD_GATEWAY };
    let detail = match &f.outcome {
        Outcome::Refused(body) => {
            let res = crate::smd::AtResponse { command: f.failed_cmd.clone(), raw: body.clone(), body: body.clone(), ok: false, latency_ms: 0 };
            band_batch_failure(&[Ok(res)]).unwrap_or_default()
        }
        Outcome::Lost(e) | Outcome::NotSent(e) => format!("{} not confirmed by the modem: {e}", f.failed),
        Outcome::Ok => format!("{} failed", f.failed),
    };
    let rb = &f.rollback;
    let state = match &rb.final_state {
        Some(s) if rb.safe => format!("the modem now holds {}", s.describe()),
        Some(s) => format!("the modem now holds {}, which leaves it without a usable band", s.describe()),
        None => "the radio configuration could not be read back, so the modem may be left partially changed".to_string(),
    };
    let partial = if !f.partial() {
        "nothing was changed".to_string()
    } else {
        let mut parts = Vec::new();
        if !f.applied.is_empty() {
            parts.push(format!("already applied: {}", f.applied.join(", ")));
        }
        match f.failed_write_applied {
            Some(true) => parts.push(match f.outcome {
                Outcome::Refused(_) => format!("{} was applied even though the modem returned an error", f.failed),
                _ => format!("{} was applied although its reply was lost", f.failed),
            }),
            None => parts.push(format!("{} may have been applied", f.failed)),
            Some(false) => {}
        }
        if !rb.restored.is_empty() {
            parts.push(format!("rolled back: {}", rb.restored.join(", ")));
        }
        if !rb.failed.is_empty() {
            parts.push(format!("rollback failed for {}", rb.failed.join(", ")));
        }
        if !rb.not_restorable.is_empty() {
            parts.push(format!("previous value unknown, not restored: {}", rb.not_restorable.join(", ")));
        }
        parts.push(if rb.ok { "everything is back as it was".to_string() } else { state.clone() });
        parts.join("; ")
    };
    (
        status,
        Json(serde_json::json!({
            "status": "error",
            "error": format!("{what}: {} ({partial})", detail.trim()),
            "failed": f.failed,
            "applied": f.applied,
            "notApplied": f.not_applied,
            "partial": f.partial(),
            "failedWriteApplied": f.failed_write_applied,
            "rollback": {
                "attempted": f.partial(),
                "ok": rb.ok,
                "safe": rb.safe,
                "restored": rb.restored,
                "failed": rb.failed,
                "notRestorable": rb.not_restorable,
                "finalState": rb.final_state.as_ref().map(RadioConfig::to_json),
            },
        })),
    )
        .into_response()
}

/// Run a planned change (see [`crate::radio::run_change`]); a failure is
/// logged and turned into the error response.
pub(super) async fn run_radio_change(
    ctx: &HttpCtx,
    what: &str,
    pre: Option<&RadioConfig>,
    target: Option<&RadioConfig>,
    writes: Vec<crate::radio::PlannedWrite>,
) -> Result<Vec<String>, Box<Response>> {
    let io = crate::radio::SmdRadio { app: &ctx.app };
    crate::radio::run_change(&io, pre, target, writes).await.map_err(|f| {
        if f.partial() {
            let end = match &f.rollback.final_state {
                Some(s) => s.describe(),
                None => "unreadable".into(),
            };
            ctx.app.push_daemon_log(format!(
                "{what}: {} failed after {} write(s); rollback ok={} safe={}; radio now {end}",
                f.failed,
                f.applied.len(),
                f.rollback.ok,
                f.rollback.safe
            ));
        }
        Box::new(radio_write_failure(what, &f))
    })
}

/// Bands the modem reports for a RAT family: every `+QNWPREFCFG` line it
/// answered for that family (policy_band and the current lists). The modem
/// files some NSA bands only under nr5g_band/nrdc_nr5g_band, so NR bands are
/// pooled across the NR keys. Empty when nothing is known (3GPP fallback).
pub fn modem_band_set(reported: &str, rat: BandRat) -> Vec<String> {
    let keys: &[&str] = match rat {
        BandRat::Lte => &["lte_band"],
        BandRat::NsaNr5g | BandRat::SaNr5g => &["nsa_nr5g_band", "nr5g_band", "nrdc_nr5g_band"],
    };
    let mut out: Vec<String> = Vec::new();
    for line in reported.lines() {
        for k in keys {
            for b in parse_qnw_band_list(line, k) {
                if !out.contains(&b) {
                    out.push(b);
                }
            }
        }
    }
    out
}

/// A network mode the API accepts as input.
pub(super) fn valid_mode_pref(m: &str) -> Option<String> {
    let up = m.trim().to_ascii_uppercase();
    matches!(up.as_str(), "AUTO" | "NR5G" | "LTE" | "LTE:NR5G").then_some(up)
}

/// Current radio configuration for a write, read fresh from the modem.
/// Returns `(real_cur, rollback_pre, fallback)`:
/// - `real_cur` is `Some` whenever `read_radio_fields` succeeded (even if
///   `mode_pref` is unknown), and `None` on read error so no-op skipping and
///   `known_different` are disabled;
/// - `rollback_pre` is `Some` only when the mode was also understood;
/// - `fallback` provides `(mode, disable)` when the request omits them.
pub(super) async fn radio_before_write(ctx: &HttpCtx) -> (Option<RadioConfig>, Option<RadioConfig>, (String, i32)) {
    match read_radio_fields(&ctx.app).await {
        Ok((c, true)) => {
            let fb = (c.mode.clone(), c.disable);
            (Some(c.clone()), Some(c), fb)
        }
        Ok((c, false)) => {
            let fb = (c.mode.clone(), c.disable);
            (Some(c), None, fb)
        }
        Err(_) => (None, None, cached_mode(&ctx.app)),
    }
}

/// Band-lock execution transport chosen from modem vendor HAL and QRTR NAS availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BandLockTransport {
    /// Vendor-neutral `QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE` (`0x0033`).
    QmiNas,
    /// Quectel AT `AT+QNWPREFCFG` (with per-step rollback and keep-or-revert).
    QuectelAt,
}

/// Prefer vendor-neutral QMI NAS (`0x0033`) on non-Quectel modems (`FibocomHal` /
/// `GenericQmiHal`) whenever QRTR NAS is active, or on Quectel when no AT port is
/// available; keep `AT+QNWPREFCFG` on Quectel when AT is available for full
/// SA/NSA/nr5g_disable_mode parity and keep-or-revert trials.
pub(crate) fn select_band_lock_transport(
    vendor: crate::hal::ModemVendor,
    qrtr_nas_available: bool,
    at_port_available: bool,
) -> BandLockTransport {
    match vendor {
        crate::hal::ModemVendor::Fibocom | crate::hal::ModemVendor::Generic if qrtr_nas_available => {
            BandLockTransport::QmiNas
        }
        crate::hal::ModemVendor::Quectel if !at_port_available && qrtr_nas_available => {
            BandLockTransport::QmiNas
        }
        _ => BandLockTransport::QuectelAt,
    }
}

pub(crate) fn radio_config_from_qmi_pref(
    pref: &crate::qmi::nas::SystemSelectionPreference,
) -> RadioConfig {
    let lte: Vec<String> = pref.ext_lte_band_pref.iter().map(u16::to_string).collect();
    let sa: Vec<String> = pref.nr5g_band_pref.iter().map(u16::to_string).collect();
    let nsa: Vec<String> = if pref.nr5g_nsa_band_pref.is_empty() {
        sa.clone()
    } else {
        pref.nr5g_nsa_band_pref.iter().map(u16::to_string).collect()
    };
    let mode = pref
        .mode_pref
        .map(crate::qmi::nas::mode_pref_to_str)
        .unwrap_or_else(|| "AUTO".into());
    RadioConfig {
        lte,
        nsa,
        sa,
        mode,
        disable: 0,
    }
}

pub(crate) async fn apply_band_lock_qmi(
    client: &dyn crate::qmi::QmiClient,
    target: &RadioConfig,
    mode_requested: bool,
) -> Result<Vec<String>, crate::qmi::QmiError> {
    let parse_u16s = |list: &[String]| -> Vec<u16> {
        list.iter().filter_map(|s| s.parse::<u16>().ok()).collect()
    };
    let lte = parse_u16s(&target.lte);
    let nsa = parse_u16s(&target.nsa);
    let sa = parse_u16s(&target.sa);
    let pref = crate::qmi::nas::build_band_lock_preference(
        &lte,
        &nsa,
        &sa,
        Some(&target.mode),
        Some(target.disable),
        true,
    );
    crate::qmi::nas::set_system_selection_preference(client, &pref).await?;
    let mut applied = Vec::new();
    if !lte.is_empty() {
        applied.push("lte_band".to_string());
    }
    if !nsa.is_empty() {
        applied.push("nsa_nr5g_band".to_string());
    }
    if !sa.is_empty() {
        applied.push("nr5g_band".to_string());
    }
    if mode_requested {
        applied.push("mode_pref".to_string());
    }
    Ok(applied)
}

pub(crate) async fn acquire_operator_radio_lease(
    app: &AppState,
) -> Result<crate::safety::OwnedLeaseGuard, String> {
    match app
        .coordinator
        .acquire_cooperative(
            crate::safety::Action::OperatorRadio,
            || false,
            Duration::from_secs(10),
            Duration::from_secs(90),
        )
        .await
    {
        Ok(l) => Ok(l),
        Err(crate::safety::Refusal::RestoreFirst) => Err(
            "A pending cell-lock restoration takes priority over new radio changes; retry shortly"
                .into(),
        ),
        Err(e) => Err(format!(
            "Another radio recovery or operator mutation is active ({e:?}); retry shortly"
        )),
    }
}

pub async fn post_bands(State(ctx): State<HttpCtx>, Json(body): Json<BandLockReq>) -> Response {
    let _inv = ReadCacheInvalidateGuard(&ctx.app);
    // Everything is validated before the first write. Bands and mode are one
    // radio change: the result must satisfy the invariant, and so must every
    // state the modem passes through on the way (see plan_radio_steps).
    let mode = match body.mode_pref.as_deref().map(|m| (m, valid_mode_pref(m))) {
        Some((_, Some(m))) => Some(m),
        Some((_, None)) => return err_resp(StatusCode::BAD_REQUEST, "Invalid mode preference (AUTO, LTE, NR5G or LTE:NR5G)"),
        None => None,
    };
    if let Some(d) = body.nr5g_disable_mode
        && !(0..=2).contains(&d)
    {
        return err_resp(StatusCode::BAD_REQUEST, "Invalid nr5g_disable_mode (0, 1 or 2)");
    }
    let reported = reported_bands(&ctx.app);
    let (sup_lte, sup_nsa, sup_sa) = (
        modem_band_set(&reported, BandRat::Lte),
        modem_band_set(&reported, BandRat::NsaNr5g),
        modem_band_set(&reported, BandRat::SaNr5g),
    );
    let lists = match (
        clean_band_list(BandRat::Lte, &body.lte_bands, Some(&sup_lte)),
        clean_band_list(BandRat::NsaNr5g, &body.nsa_nr5g_bands, Some(&sup_nsa)),
        clean_band_list(BandRat::SaNr5g, &body.nr5g_bands, Some(&sup_sa)),
    ) {
        (Ok(a), Ok(b), Ok(c)) => [a, b, c],
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let window = match crate::revert::requested_window(body.confirm_seconds, body.commit_confirm) {
        Ok(w) => w,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    // One radio change at a time, from the read to the last write (and repair).
    let _op_lease = match acquire_operator_radio_lease(&ctx.app).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::CONFLICT, e),
    };
    let _radio = crate::radio::lock(&ctx.app).await;
    if let Err(e) = crate::revert::refuse_while_pending(&ctx.app, window, crate::revert::TrialKind::Radio) {
        return err_resp(StatusCode::CONFLICT, e);
    }

    // Vendor-neutral QMI NAS 0x0033 dispatch for Fibocom/Generic (or Quectel without AT).
    let (vendor, at_available) = {
        let m = ctx.app.modem.read().await;
        let ext = crate::qmi::nas::latest_extended_radio();
        let mfr = if !m.identity.manufacturer.is_empty() {
            m.identity.manufacturer.clone()
        } else {
            ext.device_mfr.unwrap_or_default()
        };
        let mdl = if !m.identity.model.is_empty() {
            m.identity.model.clone()
        } else {
            ext.device_model.unwrap_or_default()
        };
        (
            crate::hal::detect_vendor(&mfr, &mdl),
            m.answering == Some(true) || crate::hal::probe_at_port().is_some(),
        )
    };
    let dp_snap = crate::dataplane::current_snapshot().await;
    let qrtr_nas_available = dp_snap.qrtr.available
        && dp_snap
            .qrtr
            .services
            .iter()
            .any(|s| s.service == crate::qmi::SVC_NAS);

    if select_band_lock_transport(vendor, qrtr_nas_available, at_available)
        == BandLockTransport::QmiNas
        && let Ok(bus) = crate::qmi::qrtr::shared_bus()
    {
        let (ind_tx, _ind_rx) = tokio::sync::mpsc::channel(8);
        match bus
            .open_service(
                crate::qmi::SVC_NAS,
                "NAS_BAND_LOCK",
                ind_tx,
                Duration::from_secs(3),
            )
            .await
        {
            Ok(nas_c) => {
                let pre = crate::qmi::nas::get_system_selection_preference(nas_c.as_ref())
                    .await
                    .ok()
                    .map(|p| radio_config_from_qmi_pref(&p));
                if window.is_some() && pre.is_none() {
                    return err_resp(
                        StatusCode::BAD_GATEWAY,
                        "The current bands and mode could not be read via QMI NAS, so they could not be restored afterwards. Nothing was changed; try again, or apply without a confirm window",
                    );
                }
                let (fb_mode, fb_disable) = pre
                    .as_ref()
                    .map(|p| (p.mode.clone(), p.disable))
                    .unwrap_or_else(|| cached_mode(&ctx.app));
                let target = RadioConfig {
                    lte: lists[0].clone(),
                    nsa: lists[1].clone(),
                    sa: lists[2].clone(),
                    mode: mode.clone().unwrap_or(fb_mode),
                    disable: body.nr5g_disable_mode.unwrap_or(fb_disable),
                };
                if let Err(e) = target.check() {
                    return err_resp(StatusCode::BAD_REQUEST, e);
                }
                let what: &[&str] = if mode.is_some() || body.nr5g_disable_mode.is_some() {
                    &["bands", "mode"]
                } else {
                    &["bands"]
                };
                let prepared = match prepare_radio_trial(&ctx.app, window, what, pre.as_ref(), &target).await {
                    Ok(p) => p,
                    Err(resp) => return *resp,
                };
                match apply_band_lock_qmi(nas_c.as_ref(), &target, mode.is_some()).await {
                    Ok(applied) => {
                        note_mode(&ctx.app, target.mode.clone(), target.disable);
                        let pending = arm_radio_trial(
                            &ctx.app,
                            window,
                            what,
                            pre.as_ref(),
                            &target,
                            !applied.is_empty(),
                            prepared,
                        )
                        .await;
                        return Json(serde_json::json!({
                            "status": "success",
                            "transport": "qmi-nas",
                            "applied": applied,
                            "pendingRevert": pending,
                        }))
                        .into_response();
                    }
                    Err(e) => {
                        if prepared {
                            crate::revert::abandon(&ctx.app).await;
                        }
                        forget_radio_mode(&ctx.app);
                        let status = if matches!(e, crate::qmi::QmiError::Protocol { .. }) {
                            StatusCode::UNPROCESSABLE_ENTITY
                        } else {
                            StatusCode::BAD_GATEWAY
                        };
                        return err_resp(
                            status,
                            format!("Band lock via QMI NAS (0x0033) failed: {e}"),
                        );
                    }
                }
            }
            Err(e) if !at_available => {
                return err_resp(
                    StatusCode::BAD_GATEWAY,
                    format!("QMI NAS unavailable for band lock: {e}"),
                );
            }
            Err(_) => {
                // Fall through to AT fallback when an AT port is available.
            }
        }
    }

    let (cur, pre, (fb_mode, fb_disable)) = radio_before_write(&ctx).await;
    if window.is_some() && pre.is_none() {
        return err_resp(
            StatusCode::BAD_GATEWAY,
            "The current bands and mode could not be read from the modem, so they could not be restored afterwards. Nothing was changed; try again, or apply without a confirm window",
        );
    }
    let target = RadioConfig {
        lte: lists[0].clone(),
        nsa: lists[1].clone(),
        sa: lists[2].clone(),
        mode: mode.clone().unwrap_or(fb_mode),
        disable: body.nr5g_disable_mode.unwrap_or(fb_disable),
    };
    if let Err(e) = target.check() {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    let known_different = cur.is_some();
    let steps = plan_radio_steps_from(cur.as_ref(), Some(&lists), mode.as_deref(), body.nr5g_disable_mode);
    let writes = steps.into_iter().map(|s| crate::radio::PlannedWrite::radio(s, known_different)).collect();
    let what: &[&str] = if mode.is_some() || body.nr5g_disable_mode.is_some() { &["bands", "mode"] } else { &["bands"] };
    let prepared = match prepare_radio_trial(&ctx.app, window, what, pre.as_ref(), &target).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    match run_radio_change(&ctx, "Band lock", pre.as_ref(), Some(&target), writes).await {
        Ok(applied) => {
            if pre.is_some() || mode.is_some() {
                note_mode(&ctx.app, target.mode.clone(), target.disable);
            } else {
                forget_radio_mode(&ctx.app);
            }
            let pending = arm_radio_trial(&ctx.app, window, what, pre.as_ref(), &target, !applied.is_empty(), prepared).await;
            Json(serde_json::json!({ "status": "success", "applied": applied, "pendingRevert": pending })).into_response()
        }
        Err(resp) => {
            if prepared {
                crate::revert::abandon(&ctx.app).await;
            }
            forget_radio_mode(&ctx.app);
            *resp
        }
    }
}

pub async fn get_mode(State(ctx): State<HttpCtx>) -> Response {
    if let Some(cached) = radio_cache(&ctx.app, |c| fresh_read(&c.mode_read)) {
        crate::obs::perf::record_read_cache_hit();
        return Json(cached).into_response();
    }
    crate::obs::perf::record_read_cache_miss();
    let epoch_before = modem_read_cache_epoch(&ctx.app);
    let cmds = vec![
        ("AT+QNWPREFCFG=\"mode_pref\"".into(), Duration::from_secs(4)),
        ("AT+QNWPREFCFG=\"nr5g_disable_mode\"".into(), Duration::from_secs(4)),
        ("AT+QUIMSLOT?".into(), Duration::from_secs(4)),
        ("AT+CGDCONT?".into(), Duration::from_secs(4)),
    ];
    let Ok(res) = ctx.app.smd.exec_batch(cmds, Priority::Interactive).await else {
        return err_resp(StatusCode::BAD_GATEWAY, "AT queue error");
    };
    let b = |i: usize| res.get(i).and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
    // `null` for what the modem did not answer, so nobody takes it for "automatic".
    let mode_pref = b(0)
        .lines()
        .find_map(|l| l.split(',').nth(1))
        .map(|s| s.trim().trim_matches('"').to_string());
    let nr5g_disable = b(1)
        .lines()
        .find_map(|l| l.split(',').nth(1))
        .and_then(|s| s.trim().parse::<i32>().ok());
    let cached_slot = ctx.app.modem.read().await.identity.sim_slot;
    let sim_slot = crate::telemetry::parse_quimslot_reply(b(2))
        .unwrap_or(if (1..=2).contains(&cached_slot) { cached_slot } else { 1 });
    let ok = |i: usize| res.get(i).is_some_and(|r| r.as_ref().is_ok_and(|r| r.ok));
    let all_ok = res.len() == 4 && (0..4).all(ok);
    match (ok(0).then(|| parse_mode_pref(b(0))).flatten(), ok(1).then(|| parse_nr5g_disable(b(1))).flatten()) {
        (Some(m), Some(d)) => note_mode(&ctx.app, m, d),
        _ => forget_radio_mode(&ctx.app),
    }

    let payload = serde_json::json!({
        "modePref": mode_pref,
        "nr5gDisableMode": nr5g_disable,
        "simSlot": sim_slot,
        "apnRaw": b(3),
    });
    if all_ok {
        radio_cache(&ctx.app, |c| {
            if c.read_epoch == epoch_before {
                c.mode_read = Some((payload.clone(), Instant::now()));
            }
        });
    }
    Json(payload).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModeMutateReq {
    mode_pref: Option<String>,
    nr5g_disable_mode: Option<i32>,
    sim_slot: Option<i32>,
    apn: Option<String>,
    pdp_type: Option<String>,
    /// Keep-or-revert for the mode part of the request (not SIM slot or
    /// APN): see [`BandLockReq::confirm_seconds`].
    #[serde(default)]
    confirm_seconds: Option<u32>,
    #[serde(default)]
    commit_confirm: Option<bool>,
}

pub async fn post_mode(State(ctx): State<HttpCtx>, Json(body): Json<ModeMutateReq>) -> Response {
    let _inv = ReadCacheInvalidateGuard(&ctx.app);
    // Validate the whole request first: nothing is written unless every field is valid.
    let mode = match body.mode_pref.as_deref().map(|m| m.trim().to_ascii_uppercase()) {
        Some(up) if !matches!(up.as_str(), "AUTO" | "NR5G" | "LTE" | "LTE:NR5G") => {
            return err_resp(StatusCode::BAD_REQUEST, "Invalid mode preference (AUTO, LTE, NR5G or LTE:NR5G)");
        }
        m => m,
    };
    if let Some(d) = body.nr5g_disable_mode
        && !(0..=2).contains(&d)
    {
        return err_resp(StatusCode::BAD_REQUEST, "Invalid nr5g_disable_mode (0, 1 or 2)");
    }
    if let Some(slot) = body.sim_slot
        && !(1..=2).contains(&slot)
    {
        return err_resp(StatusCode::BAD_REQUEST, "SIM slot must be 1 or 2");
    }
    if body.pdp_type.is_some() && body.apn.is_none() {
        return err_resp(StatusCode::BAD_REQUEST, "pdpType is only accepted together with apn");
    }
    let apn = match body.apn.as_deref() {
        Some(apn) => {
            let clean = match crate::profiles::validate_apn(apn) {
                Ok(a) => a,
                Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
            };
            let pdp = match crate::profiles::validate_pdp_type(body.pdp_type.as_deref().unwrap_or("IPV4V6")) {
                Ok(p) => p,
                Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
            };
            Some((pdp, clean))
        }
        None => None,
    };
    // A mode change is checked against the bands on the modem right now (read
    // fresh: the mode may have been changed from the console or over IPC),
    // and must leave the modem a RAT it can use.
    let mode_change = mode.is_some() || body.nr5g_disable_mode.is_some();
    let mut writes: Vec<crate::radio::PlannedWrite> = Vec::new();
    let mut target: Option<RadioConfig> = None;
    let mut pre: Option<RadioConfig> = None;
    let window = match crate::revert::requested_window(body.confirm_seconds, body.commit_confirm) {
        Ok(w) if w.is_some() && !mode_change => {
            return err_resp(StatusCode::BAD_REQUEST, "A confirm window applies to modePref / nr5gDisableMode; this request changes neither");
        }
        Ok(w) => w,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    // One radio change at a time, from the read to the last write (and repair).
    let _op_lease = match acquire_operator_radio_lease(&ctx.app).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::CONFLICT, e),
    };
    let radio_guard = crate::radio::lock(&ctx.app).await;
    if mode_change && let Err(e) = crate::revert::refuse_while_pending(&ctx.app, window, crate::revert::TrialKind::Radio) {
        return err_resp(StatusCode::CONFLICT, e);
    }
    if mode_change {
        let cur = match read_radio_fields(&ctx.app).await {
            Ok((c, true)) => {
                pre = Some(c.clone());
                c
            }
            // A mode_pref value this daemon does not understand: a request
            // that names the new mode can still be checked (against the
            // bands, read fine) on the strictest assumption; one that only
            // changes nr5g_disable_mode cannot.
            Ok((c, false)) if mode.is_some() => c,
            Ok((_, false)) => {
                return err_resp(
                    StatusCode::BAD_GATEWAY,
                    "Could not check the new mode: the modem reports a network mode this daemon does not understand. Set the network mode as well",
                );
            }
            Err(e) => return err_resp(StatusCode::BAD_GATEWAY, format!("Could not read the band configuration to check the new mode: {e}")),
        };
        let next = RadioConfig {
            mode: mode.clone().unwrap_or_else(|| cur.mode.clone()),
            disable: body.nr5g_disable_mode.unwrap_or(cur.disable),
            ..cur.clone()
        };
        if let Err(e) = next.check() {
            let msg = if active_band_rats(&next.mode, next.disable).is_empty() { e } else { format!("{e}. Change the band lock first.") };
            return err_resp(StatusCode::CONFLICT, msg);
        }
        let steps = plan_radio_steps(&cur, None, mode.as_deref(), body.nr5g_disable_mode);
        writes.extend(steps.into_iter().map(|s| crate::radio::PlannedWrite::radio(s, true)));
        target = Some(next);
    }
    // Previous SIM slot / APN, so a failure later in the sequence can put them back.
    let mut reads: Vec<(String, Duration)> = Vec::new();
    if body.sim_slot.is_some() {
        reads.push(("AT+QUIMSLOT?".into(), Duration::from_secs(4)));
    }
    if apn.is_some() {
        reads.push(("AT+CGDCONT?".into(), Duration::from_secs(4)));
    }
    let prev = if reads.is_empty() { Vec::new() } else { ctx.app.smd.exec_batch(reads, Priority::Interactive).await.unwrap_or_default() };
    let prev_body = |prefix: &str| {
        prev.iter().find_map(|r| r.as_ref().ok().filter(|r| r.ok && r.body.contains(prefix)).map(|r| r.body.clone()))
    };
    if let Some(slot) = body.sim_slot {
        let prev_slot = prev_body("+QUIMSLOT:")
            .and_then(|b| crate::telemetry::parse_quimslot_reply(&b));
        if prev_slot != Some(slot) {
            let undo = prev_slot.map(|s| format!("AT+QUIMSLOT={s}"));
            writes.push(crate::radio::PlannedWrite::sim_slot(slot, undo, prev_slot.is_some(), Duration::from_secs(8)));
        }
    }
    if let Some((pdp, clean)) = apn {
        let prev_cgd = prev_body("+CGDCONT:")
            .and_then(|b| crate::profiles::parse_cgdcont(&b, 1))
            .and_then(|(p, a)| Some((crate::profiles::validate_pdp_type(&p).ok()?, crate::profiles::validate_apn(&a).ok()?)));
        let same = prev_cgd
            .as_ref()
            .is_some_and(|(p, a)| p.eq_ignore_ascii_case(&pdp) && a.eq_ignore_ascii_case(&clean));
        if !same {
            let undo = prev_cgd.as_ref().map(|(p, a)| format!("AT+CGDCONT=1,\"{p}\",\"{a}\""));
            writes.push(crate::radio::PlannedWrite::apn(pdp, clean, undo, prev_cgd.is_some(), Duration::from_secs(6)));
        }
    }
    if window.is_some() && pre.is_none() {
        return err_resp(
            StatusCode::BAD_GATEWAY,
            "The current network mode could not be read back in a form that can be restored afterwards. Nothing was changed; apply without a confirm window",
        );
    }
    let prepared = match target.as_ref() {
        Some(t) => match prepare_radio_trial(&ctx.app, window, &["mode"], pre.as_ref(), t).await {
            Ok(p) => p,
            Err(resp) => return *resp,
        },
        None => false,
    };
    let result = run_radio_change(&ctx, "Network settings", pre.as_ref(), target.as_ref(), writes).await;
    let mut pending = serde_json::Value::Null;
    // (No borrow of `result` across the await: a `Response` is not `Sync`.)
    let radio_written = result.as_ref().ok().map(|applied| applied.iter().any(|n| n == "mode_pref" || n == "nr5g_disable_mode"));
    match (radio_written, target) {
        (Some(radio_written), Some(t)) => {
            note_mode(&ctx.app, t.mode.clone(), t.disable);
            pending = arm_radio_trial(&ctx.app, window, &["mode"], pre.as_ref(), &t, radio_written, prepared).await;
        }
        (None, Some(_)) => {
            if prepared {
                crate::revert::abandon(&ctx.app).await;
            }
            forget_radio_mode(&ctx.app);
        }
        _ => {}
    }
    if result.is_ok() && body.sim_slot.is_some() {
        post_sim_slot(&ctx.app).await;
    }
    // The writes are done and the trial is armed: let a queued radio change
    // start while this one reads the result back.
    drop(radio_guard);
    let apn_written = result.as_ref().is_ok_and(|applied| applied.iter().any(|n| n == "apn"));
    let note = if apn_written { crate::dataplane::apn_changed().await } else { None };
    refresh_modem_snapshot(&ctx.app, Priority::Interactive, false).await;
    match result {
        Ok(applied) => Json(serde_json::json!({ "status": "success", "applied": applied, "pendingRevert": pending, "note": note })).into_response(),
        Err(resp) => *resp,
    }
}

pub(crate) fn rollback_storage_507() -> Response {
    (
        StatusCode::INSUFFICIENT_STORAGE,
        Json(serde_json::json!({
            "status": "error",
            "code": "rollback_storage",
            "error": crate::revert::ROLLBACK_PREPARE_ERR,
        })),
    )
        .into_response()
}

fn trial_changed_409(app: &AppState) -> Response {
    let mut v = crate::revert::status_json(app);
    v["status"] = serde_json::json!("error");
    v["code"] = serde_json::json!("trial_changed");
    v["error"] = serde_json::json!(
        "The pending radio trial changed before this request ran. Review the current pending trial before retrying"
    );
    (StatusCode::CONFLICT, Json(v)).into_response()
}

/// Before the first write of a radio change that asked for a confirm
/// window: put the trial on flash, so a daemon that dies between two of the
/// writes still reverts at its next start. Returns `Err(Response)` (HTTP 507)
/// BEFORE any modem write if the rollback record cannot be durably prepared.
pub(super) async fn prepare_radio_trial(
    app: &AppState,
    window: Option<u32>,
    what: &[&str],
    pre: Option<&RadioConfig>,
    target: &RadioConfig,
) -> Result<bool, Box<Response>> {
    let (Some(secs), Some(pre)) = (window, pre) else {
        return Ok(false);
    };
    if pre.same(target) {
        return Ok(false);
    }
    let trial = crate::revert::Trial::new(pre.into(), target.into());
    match crate::revert::prepare(app, what, secs, crate::revert::Parts::radio(trial)).await {
        Ok(()) => Ok(true),
        Err(e) => {
            app.push_daemon_log(format!(
                "Refusing radio change because rollback record could not be stored ({e})"
            ));
            Err(Box::new(rollback_storage_507()))
        }
    }
}

/// After a successful radio change that asked for a confirm window: record
/// the configuration it replaced. Returns the `pendingRevert` value for the
/// response (`null` when no window was asked for or nothing was written).
pub(super) async fn arm_radio_trial(
    app: &AppState,
    window: Option<u32>,
    what: &[&str],
    pre: Option<&RadioConfig>,
    target: &RadioConfig,
    written: bool,
    prepared: bool,
) -> serde_json::Value {
    let (Some(secs), Some(pre)) = (window, pre) else {
        return crate::revert::pending_value(app);
    };
    if !written || pre.same(target) {
        // Nothing changed on the modem: nothing to keep or revert.
        if prepared {
            crate::revert::abandon(app).await;
        }
        return crate::revert::pending_value(app);
    }
    let trial = crate::revert::Trial::new(pre.into(), target.into());
    match crate::revert::arm(app, what, secs, crate::revert::Parts::radio(trial), crate::revert::Stage::Window).await {
        Ok(v) => v,
        Err(e) => {
            app.push_daemon_log(format!("Pending revert could not be stored ({e}); it will not survive a daemon restart"));
            crate::revert::pending_value(app)
        }
    }
}

/// GET /api/v1/cellular/revert: the change on trial, if any.
pub async fn get_radio_revert(State(ctx): State<HttpCtx>) -> Response {
    Json(crate::revert::status_json(&ctx.app)).into_response()
}

/// POST /api/v1/cellular/revert/confirm: keep the change on trial.
/// Idempotent: with nothing pending it answers 200 with `confirmed: false`.
pub async fn post_radio_revert_confirm(
    State(ctx): State<HttpCtx>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
    body: axum::body::Bytes,
) -> Response {
    let parsed = match crate::revert::parse_trial_action_body(&body, true) {
        Ok(b) => b,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let force = parsed.force || crate::obs::failover::query_force(query.as_deref());
    match crate::revert::confirm_with_options(&ctx.app, parsed.review_token, force).await {
        crate::revert::ConfirmOutcome::Kept => {
            let mut v = crate::revert::status_json(&ctx.app);
            v["status"] = serde_json::json!("success");
            v["confirmed"] = serde_json::json!(true);
            Json(v).into_response()
        }
        crate::revert::ConfirmOutcome::Nothing => {
            let mut v = crate::revert::status_json(&ctx.app);
            v["status"] = serde_json::json!("success");
            v["confirmed"] = serde_json::json!(false);
            Json(v).into_response()
        }
        crate::revert::ConfirmOutcome::Reverting => reverting_conflict(&ctx.app),
        crate::revert::ConfirmOutcome::TrialChanged => trial_changed_409(&ctx.app),
        crate::revert::ConfirmOutcome::LinkDown(reason) => {
            let mut v = crate::revert::status_json(&ctx.app);
            v["status"] = serde_json::json!("error");
            v["code"] = serde_json::json!("link_down");
            v["reason"] = serde_json::json!(reason);
            v["error"] = serde_json::json!(format!(
                "The cellular link is down ({reason}). Keeping this change would keep the link down; send force: true to keep it anyway, or let it revert"
            ));
            (StatusCode::CONFLICT, Json(v)).into_response()
        }
        crate::revert::ConfirmOutcome::CleanupConflict(reason) => {
            let mut v = crate::revert::status_json(&ctx.app);
            v["status"] = serde_json::json!("error");
            v["code"] = serde_json::json!("cleanup_only");
            v["confirmed"] = serde_json::json!(false);
            v["error"] = serde_json::json!(reason);
            (StatusCode::CONFLICT, Json(v)).into_response()
        }
        crate::revert::ConfirmOutcome::StorageError(e) => {
            let mut v = crate::revert::status_json(&ctx.app);
            v["status"] = serde_json::json!("error");
            v["code"] = serde_json::json!("rollback_storage");
            v["confirmed"] = serde_json::json!(false);
            v["error"] = serde_json::json!(format!("Could not remove rollback record: {e}"));
            (StatusCode::INSUFFICIENT_STORAGE, Json(v)).into_response()
        }
    }
}

/// Keep refused: the previous setting is already being restored (the modem
/// restarts to load it).
pub(super) fn reverting_conflict(app: &AppState) -> Response {
    let mut v = crate::revert::status_json(app);
    v["status"] = serde_json::json!("error");
    v["code"] = serde_json::json!("reverting");
    v["error"] = serde_json::json!("The previous setting is being restored and the modem is restarting to load it; there is nothing left to keep");
    (StatusCode::CONFLICT, Json(v)).into_response()
}

/// POST /api/v1/cellular/revert/cancel: put the previous setting back now.
pub async fn post_radio_revert_cancel(
    State(ctx): State<HttpCtx>,
    body: axum::body::Bytes,
) -> Response {
    let parsed = match crate::revert::parse_trial_action_body(&body, false) {
        Ok(b) => b,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let res = match crate::revert::revert_now_checked(&ctx.app, "cancel", parsed.review_token).await {
        Ok(r) => r,
        Err(crate::revert::RevertCancelErr::TrialChanged) => return trial_changed_409(&ctx.app),
    };
    let reverted = res.is_some();
    if reverted && !crate::revert::is_cleanup_only(&ctx.app) {
        refresh_modem_snapshot(&ctx.app, Priority::Interactive, false).await;
    }
    let mut v = crate::revert::status_json(&ctx.app);
    if crate::revert::stage(&ctx.app) == Some(crate::revert::Stage::Reverting) {
        // The previous MBN is selected again and the modem is restarting to load it.
        v["status"] = serde_json::json!("success");
        v["reverted"] = serde_json::json!(false);
        v["restoring"] = serde_json::json!(true);
        return Json(v).into_response();
    }
    let failed = v["pendingRevert"].is_object();
    v["status"] = serde_json::json!(if failed { "error" } else { "success" });
    v["reverted"] = serde_json::json!(reverted && !failed);
    if failed {
        if crate::revert::is_cleanup_only(&ctx.app) {
            v["code"] = serde_json::json!("rollback_storage");
            v["error"] = serde_json::json!(
                "Rollback journal cleanup could not complete on flash; retry cancel without replaying radio changes"
            );
            return (StatusCode::INSUFFICIENT_STORAGE, Json(v)).into_response();
        }
        v["error"] = serde_json::json!("The previous setting could not be restored yet; the daemon keeps trying");
        return (StatusCode::BAD_GATEWAY, Json(v)).into_response();
    }
    Json(v).into_response()
}

// ---------------------------------------------------------------------------
// Safe mode
// ---------------------------------------------------------------------------

/// GET /api/v1/system/safe-mode
pub async fn get_safe_mode() -> Response {
    Json(crate::safemode::status_json()).into_response()
}

/// POST /api/v1/system/safe-mode/exit: restart the daemon normally. The
/// daemon ends through its clean-shutdown path (which clears the crash
/// ledger) and procd starts it again five seconds later.
pub async fn post_safe_mode_exit(State(ctx): State<HttpCtx>) -> Response {
    if !crate::safemode::active() {
        return err_resp(StatusCode::CONFLICT, "The daemon is not in safe mode");
    }
    ctx.app.push_daemon_log("Leaving safe mode: restarting the daemon");
    tokio::spawn(async {
        // Let the response reach the client first.
        tokio::time::sleep(Duration::from_millis(500)).await;
        // SAFETY: signalling our own pid; SIGTERM runs the clean shutdown.
        unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
    });
    Json(serde_json::json!({ "status": "restarting", "restartSecs": 8 })).into_response()
}

// ---------------------------------------------------------------------------
// First-run guide
// ---------------------------------------------------------------------------


pub async fn get_cell_lock(State(ctx): State<HttpCtx>) -> Response {
    let (lte_raw, nr5g_raw, save_ctrl_raw) = if let Some(cached) =
        radio_cache(&ctx.app, |c| fresh_read(&c.cell_lock_read))
    {
        crate::obs::perf::record_read_cache_hit();
        cached
    } else {
        crate::obs::perf::record_read_cache_miss();
        let epoch_before = modem_read_cache_epoch(&ctx.app);
        let cmds = vec![
            ("AT+QNWLOCK=\"common/4g\"".into(), Duration::from_secs(4)),
            ("AT+QNWLOCK=\"common/5g\"".into(), Duration::from_secs(4)),
            ("AT+QNWLOCK=\"save_ctrl\"".into(), Duration::from_secs(4)),
        ];
        let res = ctx.app.smd.exec_batch(cmds, Priority::Interactive).await.ok();
        let all_ok = res
            .as_ref()
            .is_some_and(|v| v.len() == 3 && v.iter().all(|r| r.as_ref().is_ok_and(|r| r.ok)));
        let get_b = |i: usize| -> String {
            res.as_ref()
                .and_then(|v| v.get(i))
                .and_then(|r| r.as_ref().ok())
                .map(|r| r.body.clone())
                .unwrap_or_default()
        };
        let triple = (get_b(0), get_b(1), get_b(2));
        if all_ok {
            radio_cache(&ctx.app, |c| {
                if c.read_epoch == epoch_before {
                    c.cell_lock_read = Some((triple.clone(), Instant::now()));
                }
            });
        }
        triple
    };
    let s = ctx.app.settings.read().await.clone();
    let bypassed = ctx
        .app
        .cell_lock_bypassed
        .load(std::sync::atomic::Ordering::Acquire);
    let reason = crate::state::CellLockBypassReason::from_u8(
        ctx.app.cell_lock_bypass_reason.load(std::sync::atomic::Ordering::Acquire),
    );
    Json(serde_json::json!({
        "lteRaw": lte_raw,
        "nr5gRaw": nr5g_raw,
        "saveCtrlRaw": save_ctrl_raw,
        "bypassed": bypassed,
        "bypassReason": reason.as_str(),
        "inForce": crate::profiles::cell_lock_in_force(&ctx.app, &s),
        "cellLockDeadmanEnabled": s.cell_lock_deadman_enabled,
        "cellLockDeadmanSecs": s.cell_lock_deadman_secs,
        "schedule": {
            "enabled": s.cell_lock_sched_enabled,
            "startTime": s.cell_lock_start_time,
            "endTime": s.cell_lock_end_time,
            "lteLock": s.cell_lock_lte,
            "nr5gLock": s.cell_lock_nr5g,
            "nrArfcnLock": s.cell_lock_nr_arfcn,
            "ltePersist": s.cell_lock_lte_persist,
            "nr5gPersist": s.cell_lock_nr5g_persist,
            "deadmanEnabled": s.cell_lock_deadman_enabled,
            "deadmanSecs": s.cell_lock_deadman_secs,
            "bypassed": bypassed,
        }
    }))
    .into_response()
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CellLockReq {
    rat: Option<String>,
    pci: Option<i64>,
    arfcn: Option<i64>,
    scs: Option<i64>,
    band: Option<i64>,
    persist: Option<bool>,
    schedule_enabled: Option<bool>,
    start_time: Option<String>,
    end_time: Option<String>,
    #[serde(default, alias = "cell_lock_deadman_enabled", alias = "deadmanEnabled")]
    cell_lock_deadman_enabled: Option<bool>,
    #[serde(default, alias = "cell_lock_deadman_secs", alias = "deadmanSecs")]
    cell_lock_deadman_secs: Option<u64>,
    /// Keep-or-revert window for the lock: see [`BandLockReq::confirm_seconds`].
    #[serde(default)]
    confirm_seconds: Option<u32>,
    #[serde(default)]
    commit_confirm: Option<bool>,
}

/// After a cell-lock change that asked for a confirm window: record the
/// locks it replaced. Returns the `pendingRevert` value for the response.
pub(super) async fn arm_cell_lock_trial(app: &AppState, window: Option<u32>, before: crate::revert::CellLockSnapshot, prepared: bool) -> serde_json::Value {
    let Some(secs) = window else {
        return crate::revert::pending_value(app);
    };
    let after = crate::revert::CellLockSnapshot::read(app).await;
    if after == before {
        if prepared {
            crate::revert::abandon(app).await;
        }
        return crate::revert::pending_value(app);
    }
    let trial = crate::revert::Trial::new(before, after);
    match crate::revert::arm(app, &["cellLock"], secs, crate::revert::Parts::cell_lock(trial), crate::revert::Stage::Window).await {
        Ok(v) => v,
        Err(e) => {
            app.push_daemon_log(format!("Pending revert could not be stored ({e}); it will not survive a daemon restart"));
            crate::revert::pending_value(app)
        }
    }
}

/// Before the lock or unlock command of a change that asked for a confirm
/// window: put the trial on flash (see [`prepare_radio_trial`]). `intended`
/// is what the settings will hold if the change goes through.
pub(super) async fn prepare_cell_lock_trial(
    app: &AppState,
    window: Option<u32>,
    before: &crate::revert::CellLockSnapshot,
    intended: crate::revert::CellLockSnapshot,
) -> Result<bool, Box<Response>> {
    let Some(secs) = window else {
        return Ok(false);
    };
    match crate::revert::prepare(app, &["cellLock"], secs, crate::revert::Parts::cell_lock(crate::revert::Trial::new(before.clone(), intended))).await {
        Ok(()) => Ok(true),
        Err(e) => {
            app.push_daemon_log(format!(
                "Refusing cell-lock change because rollback record could not be stored ({e})"
            ));
            Err(Box::new(rollback_storage_507()))
        }
    }
}

/// LTE cell lock: PCI 0..503 (TS 36.211), EARFCN 0..262143 (TS 36.101).
pub fn validate_lte_lock(pci: i64, earfcn: i64) -> Result<(), String> {
    if !(0..=503).contains(&pci) {
        return Err("LTE PCI must be 0..503".into());
    }
    if !(0..=262_143).contains(&earfcn) {
        return Err("LTE EARFCN must be 0..262143".into());
    }
    Ok(())
}

/// NR cell lock: PCI 0..1007 (TS 38.211), NR-ARFCN 0..3279165 (TS 38.104),
/// SCS 15/30/60/120/240 kHz, and a 3GPP NR band number.
pub fn validate_nr5g_lock(pci: i64, arfcn: i64, scs: i64, band: i64) -> Result<(), String> {
    if !(0..=1007).contains(&pci) {
        return Err("NR PCI must be 0..1007".into());
    }
    if !(0..=3_279_165).contains(&arfcn) {
        return Err("NR-ARFCN must be 0..3279165".into());
    }
    if !matches!(scs, 15 | 30 | 60 | 120 | 240) {
        return Err("SCS must be 15, 30, 60, 120 or 240 kHz".into());
    }
    if !u16::try_from(band).is_ok_and(|b| is_known_band(BandRat::SaNr5g, b)) {
        return Err("NR band must be a 3GPP NR band number (n1..n113, n257..n263)".into());
    }
    Ok(())
}

impl RatQuery {
    pub(crate) fn for_rat(rat: &str) -> Self {
        RatQuery { rat: Some(rat.into()), ..Default::default() }
    }
}

impl CellLockReq {
    /// The request `cellctl lock set` stands for: the same checks, storage and trial rules as the console's.
    pub(crate) fn from_cli(rat: &str, pci: i64, arfcn: i64, scs: Option<i64>, band: Option<i64>, persist: bool) -> Self {
        let nr = rat == "nr5g";
        CellLockReq {
            rat: Some(rat.into()),
            pci: Some(pci),
            arfcn: Some(arfcn),
            scs: nr.then(|| scs.unwrap_or(30)),
            band: nr.then(|| band.unwrap_or(41)),
            persist: Some(persist),
            ..Default::default()
        }
    }
}

pub async fn post_cell_lock(State(ctx): State<HttpCtx>, Json(body): Json<CellLockReq>) -> Response {
    let _inv = ReadCacheInvalidateGuard(&ctx.app);
    if let Some(secs) = body.cell_lock_deadman_secs
        && !(1..=86_400).contains(&secs)
    {
        return err_resp(StatusCode::BAD_REQUEST, "cellLockDeadmanSecs must be 1..86400");
    }
    if body.rat.is_none()
        && (body.schedule_enabled.is_some()
            || body.cell_lock_deadman_enabled.is_some()
            || body.cell_lock_deadman_secs.is_some())
    {
        for t in [&body.start_time, &body.end_time].into_iter().flatten() {
            if crate::profiles::parse_hhmm(t).is_none() {
                return err_resp(StatusCode::BAD_REQUEST, "Times must be HH:MM (24 h)");
            }
        }
        {
            let s = ctx.app.settings.read().await;
            let start = body.start_time.as_ref().unwrap_or(&s.cell_lock_start_time);
            let end = body.end_time.as_ref().unwrap_or(&s.cell_lock_end_time);
            if body.schedule_enabled == Some(true) && start == end {
                return err_resp(StatusCode::BAD_REQUEST, "The lock schedule would never run: start and end are the same time");
            }
        }
        let (snap, dm_en, dm_secs) = {
            let mut s = ctx.app.settings.write().await;
            if let Some(en) = body.schedule_enabled {
                s.cell_lock_sched_enabled = en;
            }
            if let Some(st) = body.start_time {
                s.cell_lock_start_time = st;
            }
            if let Some(et) = body.end_time {
                s.cell_lock_end_time = et;
            }
            if let Some(dm_en) = body.cell_lock_deadman_enabled {
                s.cell_lock_deadman_enabled = dm_en;
            }
            if let Some(dm_secs) = body.cell_lock_deadman_secs {
                s.cell_lock_deadman_secs = dm_secs;
            }
            (s.clone(), s.cell_lock_deadman_enabled, s.cell_lock_deadman_secs)
        };
        if let Err(e) = crate::state::save_json_atomic_async(SETTINGS_JSON_PATH, snap, 0o600).await {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Could not save the cell-lock schedule: {e}"));
        }
        let bypassed = ctx
            .app
            .cell_lock_bypassed
            .load(std::sync::atomic::Ordering::Acquire);
        return Json(serde_json::json!({
            "status": "success",
            "bypassed": bypassed,
            "cellLockDeadmanEnabled": dm_en,
            "cellLockDeadmanSecs": dm_secs,
        }))
        .into_response();
    }

    if !matches!(body.rat.as_deref(), Some("nr5g" | "lte")) {
        return err_resp(StatusCode::BAD_REQUEST, "rat must be nr5g or lte");
    }
    let window = match crate::revert::requested_window(body.confirm_seconds, body.commit_confirm) {
        Ok(w) => w,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    // A cell lock changes the radio: one radio change at a time.
    let _op_lease = match acquire_operator_radio_lease(&ctx.app).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::CONFLICT, e),
    };
    let _radio = crate::radio::lock(&ctx.app).await;
    if let Err(e) = crate::revert::refuse_while_pending(&ctx.app, window, crate::revert::TrialKind::CellLock) {
        return err_resp(StatusCode::CONFLICT, e);
    }
    let before = crate::revert::CellLockSnapshot::read(&ctx.app).await;
    let prepared;
    match body.rat.as_deref() {
        Some("nr5g") => {
            let (Some(pci), Some(arfcn), Some(scs), Some(band)) = (body.pci, body.arfcn, body.scs, body.band) else {
                return err_resp(StatusCode::BAD_REQUEST, "NR5G lock requires pci, arfcn, scs, band");
            };
            if let Err(e) = validate_nr5g_lock(pci, arfcn, scs, band) {
                return err_resp(StatusCode::BAD_REQUEST, e);
            }
            let params = format!("{pci},{arfcn},{scs},{band}");
            let cmd = format!("AT+QNWLOCK=\"common/5g\",{params}");
            let intended = crate::revert::CellLockSnapshot {
                nr5g: params.clone(),
                nr5g_persist: body.persist.unwrap_or(before.nr5g_persist),
                ..before.clone()
            };
            prepared = match prepare_cell_lock_trial(&ctx.app, window, &before, intended).await {
                Ok(p) => p,
                Err(resp) => return *resp,
            };
            let refused = match ctx.app.smd.exec(cmd, Priority::Interactive, Duration::from_secs(10)).await {
                Ok(r) if r.ok => None,
                Ok(r) => Some(err_resp(StatusCode::UNPROCESSABLE_ENTITY, format!("Modem rejected the 5G cell lock: {}", r.body.trim()))),
                Err(e) => Some(err_resp(StatusCode::BAD_GATEWAY, e)),
            };
            if let Some(resp) = refused {
                if prepared {
                    crate::revert::abandon(&ctx.app).await;
                }
                return resp;
            }
            let mut s = ctx.app.settings.write().await;
            s.cell_lock_nr5g = params;
            if let Some(p) = body.persist {
                s.cell_lock_nr5g_persist = p;
            }
            if let Some(dm_en) = body.cell_lock_deadman_enabled {
                s.cell_lock_deadman_enabled = dm_en;
            }
            if let Some(dm_secs) = body.cell_lock_deadman_secs {
                s.cell_lock_deadman_secs = dm_secs;
            }
        }
        Some("lte") => {
            let (Some(pci), Some(arfcn)) = (body.pci, body.arfcn) else {
                return err_resp(StatusCode::BAD_REQUEST, "LTE lock requires pci and arfcn");
            };
            if let Err(e) = validate_lte_lock(pci, arfcn) {
                return err_resp(StatusCode::BAD_REQUEST, e);
            }
            let params = format!("1,{arfcn},{pci}");
            let cmd = format!("AT+QNWLOCK=\"common/4g\",{params}");
            let intended = crate::revert::CellLockSnapshot {
                lte: params.clone(),
                lte_persist: body.persist.unwrap_or(before.lte_persist),
                ..before.clone()
            };
            prepared = match prepare_cell_lock_trial(&ctx.app, window, &before, intended).await {
                Ok(p) => p,
                Err(resp) => return *resp,
            };
            let refused = match ctx.app.smd.exec(cmd, Priority::Interactive, Duration::from_secs(10)).await {
                Ok(r) if r.ok => None,
                Ok(r) => Some(err_resp(StatusCode::UNPROCESSABLE_ENTITY, format!("Modem rejected the LTE cell lock: {}", r.body.trim()))),
                Err(e) => Some(err_resp(StatusCode::BAD_GATEWAY, e)),
            };
            if let Some(resp) = refused {
                if prepared {
                    crate::revert::abandon(&ctx.app).await;
                }
                return resp;
            }
            let mut s = ctx.app.settings.write().await;
            s.cell_lock_lte = params;
            if let Some(p) = body.persist {
                s.cell_lock_lte_persist = p;
            }
            if let Some(dm_en) = body.cell_lock_deadman_enabled {
                s.cell_lock_deadman_enabled = dm_en;
            }
            if let Some(dm_secs) = body.cell_lock_deadman_secs {
                s.cell_lock_deadman_secs = dm_secs;
            }
        }
        _ => return err_resp(StatusCode::BAD_REQUEST, "rat must be nr5g or lte"),
    }
    crate::telemetry::clear_cell_lock_bypass_state(&ctx.app);
    // The lock is on the modem from here on: the trial covers every outcome
    // below, including a save step that fails.
    let pending = arm_cell_lock_trial(&ctx.app, window, before, prepared).await;

    // Keep the lock across modem reboots (save_ctrl), then the daemon's own
    // record of it. The lock itself is already applied: a failure in either
    // step is reported as such instead of a success.
    let s = ctx.app.settings.read().await.clone();
    let save_ctrl = ctx
        .app
        .smd
        .exec(
            format!(
                "AT+QNWLOCK=\"save_ctrl\",{},{}",
                if s.cell_lock_lte_persist { 1 } else { 0 },
                if s.cell_lock_nr5g_persist { 1 } else { 0 }
            ),
            Priority::Interactive,
            Duration::from_secs(6),
        )
        .await;
    let saved = crate::state::save_json_atomic_async(SETTINGS_JSON_PATH, s.clone(), 0o600).await;
    let not_saved = saved.as_ref().err().map(|e| format!("; the lock was not saved to the settings either: {e}")).unwrap_or_default();
    // `applied` and the trial go along: the radio is locked, whatever failed after that.
    let applied_but = |status: StatusCode, error: String| {
        (status, Json(serde_json::json!({ "status": "error", "error": error, "applied": true, "pendingRevert": &pending }))).into_response()
    };
    match save_ctrl {
        Ok(r) if !r.ok => {
            return applied_but(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Cell lock applied, but the modem rejected save_ctrl (keeping it across reboots): {}{not_saved}", r.body.trim()),
            );
        }
        Err(e) => {
            return applied_but(StatusCode::BAD_GATEWAY, format!("Cell lock applied, but save_ctrl was not confirmed by the modem: {e}{not_saved}"));
        }
        Ok(_) => {}
    }
    if let Err(e) = saved {
        return applied_but(StatusCode::INTERNAL_SERVER_ERROR, format!("Cell lock applied, but the settings could not be saved: {e}"));
    }
    Json(serde_json::json!({
        "status": "success",
        "bypassed": false,
        "cellLockDeadmanEnabled": s.cell_lock_deadman_enabled,
        "cellLockDeadmanSecs": s.cell_lock_deadman_secs,
        "pendingRevert": pending,
    }))
    .into_response()
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RatQuery {
    pub(super) rat: Option<String>,
    /// Keep-or-revert window for the unlock (`?confirmSeconds=90`).
    #[serde(default)]
    pub(super) confirm_seconds: Option<u32>,
    #[serde(default)]
    pub(super) commit_confirm: Option<bool>,
}

pub(crate) fn qnwlock_is_unlocked(body: &str, key: &str) -> bool {
    for line in body.lines() {
        let t = line.trim();
        if t.get(..9).is_some_and(|p| p.eq_ignore_ascii_case("+QNWLOCK:")) {
            let mut parts = t.get(9..).unwrap_or("").split(',').map(|s| s.trim().trim_matches('"'));
            if let (Some(k), Some(val)) = (parts.next(), parts.next())
                && k.eq_ignore_ascii_case(key)
            {
                return val == "0";
            }
        }
    }
    false
}

pub async fn delete_cell_lock(State(ctx): State<HttpCtx>, Query(q): Query<RatQuery>) -> Response {
    let _inv = ReadCacheInvalidateGuard(&ctx.app);
    let rats: &[(&str, &str)] = match q.rat.as_deref() {
        Some("lte") => &[("lte", "LTE")],
        Some("nr5g") => &[("nr5g", "5G")],
        _ => &[("lte", "LTE"), ("nr5g", "5G")],
    };
    let (mut rejected, mut transport) = (Vec::new(), Vec::new());
    let window = match crate::revert::requested_window(q.confirm_seconds, q.commit_confirm) {
        Ok(w) => w,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    // Unlocking changes the radio: one radio change at a time.
    let _op_lease = match acquire_operator_radio_lease(&ctx.app).await {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::CONFLICT, e),
    };
    let _radio = crate::radio::lock(&ctx.app).await;
    if let Err(e) = crate::revert::refuse_while_pending(&ctx.app, window, crate::revert::TrialKind::CellLock) {
        return err_resp(StatusCode::CONFLICT, e);
    }
    let before = crate::revert::CellLockSnapshot::read(&ctx.app).await;
    let mut intended = before.clone();
    for (rat, _) in rats {
        if *rat == "lte" {
            intended.lte.clear();
        } else {
            intended.nr5g.clear();
        }
    }
    let prepared = if intended != before {
        match prepare_cell_lock_trial(&ctx.app, window, &before, intended).await {
            Ok(p) => p,
            Err(resp) => return *resp,
        }
    } else {
        false
    };
    for (rat, label) in rats {
        let key = if *rat == "lte" { "common/4g" } else { "common/5g" };
        let read_cmd = format!("AT+QNWLOCK=\"{key}\"");
        if let Ok(pre) = ctx.app.smd.exec(&read_cmd, Priority::Interactive, Duration::from_secs(6)).await
            && pre.ok
            && qnwlock_is_unlocked(&pre.body, key)
        {
            let mut s = ctx.app.settings.write().await;
            if *rat == "lte" {
                s.cell_lock_lte.clear();
            } else {
                s.cell_lock_nr5g.clear();
            }
            continue;
        }
        let cmd = format!("AT+QNWLOCK=\"{key}\",0");
        match ctx.app.smd.exec(cmd, Priority::Interactive, Duration::from_secs(8)).await {
            Ok(r) if r.ok => {
                let mut s = ctx.app.settings.write().await;
                if *rat == "lte" {
                    s.cell_lock_lte.clear();
                } else {
                    s.cell_lock_nr5g.clear();
                }
            }
            Ok(r) => {
                let already_unlocked = ctx
                    .app
                    .smd
                    .exec(&read_cmd, Priority::Interactive, Duration::from_secs(6))
                    .await
                    .is_ok_and(|post| post.ok && qnwlock_is_unlocked(&post.body, key));
                if already_unlocked {
                    let mut s = ctx.app.settings.write().await;
                    if *rat == "lte" {
                        s.cell_lock_lte.clear();
                    } else {
                        s.cell_lock_nr5g.clear();
                    }
                } else {
                    rejected.push(format!("Modem rejected the {label} unlock: {}", r.body.trim()));
                }
            }
            Err(e) => transport.push(format!("{label} unlock not confirmed by the modem: {e}")),
        }
    }
    {
        let s = ctx.app.settings.read().await;
        if s.cell_lock_lte.is_empty() && s.cell_lock_nr5g.is_empty() {
            crate::telemetry::clear_cell_lock_bypass_state(&ctx.app);
        }
    }
    let pending = arm_cell_lock_trial(&ctx.app, window, before, prepared).await;
    let s_snap = ctx.app.settings.read().await.clone();
    let saved = crate::state::save_json_atomic_async(SETTINGS_JSON_PATH, s_snap, 0o600).await;
    if !transport.is_empty() || !rejected.is_empty() {
        let status = if transport.is_empty() { StatusCode::UNPROCESSABLE_ENTITY } else { StatusCode::BAD_GATEWAY };
        let mut msg: Vec<String> = transport.into_iter().chain(rejected).collect();
        if let Err(e) = saved {
            msg.push(format!("settings not saved: {e}"));
        }
        return err_resp(status, msg.join("; "));
    }
    if let Err(e) = saved {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Cell lock removed, but the settings could not be saved: {e}"));
    }
    Json(serde_json::json!({ "status": "success", "pendingRevert": pending })).into_response()
}

pub async fn get_cell_scan(State(ctx): State<HttpCtx>) -> Response {
    let running = ctx.app.qscan_running.lock().await.is_some();
    let neighbors = if running {
        Vec::new()
    } else {
        let dp = crate::dataplane::current_snapshot().await;
        let ext = crate::qmi::nas::latest_extended_radio();
        if let Some(qrtr_neighbors) =
            crate::qmi::nas::fresh_qrtr_neighbors(&dp, &ext, now_secs(), crate::state::mono_ms())
        {
            qrtr_neighbors
        } else {
            let n_res = ctx
                .app
                .smd
                .exec("AT+QENG=\"neighbourcell\"", Priority::Interactive, Duration::from_secs(6))
                .await
                .map(|r| r.body)
                .unwrap_or_default();
            parse_neighbor_cells(&n_res)
        }
    };
    let last_scan = ctx.app.qscan_last.read().await.clone();
    Json(serde_json::json!({
        "neighbors": neighbors,
        "scanRunning": running,
        "scanResult": last_scan,
    }))
    .into_response()
}

#[derive(Default, Deserialize)]
pub struct CellScanReq {
    #[serde(default)]
    pub mode: Option<String>,
}

pub fn qscan_command_for_mode(mode: Option<&str>) -> Result<(&'static str, &'static str), &'static str> {
    match mode.map(|m| m.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("all") => Ok(("all", "AT+QSCAN=3,1")),
        Some("nr5g") | Some("5g") => Ok(("nr5g", "AT+QSCAN=2,1")),
        Some("lte") | Some("4g") => Ok(("lte", "AT+QSCAN=1,1")),
        Some(_) => Err("Scan mode must be 'nr5g', 'lte', or 'all'"),
    }
}

pub async fn post_cell_scan(State(ctx): State<HttpCtx>, body: axum::body::Bytes) -> Response {
    let parsed_mode = if body.iter().all(|b| b.is_ascii_whitespace()) {
        None
    } else {
        match serde_json::from_slice::<CellScanReq>(&body) {
            Ok(req) => req.mode,
            Err(_) => return err_resp(StatusCode::BAD_REQUEST, "Invalid scan request JSON"),
        }
    };
    let (mode_label, qscan_cmd) = match qscan_command_for_mode(parsed_mode.as_deref()) {
        Ok(pair) => pair,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, msg),
    };

    let mut guard = ctx.app.qscan_running.lock().await;
    if guard.is_some() {
        return Json(serde_json::json!({ "status": "running", "message": "Cell scan already running" })).into_response();
    }
    *guard = Some(serde_json::json!({ "startedAt": now_secs(), "mode": mode_label }));
    ctx.app
        .qscan_started_ms
        .store(crate::state::mono_ms(), std::sync::atomic::Ordering::Release);
    drop(guard);

    let app = ctx.app.clone();
    tokio::spawn(async move {
        let res = app
            .smd
            .exec(qscan_cmd, Priority::Interactive, Duration::from_secs(180))
            .await;
        match res {
            Ok(r) if r.ok => {
                let entries = parse_qscan_entries(&r.body);
                *app.qscan_last.write().await = Some(serde_json::json!({
                    "status": "completed",
                    "mode": mode_label,
                    "timestamp": format_now_hms(),
                    "entries": entries,
                    "raw": r.body,
                }));
            }
            Ok(r) => {
                let err = if r.body.trim().is_empty() {
                    "Cell scan failed".to_string()
                } else {
                    r.body
                };
                *app.qscan_last.write().await = Some(serde_json::json!({
                    "status": "error",
                    "mode": mode_label,
                    "error": err,
                    "timestamp": format_now_hms(),
                }));
            }
            Err(e) => {
                *app.qscan_last.write().await = Some(serde_json::json!({
                    "status": "error",
                    "mode": mode_label,
                    "error": e,
                    "timestamp": format_now_hms(),
                }));
            }
        }
        *app.qscan_running.lock().await = None;
        app.qscan_started_ms
            .store(0, std::sync::atomic::Ordering::Release);
    });

    Json(serde_json::json!({ "status": "started", "mode": mode_label })).into_response()
}

pub async fn delete_cell_scan(State(ctx): State<HttpCtx>) -> Response {
    *ctx.app.qscan_last.write().await = None;
    Json(serde_json::json!({ "status": "cleared" })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlignReq {
    active: bool,
    #[serde(default)]
    reset_peaks: bool,
    #[serde(default)]
    reset_chain: Option<u8>,
    #[serde(default)]
    keep_awake: Option<bool>,
    #[serde(default)]
    mark_azimuth_deg: Option<f64>,
    #[serde(default)]
    mark_score: Option<u8>,
    /// Remove one azimuth mark by its id, or all of them. `resetPeaks` leaves the marks alone.
    #[serde(default)]
    delete_mark: Option<String>,
    #[serde(default)]
    clear_marks: bool,
}

pub async fn get_antenna_align(State(ctx): State<HttpCtx>) -> Response {
    let a = ctx.app.antenna_align.read().await.clone();
    Json(serde_json::json!({ "status": "ok", "align": a })).into_response()
}

pub async fn post_antenna_align(State(ctx): State<HttpCtx>, Json(body): Json<AlignReq>) -> Response {
    let snap = {
        let mut a = ctx.app.antenna_align.write().await;
        // Someone who leaves does not switch it off for the others still aiming.
        let others = !body.active && ctx.app.aim_viewers.load(std::sync::atomic::Ordering::Acquire) > 0;
        a.active = body.active || (others && a.active);
        if others {
            // keep-awake stays as the remaining viewer set it
        } else if body.active {
            a.expires_at = now_secs() + 300;
            if let Some(ka) = body.keep_awake {
                a.keep_awake = ka;
            }
        } else {
            a.keep_awake = false;
        }
        if body.reset_peaks {
            a.peak_rsrp = vec![None, None, None, None];
            a.peak_sinr = vec![None, None, None, None];
            a.peak_mean_rsrp = None;
            a.peak_mean_sinr = None;
            a.samples = 0;
        } else if let Some(ch) = body.reset_chain
            && (ch as usize) < 4
        {
            let idx = ch as usize;
            if idx < a.peak_rsrp.len() {
                a.peak_rsrp[idx] = a.rsrp.get(idx).copied().flatten();
            }
            if idx < a.peak_sinr.len() {
                a.peak_sinr[idx] = a.sinr.get(idx).copied().flatten();
            }
        }
        if body.clear_marks {
            a.marks.clear();
        } else if let Some(id) = &body.delete_mark {
            a.marks.retain(|m| m.id != *id);
        }
        if let Some(deg_raw) = body.mark_azimuth_deg
            && deg_raw.is_finite()
        {
            let deg = ((deg_raw.round() as i32) % 360 + 360) % 360;
            let rsrp_vals: Vec<f64> = a.rsrp.iter().flatten().copied().collect();
            let sinr_vals: Vec<f64> = a.sinr.iter().flatten().copied().collect();
            let mean_rsrp = (!rsrp_vals.is_empty())
                .then(|| (rsrp_vals.iter().sum::<f64>() / rsrp_vals.len() as f64 * 10.0).round() / 10.0);
            let mean_sinr = (!sinr_vals.is_empty())
                .then(|| (sinr_vals.iter().sum::<f64>() / sinr_vals.len() as f64 * 10.0).round() / 10.0);
            let ts = now_secs();
            static MARK_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let id = format!("{ts}-{}", MARK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            a.marks.push(crate::state::AzimuthMark {
                id,
                deg,
                score: body.mark_score.unwrap_or(0).min(100),
                rsrp: mean_rsrp,
                sinr: mean_sinr,
                ts,
            });
            if a.marks.len() > 24 {
                let excess = a.marks.len() - 24;
                a.marks.drain(0..excess);
            }
        }
        a.clone()
    };
    ctx.app.align_notify.notify_one();
    ctx.app.broadcast_with(|| serde_json::json!({
        "channel": "antenna_align",
        "align": snap,
    }));
    Json(serde_json::json!({ "status": "ok", "align": snap })).into_response()
}

#[cfg(test)]
mod qmi_radio_tests {
    use super::*;
    use crate::{
        hal::ModemVendor,
        qmi::{
            QmiError,
            codec::{find_tlv, make_result_ok_tlv, parse_tlvs, read_u8, read_u16_le},
            nas::{MODE_PREF_LTE, MODE_PREF_NR5G, NAS_SET_SYSTEM_SELECTION_PREFERENCE},
            test_support::MockQmiClient,
        },
    };

    #[test]
    fn band_lock_transport_dispatch_policy() {
        // Non-Quectel modems with QRTR NAS use vendor-neutral QMI 0x0033.
        assert_eq!(
            select_band_lock_transport(ModemVendor::Fibocom, true, true),
            BandLockTransport::QmiNas
        );
        assert_eq!(
            select_band_lock_transport(ModemVendor::Generic, true, true),
            BandLockTransport::QmiNas
        );
        // Quectel with AT available keeps AT+QNWPREFCFG; without AT uses QMI 0x0033.
        assert_eq!(
            select_band_lock_transport(ModemVendor::Quectel, true, true),
            BandLockTransport::QuectelAt
        );
        assert_eq!(
            select_band_lock_transport(ModemVendor::Quectel, true, false),
            BandLockTransport::QmiNas
        );
        // Without QRTR NAS, falls back to AT.
        assert_eq!(
            select_band_lock_transport(ModemVendor::Fibocom, false, true),
            BandLockTransport::QuectelAt
        );
    }

    #[tokio::test]
    async fn apply_band_lock_qmi_dispatches_0x0033_and_converts_pref() {
        let target = RadioConfig {
            lte: vec!["2".into(), "66".into(), "71".into()],
            nsa: vec!["41".into(), "71".into()],
            sa: vec!["25".into(), "41".into(), "71".into()],
            mode: "LTE:NR5G".into(),
            disable: 0,
        };
        let mock = MockQmiClient::new(|msg_id, req| {
            if msg_id != NAS_SET_SYSTEM_SELECTION_PREFERENCE {
                return Err(QmiError::Malformed(format!("unexpected {msg_id:#x}")));
            }
            let parsed = parse_tlvs(req)?;
            assert_eq!(read_u16_le(&parsed, 0x11), Some(MODE_PREF_LTE | MODE_PREF_NR5G));
            assert_eq!(read_u8(&parsed, 0x17), Some(1));
            assert!(find_tlv(&parsed, 0x29).is_some());
            assert!(find_tlv(&parsed, 0x2E).is_some());
            assert!(find_tlv(&parsed, 0x2F).is_some());
            parse_tlvs(&make_result_ok_tlv())
        });

        let applied = apply_band_lock_qmi(&mock, &target, true).await.unwrap();
        assert_eq!(applied, vec!["lte_band", "nsa_nr5g_band", "nr5g_band", "mode_pref"]);

        let pref = crate::qmi::nas::SystemSelectionPreference {
            mode_pref: Some(MODE_PREF_LTE | MODE_PREF_NR5G),
            lte_band_pref: None,
            ext_lte_band_pref: vec![2, 66, 71],
            nr5g_band_pref: vec![25, 41, 71],
            nr5g_nsa_band_pref: vec![41, 71],
            ue_usage_setting: None,
            change_duration: 1,
        };
        let cfg = radio_config_from_qmi_pref(&pref);
        assert_eq!(cfg, target);
    }
}

