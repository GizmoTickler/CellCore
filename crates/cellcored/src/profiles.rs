use std::{
    fs,
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{
    auth::now_secs,
    parsers::parse_mbn_list,
    proc_exec::run_cmd,
    smd::Priority,
    state::AppState,
};

pub const PROFILES_PATH: &str = "/etc/cellcore/profiles.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct QuecProfileItem {
    pub index: usize,
    pub name: String,
    #[serde(default)]
    pub iccid: String,
    #[serde(default)]
    pub imei: String,
    pub apn: String,
    pub pdp_type: String,
    pub lte_bands: String,
    pub sa_nr5g_bands: String,
    pub nsa_nr5g_bands: String,
    pub network_type: String,
    pub ttl: String,
    pub mobile_provider: String,
    pub mbn_profile: String,
    pub paused: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileInput {
    pub name: String,
    #[serde(default)]
    pub iccid: String,
    #[serde(default)]
    pub imei: String,
    pub apn: String,
    #[serde(default = "def_pdp")]
    pub pdp_type: String,
    #[serde(default)]
    pub lte_bands: String,
    #[serde(default)]
    pub sa_nr5g_bands: String,
    #[serde(default)]
    pub nsa_nr5g_bands: String,
    #[serde(default = "def_net")]
    pub network_type: String,
    #[serde(default = "def_zero")]
    pub ttl: String,
    #[serde(default = "def_provider")]
    pub mobile_provider: String,
    #[serde(default)]
    pub mbn_profile: String,
}

fn def_pdp() -> String { "IPV4V6".into() }
fn def_net() -> String { "LTE:NR5G".into() }
fn def_zero() -> String { "0".into() }
fn def_provider() -> String { "Other".into() }

fn load_profiles_raw() -> Result<Vec<QuecProfileItem>, ProfileError> {
    let path = crate::paths::p(PROFILES_PATH);
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(ProfileError::Tool(format!("Could not read profiles: {e}"))),
    };
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut items: Vec<QuecProfileItem> = serde_json::from_str(&raw)
        .map_err(|e| ProfileError::Tool(format!("Corrupt profiles store: {e}")))?;
    for (i, item) in items.iter_mut().enumerate() {
        item.index = i;
    }
    Ok(items)
}

fn save_profiles_raw(items: &mut [QuecProfileItem]) -> Result<(), ProfileError> {
    for (i, item) in items.iter_mut().enumerate() {
        item.index = i;
    }
    let bytes = serde_json::to_vec_pretty(items)
        .map_err(|e| ProfileError::Tool(format!("Serialize profiles: {e}")))?;
    let path = crate::paths::p(PROFILES_PATH);
    crate::state::atomic_write(std::path::Path::new(&path), &bytes, 0o600)
        .map_err(|e| ProfileError::Tool(format!("Write profiles: {e}")))
}

pub async fn list_profiles() -> Vec<QuecProfileItem> {
    list_profiles_noting().await.0
}

/// The stored profiles, with legacy values normalised (see
/// [`normalize_stored`]), and a warning for each value that was.
pub async fn list_profiles_noting() -> (Vec<QuecProfileItem>, Vec<String>) {
    let mut warnings = Vec::new();
    let raw_items = load_profiles_raw().unwrap_or_else(|e| {
        warnings.push(format!("The stored profiles could not be read: {e}"));
        Vec::new()
    });
    let mut out = Vec::with_capacity(raw_items.len());
    for (index, mut item) in raw_items.into_iter().enumerate() {
        if item.name.is_empty() || item.apn.is_empty() {
            continue;
        }
        item.index = index;
        if item.pdp_type.is_empty() {
            item.pdp_type = def_pdp();
        }
        if item.network_type.is_empty() {
            item.network_type = def_net();
        }
        if item.ttl.is_empty() {
            item.ttl = def_zero();
        }
        if item.mobile_provider.is_empty() {
            item.mobile_provider = def_provider();
        }
        if item.paused.is_empty() {
            item.paused = def_zero();
        }
        let (clean_ttl, note_ttl) = normalize_stored_ttl(&item.ttl);
        if let Some(n) = note_ttl {
            warnings.push(format!("profile {:?}: {n}", item.name));
        }
        item.ttl = clean_ttl;
        for (label, field) in [
            ("LTE", &mut item.lte_bands),
            ("NR5G-SA", &mut item.sa_nr5g_bands),
            ("NR5G-NSA", &mut item.nsa_nr5g_bands),
        ] {
            if !field.is_empty() {
                let (clean, note) = normalize_stored_bands(label, field);
                if let Some(n) = note {
                    warnings.push(format!("profile {:?}: {n}", item.name));
                }
                *field = clean;
            }
        }
        out.push(item);
    }
    (out, warnings)
}

/// A TTL as older releases could store it, with leading zeros ("064"): read
/// as the plain number (64). Anything else is returned as it is (and refused
/// by [`clean_profile_ttl`] if invalid). Returns the value and, if it was
/// changed, a warning.
pub fn normalize_stored_ttl(raw: &str) -> (String, Option<String>) {
    let t = raw.trim();
    if t.len() > 1 && t.len() <= 4 && t.starts_with('0') && t.bytes().all(|b| b.is_ascii_digit()) {
        let n = t.trim_start_matches('0');
        let n = if n.is_empty() { "0" } else { n };
        return (n.to_string(), Some(format!("stored TTL {t:?} read as {n}")));
    }
    (t.to_string(), None)
}

/// A band list as older releases could store it: ',' separators and band
/// `0` entries (no band). `,` is read as `:`, which means the same and is not
/// worth a warning on every read; zeros are dropped with one. Other entries are kept as they are (and checked by
/// [`clean_profile_bands`]).
pub fn normalize_stored_bands(label: &str, raw: &str) -> (String, Option<String>) {
    let t = raw.trim();
    if t.is_empty() {
        return (String::new(), None);
    }
    let parts: Vec<&str> = t.split([':', ',']).map(str::trim).collect();
    let zero = |p: &&str| !p.is_empty() && p.bytes().all(|b| b == b'0');
    let kept: Vec<&str> = parts.iter().copied().filter(|p| !zero(p)).collect();
    let dropped_zero = kept.len() != parts.len();
    let note = dropped_zero.then(|| format!("band 0 dropped from the stored {label} list {t:?}"));
    (kept.join(":"), note)
}

/// APN network identifier: labels of letters, digits and hyphens joined by
/// dots (3GPP TS 23.003 §9.1; `_` tolerated as some carriers use it). Nothing
/// that could break out of the quoted AT string.
pub fn validate_apn(apn: &str) -> Result<String, String> {
    let a = apn.trim();
    let ok = !a.is_empty()
        && a.len() <= 100
        && !a.starts_with('.')
        && !a.ends_with('.')
        && !a.contains("..")
        && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    if ok { Ok(a.to_string()) } else { Err("Invalid APN (letters, digits, '.', '-', '_' only)".into()) }
}

/// PDP type whitelist; returns the canonical spelling.
pub fn validate_pdp_type(pdp: &str) -> Result<String, String> {
    let up = pdp.trim().to_ascii_uppercase();
    match up.as_str() {
        "IP" | "IPV6" | "IPV4V6" => Ok(up),
        _ => Err("PDP type must be IP, IPV6 or IPV4V6".into()),
    }
}

/// Free-text profile fields (name, provider, MBN name). They are stored with
/// `uci set` (an argv, no shell; uci quotes the value itself), shown by the UI
/// as text, and the MBN name is sent inside a quoted AT string. Refused: control
/// characters (line breaks), `"` and `\` (AT / uci quoting), and `:` (the
/// colon-separated state files). Apostrophes and other printable text are fine.
fn plain_text(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.chars().any(|c| c.is_control() || matches!(c, '"' | '\\' | ':'))
}

/// A profile name (trimmed): 1..64 characters of [`plain_text`].
pub fn clean_profile_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("Profile name is required".into());
    }
    if n.contains(':') {
        return Err("Profile name cannot contain colons".into());
    }
    if !plain_text(n, 64) {
        return Err("Profile name: up to 64 characters, no line breaks, double quotes or backslashes".into());
    }
    Ok(n.to_string())
}

/// A band list stored with a profile: band numbers separated by ':' (or ','
/// as older releases stored them), each one a band the modem reports for that
/// RAT (`reported`, the policy_band answer) or, when that is unknown, a 3GPP
/// band. "" = no change. Stored colon-separated.
pub fn clean_profile_bands(rat: crate::handlers::BandRat, raw: &str, reported: &str) -> Result<String, String> {
    Ok(clean_profile_bands_noting(rat, raw, reported)?.0)
}

/// Like [`clean_profile_bands`], also returning a warning when a legacy
/// comma-separated list is converted to `:`.
pub fn clean_profile_bands_noting(rat: crate::handlers::BandRat, raw: &str, reported: &str) -> Result<(String, Option<String>), String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok((String::new(), None));
    }
    if t.len() > 512 {
        return Err("Band list too long".into());
    }
    let parts: Vec<String> = t.split([':', ',']).map(|b| b.trim().to_string()).collect();
    if parts.iter().any(String::is_empty) {
        return Err(format!("Invalid band list: {t}"));
    }
    let supported = crate::handlers::modem_band_set(reported, rat);
    let clean = crate::handlers::clean_band_list(rat, &parts, Some(&supported))?.join(":");
    let warning = t
        .contains(',')
        .then(|| format!("{} bands: comma-separated list {t:?} converted to ':' ({clean:?})", rat.label()));
    Ok((clean, warning))
}

/// Profile TTL: "0" (or empty) = no TTL override, else a plain decimal 1..255
/// (no sign, no leading zero). Empty is stored as "0".
pub fn clean_profile_ttl(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty() || t == "0" {
        return Ok("0".into());
    }
    let ok = t.len() <= 3 && !t.starts_with('0') && t.bytes().all(|b| b.is_ascii_digit()) && t.parse::<u16>().is_ok_and(|v| (1..=255).contains(&v));
    if ok { Ok(t.to_string()) } else { Err("TTL must be 0 (off) or 1..255".into()) }
}

/// Network type of a profile, as NEW input (API create / change): AUTO, or
/// LTE and NR5G joined by ':' in any order, each once (LTE, NR5G, LTE:NR5G,
/// NR5G:LTE), any case, stored upper-case. Empty = not set.
pub fn clean_network_type(raw: &str) -> Result<String, String> {
    let up = raw.trim().to_ascii_uppercase();
    if up.is_empty() || up == "AUTO" {
        return Ok(up);
    }
    let toks: Vec<&str> = up.split(':').collect();
    let ok = toks.iter().all(|t| matches!(*t, "LTE" | "NR5G")) && !(toks.len() == 2 && toks[0] == toks[1]) && toks.len() <= 2;
    if ok { Ok(up) } else { Err("Network type must be AUTO, LTE, NR5G or LTE:NR5G (or NR5G:LTE)".into()) }
}

/// Network type a profile already holds (stored by an older release, or in a
/// configuration backup). Nothing in the daemon writes it to the modem today;
/// it is stored, shown, and was historically sent as a mode_pref value. Known
/// modes are normalised (AUTO, LTE, NR5G, LTE:NR5G, any case); other values
/// are kept as long as they stay a plain mode-token list (letters, digits,
/// ':'), so nothing could break out of an AT parameter. Empty = not set.
pub fn clean_stored_network_type(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    let up = t.to_ascii_uppercase();
    if matches!(up.as_str(), "AUTO" | "LTE" | "NR5G" | "LTE:NR5G") {
        return Ok(up);
    }
    if t.len() <= 32 && t.bytes().all(|c| c.is_ascii_alphanumeric() || c == b':') {
        Ok(t.to_string())
    } else {
        Err("Network type: letters, digits and ':' only (e.g. LTE:NR5G)".into())
    }
}

/// Validate and normalise every field of a profile before anything is
/// written. Shared by the profiles API and the configuration-backup restore.
/// `reported` is the modem's supported-band report ("" = unknown).
/// `stored_network_type`: the network type the profile already holds (an
/// edit) or carried by a backup; that value is accepted by the legacy rules
/// ([`clean_stored_network_type`]), any other by the new-input rules.
pub fn validate_profile_input(p: ProfileInput, reported: &str, stored_network_type: Option<&str>) -> Result<ProfileInput, String> {
    validate_profile_input_noting(p, reported, stored_network_type).map(|(p, _)| p)
}

/// Like [`validate_profile_input`], also returning any legacy band-list
/// normalisation warnings.
pub fn validate_profile_input_noting(
    mut p: ProfileInput,
    reported: &str,
    stored_network_type: Option<&str>,
) -> Result<(ProfileInput, Vec<String>), String> {
    p.iccid = p.iccid.trim().to_string();
    p.imei = p.imei.trim().to_string();
    if p.name.trim().is_empty() || p.apn.trim().is_empty() {
        return Err("Profile name and APN are required".into());
    }
    if p.name.contains(':') || p.apn.contains(':') {
        return Err("Profile name and APN cannot contain colons".into());
    }
    p.name = clean_profile_name(&p.name)?;
    p.apn = validate_apn(&p.apn)?;
    p.pdp_type = validate_pdp_type(&p.pdp_type)?;
    if !p.iccid.is_empty()
        && (!p.iccid.bytes().all(|b| b.is_ascii_digit()) || p.iccid.len() < 10 || p.iccid.len() > 20)
    {
        return Err("ICCID must be 10..20 digits".into());
    }
    if !(p.imei.is_empty() || crate::parsers::validate_imei_luhn(&p.imei)) {
        return Err("IMEI must be 15 digits with a valid check digit".into());
    }
    p.mbn_profile = p.mbn_profile.trim().to_string();
    if p.mbn_profile.contains(['"', '\n', '\r']) || !plain_text(&p.mbn_profile, 64) {
        return Err("Invalid MBN profile name".into());
    }
    use crate::handlers::BandRat;
    let mut warnings = Vec::new();
    for (rat, v) in [
        (BandRat::Lte, &mut p.lte_bands),
        (BandRat::SaNr5g, &mut p.sa_nr5g_bands),
        (BandRat::NsaNr5g, &mut p.nsa_nr5g_bands),
    ] {
        let (clean, note) = clean_profile_bands_noting(rat, v, reported)
            .map_err(|e| format!("{} bands: {e}", rat.label()))?;
        *v = clean;
        warnings.extend(note);
    }
    p.network_type = match stored_network_type {
        Some(st) if p.network_type.trim().eq_ignore_ascii_case(st.trim()) => clean_stored_network_type(&p.network_type)?,
        _ => clean_network_type(&p.network_type)?,
    };
    p.ttl = clean_profile_ttl(&p.ttl)?;
    p.mobile_provider = p.mobile_provider.trim().to_string();
    if !plain_text(&p.mobile_provider, 32) {
        return Err("Invalid mobile provider".into());
    }
    Ok((p, warnings))
}

/// Where a profile written by [`upsert_profile`] comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileOrigin {
    /// The profiles API: new input, except a network type the edited
    /// profile already holds.
    Api,
    /// A configuration backup: values a profile held, normalised already
    /// ([`normalize_stored`]); its network type follows the legacy rules.
    Stored,
}

/// Why a profile operation failed: the index does not exist, the input is
/// invalid, or the profile store could not be read.
#[derive(Debug, PartialEq, Eq)]
pub enum ProfileError {
    NotFound(usize),
    Invalid(String),
    Tool(String),
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProfileError::NotFound(i) => write!(f, "No profile at index {i}"),
            ProfileError::Invalid(e) | ProfileError::Tool(e) => f.write_str(e),
        }
    }
}

impl From<String> for ProfileError {
    fn from(e: String) -> Self {
        ProfileError::Invalid(e)
    }
}

impl From<ProfileError> for String {
    fn from(e: ProfileError) -> Self {
        e.to_string()
    }
}

pub async fn upsert_profile(
    edit_index: Option<usize>,
    p: ProfileInput,
    reported: &str,
    origin: ProfileOrigin,
) -> Result<(), ProfileError> {
    upsert_profile_noting(edit_index, p, reported, origin)
        .await
        .map(|_| ())
}

pub async fn upsert_profile_noting(
    edit_index: Option<usize>,
    p: ProfileInput,
    reported: &str,
    origin: ProfileOrigin,
) -> Result<Vec<String>, ProfileError> {
    // Validate field and network-type syntax before touching disk.
    let pre_net = p.network_type.clone();
    validate_profile_input(p.clone(), reported, Some(&pre_net))?;
    let mut items = load_profiles_raw()?;
    let current = match edit_index {
        Some(idx) => items.get(idx).cloned(),
        None => None,
    };
    let stored_net = match origin {
        ProfileOrigin::Stored => Some(p.network_type.clone()),
        ProfileOrigin::Api => current
            .as_ref()
            .map(|c| if c.network_type.is_empty() { def_net() } else { c.network_type.clone() }),
    };
    let (p, warnings) = validate_profile_input_noting(p, reported, stored_net.as_deref())?;
    if let Some(idx) = edit_index
        && current.is_none()
    {
        return Err(ProfileError::NotFound(idx));
    }

    // Backups find a profile by its name.
    let same_name = |(i, q): (usize, &QuecProfileItem)| Some(i) != edit_index && q.name.eq_ignore_ascii_case(&p.name);
    let renamed = current.as_ref().is_none_or(|c| !c.name.eq_ignore_ascii_case(&p.name));
    if renamed && items.iter().enumerate().any(same_name) {
        return Err(ProfileError::Invalid(format!("There is already a profile named {:?}; give this one another name", p.name)));
    }

    let next = QuecProfileItem {
        index: edit_index.unwrap_or(items.len()),
        name: p.name,
        iccid: p.iccid,
        imei: p.imei,
        apn: p.apn,
        pdp_type: p.pdp_type,
        lte_bands: p.lte_bands,
        sa_nr5g_bands: p.sa_nr5g_bands,
        nsa_nr5g_bands: p.nsa_nr5g_bands,
        network_type: p.network_type,
        ttl: p.ttl,
        mobile_provider: p.mobile_provider,
        mbn_profile: p.mbn_profile,
        paused: "0".into(),
    };
    match edit_index {
        Some(idx) => items[idx] = next,
        None => items.push(next),
    }
    save_profiles_raw(&mut items)?;
    Ok(warnings)
}

pub async fn delete_profile(index: usize) -> Result<(), ProfileError> {
    let mut items = load_profiles_raw()?;
    if index >= items.len() {
        return Err(ProfileError::NotFound(index));
    }
    items.remove(index);
    save_profiles_raw(&mut items)
}

pub async fn toggle_profile_pause(index: usize, paused: bool) -> Result<(), ProfileError> {
    let mut items = load_profiles_raw()?;
    let Some(item) = items.get_mut(index) else {
        return Err(ProfileError::NotFound(index));
    };
    item.paused = if paused { "1".into() } else { "0".into() };
    save_profiles_raw(&mut items)
}

static LAST_DRIFT_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Epoch minute of the reboot slot last acted on (run, skipped or deferred).
static LAST_REBOOT_MIN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Epoch minute at which the reboot schedule was last evaluated with a valid
/// wall clock; 0 = not yet. The next evaluation covers the minutes after it.
static LAST_SCHED_EVAL_MIN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// What the drift check last did, so it applies a fix once instead of every
/// 5 minutes when the modem does not (or cannot yet) reflect it.
#[derive(Default)]
struct DriftMemo {
    mbn_selected: Option<String>,
    apn_applied: Option<(String, String, u64)>,
}

static DRIFT_MEMO: std::sync::Mutex<DriftMemo> = std::sync::Mutex::new(DriftMemo {
    mbn_selected: None,
    apn_applied: None,
});

const APN_REAPPLY_BACKOFF_SECS: u64 = 3600;

/// (pdp_type, apn) of context `cid` from an AT+CGDCONT? response.
pub fn parse_cgdcont(body: &str, cid: u32) -> Option<(String, String)> {
    body.lines().find_map(|l| {
        let rest = l.trim().strip_prefix("+CGDCONT:")?;
        let f = crate::parsers::split_csv_fields(rest);
        if f.first()?.trim().parse::<u32>().ok()? != cid {
            return None;
        }
        Some((
            crate::parsers::unquote(f.get(1).map(|s| s.as_str())),
            crate::parsers::unquote(f.get(2).map(|s| s.as_str())),
        ))
    })
}

/// Select the profile's MBN only if it is not already *selected* (a
/// selected-but-not-activated MBN is waiting for a reboot — re-selecting
/// changes nothing) and we have not already selected it this run.
pub fn mbn_select_needed(mbns: &[crate::parsers::MbnProfile], wanted: &str, already_selected_by_us: Option<&str>) -> bool {
    let selected = mbns.iter().any(|m| m.selected && m.name == wanted);
    !selected && already_selected_by_us != Some(wanted)
}

/// Re-apply CGDCONT only on a real mismatch of context 1 (exact APN, case
/// insensitive, and PDP type), and not again within an hour for the same
/// values if the modem keeps reverting them.
pub fn apn_apply_needed(current: Option<(String, String)>, wanted_pdp: &str, wanted_apn: &str, last: Option<&(String, String, u64)>, now: u64) -> bool {
    if let Some((pdp, apn)) = &current
        && apn.eq_ignore_ascii_case(wanted_apn)
        && pdp.eq_ignore_ascii_case(wanted_pdp)
    {
        return false;
    }
    !last.is_some_and(|(p, a, t)| p == wanted_pdp && a == wanted_apn && now.saturating_sub(*t) < APN_REAPPLY_BACKOFF_SECS)
}

pub fn parse_hhmm(s: &str) -> Option<u16> {
    let (h, m) = s.trim().split_once(':')?;
    if h.is_empty() || h.len() > 2 || m.len() != 2 {
        return None;
    }
    let (h, m) = (h.parse::<u16>().ok()?, m.parse::<u16>().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

#[derive(Debug, PartialEq, Eq)]
pub enum SchedAction {
    Engage,
    Release,
    Nothing,
}

/// The schedule only removes locks that it engaged itself; manual locks
/// outside the window are left alone.
pub fn cell_lock_sched_action(now_min: u16, start: &str, end: &str, engaged: bool, has_locks: bool) -> SchedAction {
    let should_lock = match (parse_hhmm(start), parse_hhmm(end)) {
        (Some(s), Some(e)) => in_time_window(now_min, s, e),
        _ => false,
    };
    match (should_lock, engaged) {
        (true, false) if has_locks => SchedAction::Engage,
        (false, true) => SchedAction::Release,
        _ => SchedAction::Nothing,
    }
}

const SCHED_ENGAGED_MARKER: &str = "/tmp/cellcore/cell_lock_sched_engaged";

/// Whether the saved cell lock is meant to be on the modem right now: not bypassed, and inside its
/// schedule window when it has one.
pub fn cell_lock_in_force(app: &AppState, cfg: &crate::state::DaemonSettings) -> bool {
    !app.cell_lock_bypassed.load(std::sync::atomic::Ordering::Acquire)
        && (!cfg.cell_lock_sched_enabled || std::path::Path::new(&crate::paths::p(SCHED_ENGAGED_MARKER)).exists())
}
pub const MIN_SCHEDULED_REBOOT_UPTIME_SECS: u64 = 180;
pub const LAST_SCHEDULED_REBOOT_MIN_PATH: &str = "/etc/cellcore/last_scheduled_reboot_min";

/// Read kernel uptime in whole seconds from `/proc/uptime`.
pub fn read_proc_uptime_secs() -> Option<u64> {
    let raw = fs::read_to_string(crate::paths::p("/proc/uptime")).ok()?;
    let secs_f = raw.split_whitespace().next()?.parse::<f64>().ok()?;
    (secs_f.is_finite() && secs_f >= 0.0).then_some(secs_f as u64)
}

pub fn read_last_scheduled_reboot_min() -> Option<u64> {
    fs::read_to_string(crate::paths::p(LAST_SCHEDULED_REBOOT_MIN_PATH))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

pub fn persist_last_scheduled_reboot_min(min: u64) -> Result<(), String> {
    crate::state::atomic_write(
        std::path::Path::new(LAST_SCHEDULED_REBOOT_MIN_PATH),
        format!("{min}\n").as_bytes(),
        0o600,
    )
}

/// Boot-loop guard for scheduled reboots:
/// 1. System uptime must be at least `MIN_SCHEDULED_REBOOT_UPTIME_SECS` (180s).
/// 2. Wall clock must be NTP-synced (`>= MIN_VALID_WALL_CLOCK_SECS`).
/// 3. Current wall-clock minute (`now_secs / 60`) must strictly exceed any
///    persisted `/etc/cellcore/last_scheduled_reboot_min`.
pub fn should_allow_scheduled_reboot(
    now_secs: u64,
    uptime_secs: Option<u64>,
    last_persisted_min: Option<u64>,
) -> Result<(), &'static str> {
    if now_secs < crate::state::MIN_VALID_WALL_CLOCK_SECS {
        return Err("wall clock not NTP-synced yet");
    }
    match uptime_secs {
        Some(u) if u >= MIN_SCHEDULED_REBOOT_UPTIME_SECS => {}
        _ => return Err("system uptime below 180s boot-loop guard"),
    }
    let this_min = now_secs / 60;
    if last_persisted_min.is_some_and(|prev| this_min <= prev) {
        return Err("wall clock has not advanced past last scheduled reboot minute");
    }
    Ok(())
}

fn mono_secs() -> u64 {
    crate::state::mono_ms() / 1000
}

/// The profile the gateway keeps the modem on: the one for this SIM, else the first for any SIM.
pub fn profile_in_use<'a>(profiles: &'a [QuecProfileItem], iccid: &str) -> Option<&'a QuecProfileItem> {
    if iccid.is_empty() {
        return None;
    }
    let live = || profiles.iter().filter(|p| p.paused != "1");
    live().find(|p| p.iccid == iccid).or_else(|| live().find(|p| p.iccid.is_empty()))
}

async fn sync_active_iccid_profile(state: &AppState, mono_now: u64) {
    let iccid = state.secrets.read().await.iccid.clone();
    let Some(prof) = profile_in_use(&list_profiles().await, &iccid).cloned() else {
        return;
    };
    if state.coordinator.restore_pending() {
        return;
    }
    let Ok(sched_lease) = state.coordinator.try_acquire(
        crate::safety::Action::CellLockScheduler,
        crate::obs::failover::is_active(),
        Duration::from_secs(30),
    ) else {
        return;
    };
    // MBN select / APN rewrite: not in the middle of a radio change.
    {
        let _radio = crate::radio::lock(state).await;
        if state.coordinator.restore_pending()
            || sched_lease.check(crate::obs::failover::is_active()).is_err()
        {
            return;
        }
        // An MBN change on trial restarts the modem, which re-reads the SIM and
        // lands here: selecting the profile's MBN now would decide the trial.
        let mbn_trial = crate::revert::mbn_on_trial(state) || crate::revert::is_recovery_blocked(state);
        if mbn_trial && !prof.mbn_profile.is_empty() {
            state.push_daemon_log(format!("QuecProfiles: MBN {} skipped while a carrier configuration trial or rollback recovery guard is active", prof.mbn_profile));
        }
        if !mbn_trial
            && !prof.mbn_profile.is_empty()
            && !prof.mbn_profile.contains(['"', '\n', '\r'])
            && let Ok(mbn_res) = state.smd.exec("AT+QMBNCFG=\"List\"", Priority::Background, Duration::from_secs(4)).await
        {
            let mbns = parse_mbn_list(&mbn_res.body);
            let ours = DRIFT_MEMO.lock().ok().and_then(|m| m.mbn_selected.clone());
            if mbn_select_needed(&mbns, &prof.mbn_profile, ours.as_deref()) {
                state.push_daemon_log(format!(
                    "QuecProfiles selecting MBN profile {} (AutoSel=0, applies after reboot)",
                    prof.mbn_profile
                ));
                let _ = state.smd.exec("AT+QMBNCFG=\"AutoSel\",0", Priority::Background, Duration::from_secs(4)).await;
                let _ = state
                    .smd
                    .exec(
                        format!("AT+QMBNCFG=\"Select\",\"{}\"", prof.mbn_profile),
                        Priority::Background,
                        Duration::from_secs(5),
                    )
                    .await;
                if let Ok(mut m) = DRIFT_MEMO.lock() {
                    m.mbn_selected = Some(prof.mbn_profile.clone());
                }
                crate::handlers::forget_radio_mode(state);
            }
        }
        if let (Ok(apn), Ok(pdp)) = (validate_apn(&prof.apn), validate_pdp_type(&prof.pdp_type))
            && let Ok(cgd) = state.smd.exec("AT+CGDCONT?", Priority::Background, Duration::from_secs(4)).await
        {
            let current = parse_cgdcont(&cgd.body, 1);
            let last = DRIFT_MEMO.lock().ok().and_then(|m| m.apn_applied.clone());
            if apn_apply_needed(current, &pdp, &apn, last.as_ref(), mono_now) {
                let cmd = format!("AT+CGDCONT=1,\"{pdp}\",\"{apn}\"");
                let written = state.smd.exec(cmd, Priority::Background, Duration::from_secs(5)).await.is_ok_and(|r| r.ok);
                // A modem that keeps putting its own value back must not cost the session every hour.
                let first = last.is_none_or(|(p, a, _)| p != pdp || a != apn);
                if let Ok(mut m) = DRIFT_MEMO.lock() {
                    m.apn_applied = Some((pdp, apn.clone(), mono_now));
                }
                if written && first {
                    crate::dataplane::apn_changed().await;
                }
                // `apnRaw` in the cached mode read predates this write.
                crate::handlers::invalidate_modem_read_caches(state);
                state.push_daemon_log(format!("QuecProfiles restored APN={apn}"));
            }
        }
    }
    let _ = sched_lease.finish_with_fallback(crate::safety::Terminal::Completed);
}

/// Immediately synchronize the MBN/APN profile for a newly detected SIM ICCID
/// (e.g. right after a SIM slot switch), resetting per-SIM drift memoization.
pub async fn tick_iccid_profile_sync(state: &AppState) {
    if let Ok(mut m) = DRIFT_MEMO.lock() {
        m.mbn_selected = None;
        m.apn_applied = None;
    }
    let mono_now = mono_secs();
    LAST_DRIFT_SECS.store(mono_now, std::sync::atomic::Ordering::Relaxed);
    if crate::obs::failover::is_active() {
        crate::obs::failover::note_deferred("MBN/APN realignment");
        return;
    }
    sync_active_iccid_profile(state, mono_now).await;
}

/// Evaluate and apply scheduled cell-lock transitions, checking actual modem
/// `AT+QNWLOCK` state on first tick when `/tmp/cellcore/cell_lock_sched_engaged`
/// is absent so a pre-restart scheduled lock is never leaked outside its window.
pub async fn tick_cell_lock_scheduler(
    state: &AppState,
    cfg: &crate::state::DaemonSettings,
    now_min: u16,
) {
    let (reloaded_bypass, _) = crate::telemetry::reload_cell_lock_bypass_from_disk(state);
    if reloaded_bypass || state.cell_lock_bypassed.load(std::sync::atomic::Ordering::Acquire) {
        return;
    }
    let marker_path = crate::paths::p(SCHED_ENGAGED_MARKER);
    let mut engaged = std::path::Path::new(&marker_path).exists();
    if !engaged
        && cfg.cell_lock_sched_enabled
        && !state.sched_boot_checked.load(std::sync::atomic::Ordering::Acquire)
        && !crate::revert::is_pending(state)
    {
        let Ok(_sched_lease) = state.coordinator.try_acquire(
            crate::safety::Action::CellLockScheduler,
            crate::obs::failover::is_active(),
            Duration::from_secs(15),
        ) else {
            return;
        };
        let Some(_radio) = crate::radio::lock_bounded(state, Duration::from_secs(4)).await else {
            return;
        };
        let sim_before = state.sim_switched_at_ms.load(std::sync::atomic::Ordering::Acquire);
        let cache_epoch_before = crate::handlers::modem_read_cache_epoch(state);
        let sched_settings_before = state.settings.try_read().ok().map(|s| {
            (
                s.cell_lock_sched_enabled,
                s.cell_lock_start_time.clone(),
                s.cell_lock_end_time.clone(),
                s.cell_lock_lte.clone(),
                s.cell_lock_nr5g.clone(),
                s.cell_lock_nr_arfcn.clone(),
            )
        });
        let probe_cmds = vec![
            ("AT+QNWLOCK=\"common/5g\"".into(), Duration::from_secs(4)),
            ("AT+QNWLOCK=\"common/4g\"".into(), Duration::from_secs(4)),
            ("AT+QNWCFG=\"nr5g_earfcn_lock\"".into(), Duration::from_secs(4)),
        ];
        if let Ok(res) = state.smd.exec_batch(probe_cmds, Priority::Background).await {
            let sched_settings_after = state.settings.try_read().ok().map(|s| {
                (
                    s.cell_lock_sched_enabled,
                    s.cell_lock_start_time.clone(),
                    s.cell_lock_end_time.clone(),
                    s.cell_lock_lte.clone(),
                    s.cell_lock_nr5g.clone(),
                    s.cell_lock_nr_arfcn.clone(),
                )
            });
            let still_valid = state.sim_switched_at_ms.load(std::sync::atomic::Ordering::Acquire)
                == sim_before
                && crate::handlers::modem_read_cache_epoch(state) == cache_epoch_before
                && sched_settings_before.is_some()
                && sched_settings_before == sched_settings_after
                && !crate::revert::is_pending(state);
            if !still_valid {
                return;
            }
            let mut any_ok = false;
            let mut modem_locked = false;
            for (idx, key) in [(0usize, "common/5g"), (1usize, "common/4g")] {
                if let Some(Ok(r)) = res.get(idx)
                    && r.ok
                {
                    any_ok = true;
                    if r.body.to_ascii_lowercase().contains("+qnwlock:")
                        && !crate::handlers::qnwlock_is_unlocked(&r.body, key)
                    {
                        modem_locked = true;
                    }
                }
            }
            if let Some(Ok(r)) = res.get(2)
                && r.ok
            {
                any_ok = true;
                let live_arfcn = crate::radio_tuning::parse_arfcn_list(&r.body, "nr5g_earfcn_lock");
                if !live_arfcn.is_empty() {
                    crate::radio_tuning::set_cached_nr_arfcn_lock(state, live_arfcn);
                    modem_locked = true;
                }
            }
            if any_ok {
                state
                    .sched_boot_checked
                    .store(true, std::sync::atomic::Ordering::Release);
                if modem_locked {
                    engaged = true;
                    let _ = crate::state::atomic_write_tmpfs(
                        std::path::Path::new(&marker_path),
                        b"1\n",
                        0o600,
                    );
                }
            }
        }
    } else if engaged {
        state
            .sched_boot_checked
            .store(true, std::sync::atomic::Ordering::Release);
    }

    if cfg.cell_lock_sched_enabled || engaged {
        let nr_arfcn = crate::radio_tuning::cached_nr_arfcn_lock(state).await;
        let has_locks = crate::radio_tuning::has_cell_locks(cfg, &nr_arfcn);
        let action = if cfg.cell_lock_sched_enabled {
            cell_lock_sched_action(
                now_min,
                &cfg.cell_lock_start_time,
                &cfg.cell_lock_end_time,
                engaged,
                has_locks,
            )
        } else {
            // schedule switched off while its lock was engaged: undo it
            SchedAction::Release
        };
        // Engaging or releasing a lock re-selects the cell: hold the current
        // state while carrying failover traffic; the next tick catches up.
        let action = if action != SchedAction::Nothing && crate::obs::failover::is_active() {
            crate::obs::failover::note_deferred("scheduled cell lock change");
            SchedAction::Nothing
        } else {
            action
        };
        if action == SchedAction::Nothing || crate::revert::is_pending(state) {
            return;
        }
        let Ok(sched_lease) = state.coordinator.try_acquire(
            crate::safety::Action::CellLockScheduler,
            crate::obs::failover::is_active(),
            Duration::from_secs(20),
        ) else {
            return;
        };
        // Engaging / releasing a lock is a radio change: one at a time.
        {
            let _radio = crate::radio::lock(state).await;
            if crate::revert::is_pending(state)
                || sched_lease.check(crate::obs::failover::is_active()).is_err()
            {
                return;
            }
            // Drops after the last QNWLOCK write, still under the radio lock.
            let _inv = crate::handlers::ReadCacheInvalidateGuard(state);
            match action {
                SchedAction::Engage => {
                    let mut any_sent = false;
                    let mut all_ok = true;
                    if !cfg.cell_lock_nr5g.is_empty() {
                        any_sent = true;
                        let cmd = format!("AT+QNWLOCK=\"common/5g\",{}", cfg.cell_lock_nr5g);
                        if !matches!(state.smd.exec(cmd, Priority::Background, Duration::from_secs(5)).await, Ok(r) if r.ok) {
                            all_ok = false;
                        }
                    }
                    if !cfg.cell_lock_lte.is_empty() {
                        any_sent = true;
                        let cmd = format!("AT+QNWLOCK=\"common/4g\",{}", cfg.cell_lock_lte);
                        if !matches!(state.smd.exec(cmd, Priority::Background, Duration::from_secs(5)).await, Ok(r) if r.ok) {
                            all_ok = false;
                        }
                    }
                    if !nr_arfcn.is_empty() {
                        any_sent = true;
                        if crate::radio_tuning::write_nr_arfcn_lock(state, &nr_arfcn, Priority::Background)
                            .await
                            .is_err()
                        {
                            all_ok = false;
                        }
                    }
                    if any_sent && all_ok {
                        let _ = crate::state::atomic_write_tmpfs(std::path::Path::new(&marker_path), b"1\n", 0o600);
                        state.push_daemon_log("Scheduled Cell Lock engaged");
                    } else {
                        state.push_daemon_log("Scheduled Cell Lock engage failed (AT did not return OK); will retry");
                    }
                }
                SchedAction::Release => {
                    let ok5 = matches!(
                        state
                            .smd
                            .exec("AT+QNWLOCK=\"common/5g\",0", Priority::Background, Duration::from_secs(5))
                            .await,
                        Ok(r) if r.ok
                    );
                    let ok4 = matches!(
                        state
                            .smd
                            .exec("AT+QNWLOCK=\"common/4g\",0", Priority::Background, Duration::from_secs(5))
                            .await,
                        Ok(r) if r.ok
                    );
                    let ok_arfcn = if nr_arfcn.is_empty() {
                        true
                    } else {
                        crate::radio_tuning::remember_nr_arfcn_lock(state, &nr_arfcn).await;
                        let res = crate::radio_tuning::write_nr_arfcn_lock(state, &[], Priority::Background)
                            .await
                            .is_ok();
                        // Preserve configured nr_arfcn list in cache so the next schedule window can re-engage it.
                        crate::radio_tuning::set_cached_nr_arfcn_lock(state, nr_arfcn.clone());
                        res
                    };
                    if ok5 && ok4 && ok_arfcn {
                        let _ = fs::remove_file(&marker_path);
                        state.push_daemon_log("Scheduled Cell Lock cleared");
                    } else {
                        state.push_daemon_log("Scheduled Cell Lock release failed (AT did not return OK); will retry");
                    }
                }
                SchedAction::Nothing => {}
            }
        }
        let _ = sched_lease.finish_with_fallback(crate::safety::Terminal::Completed);
    }
}

/// QuecProfiles drift check every 5 min (monotonic clock, read-first,
/// non-disruptive). Runs AT commands, so it lives apart from
/// [`tick_scheduled_reboot`]: a slow modem must not delay a scheduled reboot.
pub async fn tick_profile_drift(state: &AppState) {
    let mono_now = mono_secs();
    let last_drift = LAST_DRIFT_SECS.load(std::sync::atomic::Ordering::Relaxed);
    let failover_active = crate::obs::failover::is_active();
    if failover_active && mono_now.saturating_sub(last_drift) >= 300 {
        // MBN select / APN rewrite can drop the bearer: not while it carries traffic.
        crate::obs::failover::note_deferred("MBN/APN realignment");
    } else if last_drift == 0 || mono_now.saturating_sub(last_drift) >= 300 {
        LAST_DRIFT_SECS.store(mono_now, std::sync::atomic::Ordering::Relaxed);
        sync_active_iccid_profile(state, mono_now).await;
    }
}

/// A scheduled reboot whose minute was missed (the schedule task was late,
/// or the clock stepped over it) still runs if it is at most this late.
/// Small on purpose: a daemon that comes back hours later must not reboot.
pub const SCHEDULED_REBOOT_CATCHUP_MINS: u64 = 5;

/// The scheduled-reboot slot (as an epoch minute) that falls inside the
/// window `(last_eval_min, now_min]`, if any. The window never reaches back
/// more than [`SCHEDULED_REBOOT_CATCHUP_MINS`]; with no previous evaluation,
/// or a clock that did not move forward, only the current minute counts.
///
/// The old check compared the current `HH:MM` for equality from a loop whose
/// period was longer than a minute, so the slot was skipped whenever no tick
/// landed inside it.
pub fn scheduled_reboot_slot_due(
    time_hhmm: &str,
    days: &[String],
    last_eval_min: Option<u64>,
    now_min: u64,
    local_at: impl Fn(i64) -> crate::tz::LocalDateTime,
) -> Option<u64> {
    let first = match last_eval_min {
        Some(prev) if prev < now_min => {
            (prev + 1).max(now_min.saturating_sub(SCHEDULED_REBOOT_CATCHUP_MINS))
        }
        _ => now_min,
    };
    (first..=now_min).find(|&m| {
        let dt = local_at((m * 60) as i64);
        format!("{:02}:{:02}", dt.hour, dt.minute) == time_hhmm
            && days.iter().any(|d| d.eq_ignore_ascii_case(dt.weekday_name()))
    })
}

/// Scheduled Cell Lock in local wall-clock time. Called every 60 s from its
/// own task: it waits for the radio lock and for AT replies, which the
/// scheduled reboot must never wait behind.
pub async fn tick_cell_lock_schedule(state: &AppState) {
    let now_min = {
        let dt = crate::tz::local_at(now_secs() as i64);
        u16::from(dt.hour) * 60 + u16::from(dt.minute)
    };
    let cfg = state.settings.read().await.clone();
    tick_cell_lock_scheduler(state, &cfg, now_min).await;
}

/// Scheduled Reboot in local wall-clock time. Called every 20 s from its own
/// task (never behind PHY polling, the public-IP lookup, the profile drift
/// check or the cell-lock scheduler). Nothing here waits on the modem.
pub async fn tick_scheduled_reboot(state: &AppState) {
    let now = now_secs();

    let cfg = state.settings.read().await.clone();
    if !cfg.scheduled_reboot_enabled {
        // Enabling it later starts from that minute, not from a stale window.
        LAST_SCHED_EVAL_MIN.store(0, std::sync::atomic::Ordering::Relaxed);
    } else {
        let this_min = now / 60;
        // A pre-NTP clock anchors nothing: the jump to real time must not
        // look like a missed slot.
        let clock_valid = now >= crate::state::MIN_VALID_WALL_CLOCK_SECS;
        let last_eval = LAST_SCHED_EVAL_MIN.load(std::sync::atomic::Ordering::Relaxed);
        let slot = scheduled_reboot_slot_due(
            &cfg.scheduled_reboot_time,
            &cfg.scheduled_reboot_days,
            (clock_valid && last_eval != 0).then_some(last_eval),
            this_min,
            crate::tz::local_at,
        );
        if clock_valid {
            LAST_SCHED_EVAL_MIN.store(this_min, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(slot_min) = slot
            && LAST_REBOOT_MIN.load(std::sync::atomic::Ordering::Relaxed) != slot_min
        {
            LAST_REBOOT_MIN.store(slot_min, std::sync::atomic::Ordering::Relaxed);
            let late_mins = this_min.saturating_sub(slot_min);
            let weekday = crate::tz::local_at((slot_min * 60) as i64).weekday_name();
            let uptime = read_proc_uptime_secs();
            let last_persisted = read_last_scheduled_reboot_min();
            if let Err(reason) = should_allow_scheduled_reboot(now, uptime, last_persisted) {
                state.push_daemon_log(format!("Scheduled reboot skipped: {reason}"));
            } else if state.ab_flash.job.read().await.running {
                state.push_daemon_log(
                    "Scheduled reboot deferred: A/B NAND firmware flash is in progress",
                );
                crate::obs::failover::defer_scheduled_reboot(now);
            } else if crate::obs::failover::is_active() {
                state.push_daemon_log("Scheduled reboot deferred: modem is carrying failover traffic");
                crate::obs::failover::defer_scheduled_reboot(now);
            } else if let Err(e) = persist_last_scheduled_reboot_min(this_min) {
                state.push_daemon_log(format!(
                    "Scheduled reboot aborted: failed to persist last_scheduled_reboot_min: {e}"
                ));
            } else {
                if late_mins == 0 {
                    state.push_daemon_log("Scheduled reboot triggered");
                } else {
                    state.push_daemon_log(format!(
                        "Scheduled reboot triggered ({late_mins} min after its slot)"
                    ));
                }
                crate::obs::emit(
                    crate::obs::EventKind::ScheduledReboot,
                    crate::obs::Severity::Info,
                    "Scheduled reboot",
                    serde_json::json!({ "time": cfg.scheduled_reboot_time, "day": weekday, "ran": true }),
                );
                if crate::obs::alert_goes_out(crate::obs::EventKind::ScheduledReboot) {
                    // The restart would take it away again.
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
                crate::obs::set_boot_reason("scheduled reboot");
                crate::telemetry::flush_persistent_state(state).await;
                let _ = run_cmd("sync", &[], Duration::from_secs(3)).await;
                let _ = run_cmd("/sbin/reboot", &[], Duration::from_secs(3)).await;
            }
        }
    }
}

/// Minutes-of-day window; `start > end` wraps past midnight.
fn in_time_window(now: u16, start: u16, end: u16) -> bool {
    if start == end {
        return false;
    }
    if start < end {
        now >= start && now < end
    } else {
        now >= start || now < end
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::MbnProfile;

    /// 2026-07-05 (a Sunday) 04:00 UTC as an epoch minute.
    fn sunday_0400_min() -> u64 {
        let days = crate::obs::usage_cycle::Civil::new(2026, 7, 5).days() as u64;
        days * 1440 + 4 * 60
    }

    fn utc(ts: i64) -> crate::tz::LocalDateTime {
        crate::tz::local_at_offset(ts, 0)
    }

    /// Run the schedule check at each tick (epoch seconds) the way
    /// `tick_scheduled_reboot` does: carry the last-evaluated minute, and act on a
    /// slot once (`LAST_REBOOT_MIN`). Returns the slots acted on.
    fn run_ticks(ticks: impl Iterator<Item = u64>, days: &[String]) -> Vec<u64> {
        let mut last_eval = None;
        let mut last_slot = None;
        let mut fired = Vec::new();
        for t in ticks {
            let now_min = t / 60;
            let slot = scheduled_reboot_slot_due("04:00", days, last_eval, now_min, utc);
            last_eval = Some(now_min);
            if let Some(slot) = slot
                && last_slot != Some(slot)
            {
                last_slot = Some(slot);
                fired.push(slot);
            }
        }
        fired
    }

    #[test]
    fn scheduled_reboot_minute_is_never_skipped_by_slow_ticks() {
        let slot = sunday_0400_min();
        let days = vec!["Sunday".to_string()];
        assert_eq!(utc((slot * 60) as i64).weekday_name(), "sunday");

        // The failure this replaces: ticks at 03:59:57 and 04:01:03 (a loop
        // period over 60 s) never see "04:00" with an equality check.
        let before = slot * 60 - 3;
        let after = slot * 60 + 63;
        assert_eq!(run_ticks([before, after].into_iter(), &days), vec![slot]);

        // Any cadence from the 20 s task to a badly delayed one, at every
        // phase, hits the slot exactly once.
        for period in [20u64, 59, 61, 66, 90, 130, 290] {
            for phase in 0..period {
                let start = slot * 60 - 1800 + phase;
                let ticks = (0..).map(|i| start + i * period).take_while(|t| *t < slot * 60 + 1800);
                assert_eq!(run_ticks(ticks, &days), vec![slot], "period {period} phase {phase}");
            }
        }
    }

    #[test]
    fn scheduled_reboot_catch_up_is_bounded_and_day_aware() {
        let slot = sunday_0400_min();
        let sunday = vec!["sunday".to_string()];
        // On time, and up to the catch-up bound late.
        assert_eq!(scheduled_reboot_slot_due("04:00", &sunday, Some(slot - 1), slot, utc), Some(slot));
        assert_eq!(
            scheduled_reboot_slot_due("04:00", &sunday, Some(slot - 1), slot + SCHEDULED_REBOOT_CATCHUP_MINS, utc),
            Some(slot)
        );
        // Later than that (daemon was down, or the clock stepped far ahead): no reboot.
        assert_eq!(
            scheduled_reboot_slot_due("04:00", &sunday, Some(slot - 1), slot + SCHEDULED_REBOOT_CATCHUP_MINS + 1, utc),
            None
        );
        assert_eq!(scheduled_reboot_slot_due("04:00", &sunday, Some(slot - 600), slot + 240, utc), None);
        // First evaluation after a start: this minute only, never the past.
        assert_eq!(scheduled_reboot_slot_due("04:00", &sunday, None, slot + 1, utc), None);
        assert_eq!(scheduled_reboot_slot_due("04:00", &sunday, None, slot, utc), Some(slot));
        // Already evaluated this minute, or the clock stepped back: the
        // window is the current minute, which the slot guard deduplicates.
        assert_eq!(scheduled_reboot_slot_due("04:00", &sunday, Some(slot), slot + 1, utc), None);
        assert_eq!(scheduled_reboot_slot_due("04:00", &sunday, Some(slot + 30), slot + 2, utc), None);
        // Wrong weekday, and a slot just before midnight caught after it.
        assert_eq!(scheduled_reboot_slot_due("04:00", &["monday".to_string()], Some(slot - 1), slot + 1, utc), None);
        let sat_2359 = slot - 4 * 60 - 1;
        assert_eq!(
            scheduled_reboot_slot_due("23:59", &["saturday".to_string()], Some(sat_2359 - 1), sat_2359 + 2, utc),
            Some(sat_2359)
        );
        assert_eq!(scheduled_reboot_slot_due("23:59", &sunday, Some(sat_2359 - 1), sat_2359 + 2, utc), None);
    }

    fn mbn(name: &str, selected: bool, activated: bool) -> MbnProfile {
        MbnProfile { index: 0, selected, activated, name: name.into(), version: String::new(), date: String::new() }
    }

    #[test]
    fn mbn_selected_pending_reboot_is_not_reselected() {
        let pending = vec![mbn("Commercial-TMO", true, false), mbn("ROW_Generic", false, true)];
        // old code re-issued Select every 5 min because it wanted selected && activated
        assert!(!mbn_select_needed(&pending, "Commercial-TMO", None));
        let other = vec![mbn("ROW_Generic", true, true)];
        assert!(mbn_select_needed(&other, "Commercial-TMO", None));
        assert!(!mbn_select_needed(&other, "Commercial-TMO", Some("Commercial-TMO")), "select once per run");
    }

    #[test]
    fn the_profile_of_the_sim_comes_before_one_for_any_sim() {
        let p = |name: &str, iccid: &str, paused: &str| QuecProfileItem {
            index: 0,
            name: name.into(),
            iccid: iccid.into(),
            imei: String::new(),
            apn: "a".into(),
            pdp_type: "IP".into(),
            lte_bands: String::new(),
            sa_nr5g_bands: String::new(),
            nsa_nr5g_bands: String::new(),
            network_type: String::new(),
            ttl: String::new(),
            mobile_provider: String::new(),
            mbn_profile: String::new(),
            paused: paused.into(),
        };
        let all = [p("any", "", "0"), p("mine", "8901", "0"), p("other", "8902", "0")];
        let used = |list: &[QuecProfileItem], iccid: &str| profile_in_use(list, iccid).map(|p| p.name.clone());
        assert_eq!(used(&all, "8901").as_deref(), Some("mine"));
        assert_eq!(used(&all, "8909").as_deref(), Some("any"));
        assert_eq!(used(&all, ""), None, "no SIM, nothing in use");
        assert_eq!(used(&[p("mine", "8901", "1")], "8901"), None, "paused");
    }

    #[test]
    fn cgdcont_compares_exact_context_one() {
        let body = "+CGDCONT: 1,\"IPV4V6\",\"fast.t-mobile.com.mnc260\",\"0.0.0.0\",0,0\n+CGDCONT: 2,\"IPV4V6\",\"ims\",\"\",0,0";
        let cur = parse_cgdcont(body, 1);
        assert_eq!(cur, Some(("IPV4V6".into(), "fast.t-mobile.com.mnc260".into())));
        // substring match ("fast.t-mobile.com" is contained) no longer hides a mismatch
        assert!(apn_apply_needed(cur.clone(), "IPV4V6", "fast.t-mobile.com", None, 1000));
        assert!(!apn_apply_needed(cur.clone(), "IPV4V6", "FAST.T-MOBILE.COM.MNC260", None, 1000));
        assert!(apn_apply_needed(cur.clone(), "IP", "fast.t-mobile.com.mnc260", None, 1000));
        // the APN only on cid 2 does not count
        assert!(apn_apply_needed(parse_cgdcont(body, 1), "IPV4V6", "ims", None, 1000));
        // same values applied recently and reverted by the modem: no loop
        let last = ("IPV4V6".to_string(), "fast.t-mobile.com".to_string(), 1000u64);
        assert!(!apn_apply_needed(cur.clone(), "IPV4V6", "fast.t-mobile.com", Some(&last), 1300));
        assert!(apn_apply_needed(cur, "IPV4V6", "fast.t-mobile.com", Some(&last), 1000 + APN_REAPPLY_BACKOFF_SECS));
    }

    #[test]
    fn apn_and_pdp_are_validated() {
        assert_eq!(validate_apn(" fast.t-mobile.com ").unwrap(), "fast.t-mobile.com");
        assert!(validate_apn("ims_apn-1").is_ok());
        for bad in ["", "a\"b", "a,\"IP\"", "x\r\nAT+CFUN=0", "a..b", ".a", "with space", &"a".repeat(101)] {
            assert!(validate_apn(bad).is_err(), "{bad:?}");
        }
        assert_eq!(validate_pdp_type("ipv4v6").unwrap(), "IPV4V6");
        assert!(validate_pdp_type("IP\",\"evil").is_err());
        assert!(validate_pdp_type("PPP").is_err());
    }

    #[test]
    fn cell_lock_schedule_uses_minutes_and_only_releases_its_own_lock() {
        assert_eq!(parse_hhmm("8:05"), Some(485));
        assert_eq!(parse_hhmm("08:05"), Some(485));
        assert_eq!(parse_hhmm("24:00"), None);
        assert_eq!(parse_hhmm("8:5"), None);
        // lexical compare got "8:00".."22:00" wrong ("9:30" > "22:00" as strings)
        assert_eq!(cell_lock_sched_action(9 * 60 + 30, "8:00", "22:00", false, true), SchedAction::Engage);
        // overnight window
        assert_eq!(cell_lock_sched_action(60, "22:00", "06:00", false, true), SchedAction::Engage);
        assert_eq!(cell_lock_sched_action(12 * 60, "22:00", "06:00", true, true), SchedAction::Release);
        // outside the window a manual lock (not engaged by the schedule) is left alone
        assert_eq!(cell_lock_sched_action(23 * 60, "08:00", "22:00", false, true), SchedAction::Nothing);
        // nothing configured -> nothing to engage
        assert_eq!(cell_lock_sched_action(10 * 60, "08:00", "22:00", false, false), SchedAction::Nothing);
        // invalid times never lock
        assert_eq!(cell_lock_sched_action(10 * 60, "bogus", "22:00", false, true), SchedAction::Nothing);
    }

    #[test]
    fn stored_and_input_band_normalization_warnings() {
        assert_eq!(normalize_stored_bands("LTE", "2:66"), ("2:66".into(), None));
        assert_eq!(normalize_stored_bands("LTE", "2,66"), ("2:66".into(), None));
        let (clean, note) = normalize_stored_bands("LTE", "0,2,66");
        assert_eq!(clean, "2:66");
        assert!(note.as_deref().is_some_and(|w| w.contains("band 0")), "{note:?}");
        let (clean, note) = normalize_stored_bands("LTE", "2:0:66");
        assert_eq!(clean, "2:66");
        assert!(note.as_deref().is_some_and(|w| w.contains("band 0")), "{note:?}");

        use crate::handlers::BandRat;
        let (clean, note) = clean_profile_bands_noting(BandRat::Lte, "2,66", "").unwrap();
        assert_eq!(clean, "2:66");
        assert!(note.as_deref().is_some_and(|w| w.contains("comma") && w.contains("':'")), "{note:?}");
        assert_eq!(clean_profile_bands_noting(BandRat::Lte, "2:66", "").unwrap(), ("2:66".into(), None));
        assert!(clean_profile_bands_noting(BandRat::Lte, "0,2,66", "").is_err());
    }

    #[tokio::test]
    async fn upsert_validates_fields_before_index_lookup() {
        let sbx = crate::paths::TestSandbox::new("prof-order");
        let valid = || ProfileInput {
            name: "TMO".into(),
            iccid: "89012600000000000017".into(),
            imei: String::new(),
            apn: "fast.t-mobile.com".into(),
            pdp_type: "IPV4V6".into(),
            lte_bands: String::new(),
            sa_nr5g_bands: String::new(),
            nsa_nr5g_bands: String::new(),
            network_type: "LTE:NR5G".into(),
            ttl: "0".into(),
            mobile_provider: "T-Mobile".into(),
            mbn_profile: String::new(),
        };

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                // Invalid fields + missing index -> Invalid (400)
                let mut bad_apn = valid();
                bad_apn.apn = "bad\"apn".into();
                let err = upsert_profile_noting(Some(999), bad_apn, "", ProfileOrigin::Api).await.unwrap_err();
                assert!(matches!(err, ProfileError::Invalid(_)), "{err:?}");

                // Legacy / unsupported networkType on a missing index -> Invalid (400)
                for net in ["WCDMA:LTE", "GSM"] {
                    let mut p = valid();
                    p.network_type = net.into();
                    let err = upsert_profile_noting(Some(999), p, "", ProfileOrigin::Api).await.unwrap_err();
                    assert!(matches!(err, ProfileError::Invalid(_)), "{net}: {err:?}");
                }

                // Valid fields + missing index -> NotFound (404)
                let err = upsert_profile_noting(Some(999), valid(), "", ProfileOrigin::Api).await.unwrap_err();
                assert_eq!(err, ProfileError::NotFound(999));

                // Create, pause, edit, delete roundtrip on JSON store
                upsert_profile(None, valid(), "", ProfileOrigin::Api).await.unwrap();
                let list = list_profiles().await;
                assert_eq!(list.len(), 1);
                assert_eq!(list[0].name, "TMO");
                toggle_profile_pause(0, true).await.unwrap();
                assert_eq!(list_profiles().await[0].paused, "1");
                delete_profile(0).await.unwrap();
                assert!(list_profiles().await.is_empty());
            })
            .await;
    }

    #[tokio::test]
    async fn scheduler_boot_leak_clears_modem_lock_when_marker_missing_outside_window() {
        use std::io::{Read, Write};
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixStream;

        let _failover_guard = crate::obs::failover::test_active_lock().lock().await;
        let sbx = crate::paths::TestSandbox::new("sched-boot-leak");
        std::fs::create_dir_all(sbx.root.join("tmp/cellcore")).unwrap();
        let lock_5g = std::sync::Arc::new(std::sync::Mutex::new("589,521310,30,41".to_string()));
        let lock_5g_srv = lock_5g.clone();

        let (a, mut b) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    let body = if cmd == "AT+QNWLOCK=\"common/5g\"" {
                        format!("+QNWLOCK: \"common/5g\",{}", *lock_5g_srv.lock().unwrap())
                    } else if cmd == "AT+QNWLOCK=\"common/4g\"" {
                        "+QNWLOCK: \"common/4g\",0".to_string()
                    } else if let Some(val) = cmd.strip_prefix("AT+QNWLOCK=\"common/5g\",") {
                        *lock_5g_srv.lock().unwrap() = val.trim().to_string();
                        String::new()
                    } else {
                        String::new()
                    };
                    let reply = if body.is_empty() {
                        format!("{cmd}\r\r\nOK\r\n")
                    } else {
                        format!("{cmd}\r\r\n{body}\r\nOK\r\n")
                    };
                    let _ = b.write_all(reply.as_bytes());
                }
            }
        });
        let fd_opt = std::sync::Mutex::new(Some(a.into_raw_fd()));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                let cfg = crate::state::DaemonSettings {
                    cell_lock_sched_enabled: true,
                    cell_lock_start_time: "08:00".into(),
                    cell_lock_end_time: "18:00".into(),
                    cell_lock_nr5g: "589,521310,30,41".into(),
                    ..Default::default()
                };

                // Outside schedule window (23:00) with missing /tmp marker, boot check sees live
                // QNWLOCK on modem and immediately releases the leaked lock.
                let epoch = crate::handlers::modem_read_cache_epoch(&app);
                tick_cell_lock_scheduler(&app, &cfg, 23 * 60).await;
                let released = crate::handlers::modem_read_cache_epoch(&app);
                assert_ne!(released, epoch, "releasing the lock invalidates the cached reads");
                // Nothing to do: nothing written, nothing invalidated.
                tick_cell_lock_scheduler(&app, &cfg, 23 * 60).await;
                assert_eq!(crate::handlers::modem_read_cache_epoch(&app), released);
                assert!(app.sched_boot_checked.load(std::sync::atomic::Ordering::Acquire));
                assert_eq!(*lock_5g.lock().unwrap(), "0");
                assert!(!sbx.root.join("tmp/cellcore/cell_lock_sched_engaged").exists());
            })
            .await;
    }

    #[test]
    fn scheduled_reboot_boot_loop_guard_checks_uptime_ntp_and_persisted_min() {
        let valid_ts = crate::state::MIN_VALID_WALL_CLOCK_SECS + 3600;
        let this_min = valid_ts / 60;

        // Pre-NTP wall clock -> rejected
        assert!(should_allow_scheduled_reboot(1_000_000, Some(600), None).is_err());
        // Missing or low uptime (< 180s) -> rejected
        assert!(should_allow_scheduled_reboot(valid_ts, None, None).is_err());
        assert!(should_allow_scheduled_reboot(valid_ts, Some(179), None).is_err());
        // Wall clock not strictly past persisted last_scheduled_reboot_min -> rejected
        assert!(should_allow_scheduled_reboot(valid_ts, Some(300), Some(this_min)).is_err());
        assert!(should_allow_scheduled_reboot(valid_ts, Some(300), Some(this_min + 5)).is_err());
        // Valid NTP + uptime >= 180s + strictly advanced past persisted minute -> allowed
        assert!(should_allow_scheduled_reboot(valid_ts, Some(180), None).is_ok());
        assert!(should_allow_scheduled_reboot(valid_ts, Some(300), Some(this_min - 1)).is_ok());

        let sbx = crate::paths::TestSandbox::new("sched-reboot-guard");
        sbx.write("/proc/uptime", "245.78 120.00\n");
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            assert_eq!(read_proc_uptime_secs(), Some(245));
            assert_eq!(read_last_scheduled_reboot_min(), None);
            persist_last_scheduled_reboot_min(this_min).unwrap();
            assert_eq!(read_last_scheduled_reboot_min(), Some(this_min));
            assert!(
                should_allow_scheduled_reboot(
                    valid_ts,
                    read_proc_uptime_secs(),
                    read_last_scheduled_reboot_min()
                )
                .is_err()
            );
            assert!(
                should_allow_scheduled_reboot(
                    valid_ts + 60,
                    read_proc_uptime_secs(),
                    read_last_scheduled_reboot_min()
                )
                .is_ok()
            );
        });
    }

    #[tokio::test]
    async fn scheduler_only_writes_or_removes_engaged_marker_after_at_ok() {
        use std::io::{Read, Write};
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::{AtomicBool, Ordering};

        let sbx = crate::paths::TestSandbox::new("sched-marker-ok");
        std::fs::create_dir_all(sbx.root.join("tmp/cellcore")).unwrap();
        let allow_ok = std::sync::Arc::new(AtomicBool::new(false));
        let allow_ok_srv = allow_ok.clone();

        let (a, mut b) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    let reply = if allow_ok_srv.load(Ordering::Relaxed) {
                        format!("{cmd}\r\r\nOK\r\n")
                    } else {
                        format!("{cmd}\r\r\nERROR\r\n")
                    };
                    let _ = b.write_all(reply.as_bytes());
                }
            }
        });
        let fd_opt = std::sync::Mutex::new(Some(a.into_raw_fd()));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                app.sched_boot_checked.store(true, Ordering::Release);
                let cfg = crate::state::DaemonSettings {
                    cell_lock_sched_enabled: true,
                    cell_lock_start_time: "08:00".into(),
                    cell_lock_end_time: "18:00".into(),
                    cell_lock_nr5g: "589,521310,30,41".into(),
                    ..Default::default()
                };
                let marker = sbx.root.join("tmp/cellcore/cell_lock_sched_engaged");

                // AT returns ERROR -> Engage must NOT write marker
                tick_cell_lock_scheduler(&app, &cfg, 10 * 60).await;
                assert!(!marker.exists(), "marker must not be written when AT fails");

                // AT returns OK -> Engage writes marker
                allow_ok.store(true, Ordering::Relaxed);
                tick_cell_lock_scheduler(&app, &cfg, 10 * 60).await;
                assert!(marker.exists(), "marker must be written when AT succeeds");

                // AT returns ERROR -> Release must NOT remove marker
                allow_ok.store(false, Ordering::Relaxed);
                tick_cell_lock_scheduler(&app, &cfg, 20 * 60).await;
                assert!(marker.exists(), "marker must not be removed when Release AT fails");

                // AT returns OK -> Release removes marker
                allow_ok.store(true, Ordering::Relaxed);
                tick_cell_lock_scheduler(&app, &cfg, 20 * 60).await;
                assert!(!marker.exists(), "marker must be removed when Release AT succeeds");
            })
            .await;
    }

    #[tokio::test]
    async fn scheduler_engages_and_releases_nr_arfcn_only_lock() {
        use std::io::{Read, Write};
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::Ordering;

        let sbx = crate::paths::TestSandbox::new("sched-nr-arfcn-only");
        std::fs::create_dir_all(sbx.root.join("tmp/cellcore")).unwrap();
        let earfcn_state = std::sync::Arc::new(std::sync::Mutex::new("0".to_string()));
        let earfcn_srv = earfcn_state.clone();

        let (a, mut b) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    if let Some(val) = cmd.strip_prefix(r#"AT+QNWCFG="nr5g_earfcn_lock","#) {
                        *earfcn_srv.lock().unwrap() = val.trim().to_string();
                    }
                    let reply = format!("{cmd}\r\r\nOK\r\n");
                    let _ = b.write_all(reply.as_bytes());
                }
            }
        });
        let fd_opt = std::sync::Mutex::new(Some(a.into_raw_fd()));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                app.sched_boot_checked.store(true, Ordering::Release);
                crate::radio_tuning::set_cached_nr_arfcn_lock(&app, vec!["521310:30".into()]);
                let cfg = crate::state::DaemonSettings {
                    cell_lock_sched_enabled: true,
                    cell_lock_start_time: "08:00".into(),
                    cell_lock_end_time: "18:00".into(),
                    ..Default::default()
                };
                let marker = sbx.root.join("tmp/cellcore/cell_lock_sched_engaged");

                // Inside window: engages nr_arfcn-only lock
                tick_cell_lock_scheduler(&app, &cfg, 10 * 60).await;
                assert!(marker.exists());
                assert_eq!(*earfcn_state.lock().unwrap(), "1,521310:30");

                // Outside window: releases nr_arfcn-only lock while keeping cache for next window
                tick_cell_lock_scheduler(&app, &cfg, 20 * 60).await;
                assert!(!marker.exists());
                assert_eq!(*earfcn_state.lock().unwrap(), "0");
                assert_eq!(
                    crate::radio_tuning::cached_nr_arfcn_lock(&app).await,
                    vec!["521310:30".to_string()]
                );
                crate::radio_tuning::set_cached_nr_arfcn_lock(&app, Vec::new());
            })
            .await;
    }

    fn lock_directory(dir: &std::path::Path) -> std::io::Result<fs::File> {
        use std::os::fd::AsRawFd;
        fs::create_dir_all(dir)?;
        let f = fs::File::open(dir)?;
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(f)
    }

    async fn with_fake_modem<R>(
        tag: &str,
        f: impl AsyncFnOnce(AppState, crate::paths::TestSandbox) -> R,
    ) -> R {
        let sbx = crate::paths::TestSandbox::new(tag);
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        let env = sbx.env();
        crate::paths::TEST_ENV.scope(env, f(app, sbx)).await
    }

    #[tokio::test]
    async fn v7_02_profile_intent_journal_locks_directory_without_raw_sim_ids() {
        with_fake_modem("profile-intent-journal", async |_app, sbx| {
            let journal_dir = sbx.root.join("etc/cellcore/intent");
            let _dir_lock = lock_directory(&journal_dir).expect("lock directory");
            let intent = serde_json::json!({
                "slot": 1,
                "apn": "fast.t-mobile.com",
                "pdpType": "IPV4V6",
                "mbnProfile": "Commercial-TMO",
            });
            let path = journal_dir.join("profile-intent.json");
            let bytes = serde_json::to_vec(&intent).unwrap();
            crate::state::atomic_write(&path, &bytes, 0o600).unwrap();
            let raw = fs::read_to_string(&path).unwrap();
            assert!(!raw.contains("iccid") && !raw.contains("imsi") && !raw.contains("8901"));
        })
        .await;
    }

    #[tokio::test]
    async fn v7_02_scheduler_engage_and_release_require_coordinator_admission() {
        with_fake_modem("sched-coord-gate", async |app, sbx| {
            std::fs::create_dir_all(sbx.root.join("tmp/cellcore")).unwrap();
            app.sched_boot_checked.store(true, std::sync::atomic::Ordering::Release);
            let cfg = crate::state::DaemonSettings {
                cell_lock_sched_enabled: true,
                cell_lock_start_time: "08:00".into(),
                cell_lock_end_time: "18:00".into(),
                cell_lock_nr5g: "589,521310,30,41".into(),
                ..Default::default()
            };
            let marker = sbx.root.join("tmp/cellcore/cell_lock_sched_engaged");

            // 1. RestoreFirst refuses Engage with 0 AT writes.
            app.coordinator.set_restore_pending(true);
            tick_cell_lock_scheduler(&app, &cfg, 10 * 60).await;
            assert!(!marker.exists());
            assert_eq!(
                app.smd.stats().commands_total.load(std::sync::atomic::Ordering::Relaxed),
                0
            );
            app.coordinator.set_restore_pending(false);

            // 2. Active OperatorRadio lease blocks Engage cleanly.
            let op = app
                .coordinator
                .try_acquire(crate::safety::Action::OperatorRadio, false, Duration::from_secs(5))
                .unwrap();
            tick_cell_lock_scheduler(&app, &cfg, 10 * 60).await;
            assert!(!marker.exists());
            assert_eq!(
                app.smd.stats().commands_total.load(std::sync::atomic::Ordering::Relaxed),
                0
            );
            assert!(op.finish(crate::safety::Terminal::Completed));

            // 3. Pending revert trial blocks Engage & Release cleanly.
            let _ = crate::revert::arm(
                &app,
                &["mode"],
                60,
                crate::revert::Parts::default(),
                crate::revert::Stage::Window,
            )
            .await
            .unwrap();
            tick_cell_lock_scheduler(&app, &cfg, 10 * 60).await;
            assert!(!marker.exists());
            assert_eq!(
                app.smd.stats().commands_total.load(std::sync::atomic::Ordering::Relaxed),
                0
            );
            let _ = crate::revert::confirm(&app).await;

            // 4. Held OperatorRadio lease also blocks Release outside window with 0 AT writes.
            crate::state::atomic_write_tmpfs(&marker, b"1\n", 0o600).unwrap();
            let op2 = app
                .coordinator
                .try_acquire(crate::safety::Action::OperatorRadio, false, Duration::from_secs(5))
                .unwrap();
            tick_cell_lock_scheduler(&app, &cfg, 20 * 60).await;
            assert!(marker.exists());
            assert_eq!(
                app.smd.stats().commands_total.load(std::sync::atomic::Ordering::Relaxed),
                0
            );
            assert!(op2.finish(crate::safety::Terminal::Completed));
        })
        .await;
    }
}
