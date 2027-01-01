use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::rc::Rc;

use cellcore_model::incidents::{Change, History, Key, Reducer, Service};
use cellcore_model::service_checks::{Approval, Check, Checkpoint, Denied, Journal, Ledger, Path as CheckPath, Target, Ticket};
use cellcore_model::{Dispatch, Family, Generation, Layer, ProbeSlot, Reply, Scope, Vantage, Verdict};
use serde::Deserialize;

pub const MAX_FIXTURE_PAIRS: usize = 128;
pub const MAX_EVENTS_PER_TRACE: usize = 4_096;
pub const MAX_LINE_BYTES: usize = 4_096;

const INCIDENT_MINIMUM_MS: u64 = 10_000;
const DNS_LEDGER_LIMIT: u64 = 65_536;
const DNS_WIRE_BYTES: u32 = 32_768;
const DNS_RESPONSE_BYTES: u32 = 16_384;
const DNS_DEADLINE_MS: u32 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceLabel {
    Healthy,
    Outage,
}

impl TraceLabel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Outage => "Outage",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsReplyResult {
    Positive,
    Negative,
    Missing,
}

impl DnsReplyResult {
    fn as_str(self) -> &'static str {
        match self {
            Self::Positive => "positive",
            Self::Negative => "negative",
            Self::Missing => "missing",
        }
    }

    fn into_option(self) -> Option<bool> {
        match self {
            Self::Positive => Some(true),
            Self::Negative => Some(false),
            Self::Missing => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum TraceEvent {
    #[serde(rename = "link")]
    Link { connected: bool },
    #[serde(rename = "dispatch")]
    Dispatch { cadence: u64, timeout: u64 },
    #[serde(rename = "reply")]
    Reply { request: u64, ok: bool },
    #[serde(rename = "missing")]
    Missing,
    #[serde(rename = "dnsDispatch")]
    DnsDispatch,
    #[serde(rename = "dnsReply")]
    DnsReply { request: u64, result: DnsReplyResult },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TraceRecord {
    pub schema: u64,
    pub sequence: u64,
    pub boot: u64,
    pub generation: u64,
    pub family: u8,
    pub elapsed_ms: u64,
    pub event: TraceEvent,
    #[serde(default)]
    pub label: Option<TraceLabel>,
}

#[derive(Clone, Default)]
struct MemJournal {
    saved: Rc<RefCell<Option<Checkpoint>>>,
}

impl Journal for MemJournal {
    type Error = ();

    fn load(&self) -> Result<Option<Checkpoint>, Self::Error> {
        Ok(*self.saved.borrow())
    }

    fn commit(&mut self, next: Checkpoint) -> Result<(), Self::Error> {
        *self.saved.borrow_mut() = Some(next);
        Ok(())
    }
}

struct FamilyState {
    family: Family,
    connected: bool,
    generation: Option<u64>,
    slot: ProbeSlot,
    pending: Option<(Dispatch, u64, u64)>,
    reducer: Option<Reducer>,
}

impl FamilyState {
    fn new(family: Family) -> Self {
        Self {
            family,
            connected: false,
            generation: None,
            slot: ProbeSlot::default(),
            pending: None,
            reducer: None,
        }
    }

    fn scope(&self, boot: u64) -> Scope {
        Scope {
            generation: Generation {
                boot_epoch: boot,
                sim: 1,
                bearer: self.generation.unwrap_or(1),
                mode: 1,
            },
            family: self.family,
            vantage: Vantage::Gateway,
            layer: Layer::Transport,
        }
    }

    fn key(&self, boot: u64) -> Key {
        Key {
            generation: Generation {
                boot_epoch: boot,
                sim: 1,
                bearer: self.generation.unwrap_or(1),
                mode: 1,
            },
            family: self.family,
            vantage: Vantage::Gateway,
            service: Service::Transport,
        }
    }

    fn reset_on_boot(&mut self, boot: u64, virtual_now: u64, history: &mut History) -> Option<Change> {
        self.connected = false;
        self.generation = None;
        self.slot = ProbeSlot::default();
        self.pending = None;
        if let Some(mut red) = self.reducer.take() {
            let next_key = Key {
                generation: Generation {
                    boot_epoch: boot,
                    sim: 1,
                    bearer: 1,
                    mode: 1,
                },
                family: self.family,
                vantage: Vantage::Gateway,
                service: Service::Transport,
            };
            if let Some(ch) = red.rotate(next_key) {
                history.record(next_key, virtual_now, ch);
                return Some(ch);
            }
        }
        None
    }
}

struct PendingDns {
    request: u64,
    family: Family,
    generation: u64,
    ticket: Ticket,
    approval: Approval,
}

fn dns_approval(family: Family) -> Approval {
    let peer: SocketAddr = match family {
        Family::V4 => "192.0.2.53:53".parse().expect("valid v4"),
        Family::V6 => "[2001:db8::53]:53".parse().expect("valid v6"),
    };
    Approval {
        target: Target {
            profile: 1,
            peer,
            interface: 1,
            check: Check::Dns,
        },
        deadline_ms: DNS_DEADLINE_MS,
        response_bytes: DNS_RESPONSE_BYTES,
        wire_bytes: DNS_WIRE_BYTES,
    }
}

fn verdict_name(v: Verdict) -> &'static str {
    match v {
        Verdict::Disconnected => "Disconnected",
        Verdict::Unverified => "Unverified",
        Verdict::Verified => "Verified",
        Verdict::Failed => "Failed",
        Verdict::Stale => "Stale",
        Verdict::Unsupported => "Unsupported",
    }
}

fn denied_name(d: Denied) -> &'static str {
    match d {
        Denied::Disabled => "Disabled",
        Denied::NotApproved => "NotApproved",
        Denied::NoPath => "NoPath",
        Denied::InvalidLimits => "InvalidLimits",
        Denied::Busy => "Busy",
        Denied::Budget => "Budget",
        Denied::Storage => "Storage",
        Denied::Clock => "Clock",
    }
}

fn change_name(c: Change) -> &'static str {
    match c {
        Change::Opened => "Opened",
        Change::Recovered => "Recovered",
        Change::Retired => "Retired",
    }
}

/// Execute a single bounded JSONL trace deterministically and return its rendered
/// golden text, failing on any schema/ordering violation or false-verification
/// (`Verdict::Verified` on an `Outage`-labeled row).
pub fn render_trace(bytes: &[u8], trace_name: &str) -> Result<String, String> {
    if bytes.is_empty() {
        return Err(format!("{trace_name}: empty trace"));
    }

    let raw_lines: Vec<&[u8]> = bytes.split_inclusive(|&b| b == b'\n').collect();
    if raw_lines.len() > MAX_EVENTS_PER_TRACE {
        return Err(format!(
            "{trace_name}: exceeds max events per trace ({} > {MAX_EVENTS_PER_TRACE})",
            raw_lines.len()
        ));
    }

    let mut out = String::new();
    let mut history = History::default();
    let journal = MemJournal::default();
    let mut ledger = Ledger::restore(0, DNS_LEDGER_LIMIT, journal.clone())
        .map_err(|e| format!("{trace_name}: ledger init failed: {e:?}"))?;

    let mut v4 = FamilyState::new(Family::V4);
    let mut v6 = FamilyState::new(Family::V6);
    let mut dns_pending: Option<PendingDns> = None;

    let mut cur_boot: Option<u64> = None;
    let mut prev_elapsed_ms: u64 = 0;
    let mut boot_base_ms: u64 = 0;

    let mut covered_rows = 0usize;
    let mut total_rows = 0usize;
    let mut first_failure: Option<u64> = None;
    let mut opened_count = 0u64;
    let mut recovered_count = 0u64;
    let mut retired_count = 0u64;

    for (idx, line_bytes) in raw_lines.iter().enumerate() {
        let line_no = idx + 1;
        let expected_seq = line_no as u64;
        if line_bytes.len() > MAX_LINE_BYTES {
            return Err(format!(
                "{trace_name}:{line_no}: line exceeds {MAX_LINE_BYTES} bytes ({})",
                line_bytes.len()
            ));
        }
        let line_str = std::str::from_utf8(line_bytes)
            .map_err(|e| format!("{trace_name}:{line_no}: invalid UTF-8: {e}"))?;
        let trimmed = line_str.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Err(format!("{trace_name}:{line_no}: blank line not allowed"));
        }
        if !trimmed.starts_with('{') {
            return Err(format!("{trace_name}:{line_no}: line must start with '{{'"));
        }

        let rec: TraceRecord = serde_json::from_str(trimmed)
            .map_err(|e| format!("{trace_name}:{line_no}: malformed JSONL record: {e}"))?;

        if rec.schema != 1 {
            return Err(format!(
                "{trace_name}:{line_no}: unsupported schema {} (expected 1)",
                rec.schema
            ));
        }
        if rec.sequence != expected_seq {
            return Err(format!(
                "{trace_name}:{line_no}: sequence {} out of order (expected {expected_seq})",
                rec.sequence
            ));
        }

        if rec.boot == 0 {
            return Err(format!("{trace_name}:{line_no}: boot must be >= 1"));
        }
        if rec.generation == 0 {
            return Err(format!("{trace_name}:{line_no}: generation must be >= 1"));
        }
        let family = match rec.family {
            4 => Family::V4,
            6 => Family::V6,
            other => {
                return Err(format!(
                    "{trace_name}:{line_no}: invalid family {other} (expected 4 or 6)"
                ));
            }
        };

        let mut boot_retired = [false; 2];
        match cur_boot {
            None => {
                cur_boot = Some(rec.boot);
                prev_elapsed_ms = rec.elapsed_ms;
            }
            Some(b) if rec.boot < b => {
                return Err(format!(
                    "{trace_name}:{line_no}: boot regressed ({} < {b})",
                    rec.boot
                ));
            }
            Some(b) if rec.boot > b => {
                boot_base_ms = boot_base_ms
                    .checked_add(prev_elapsed_ms)
                    .and_then(|v| v.checked_add(1))
                    .ok_or_else(|| format!("{trace_name}:{line_no}: virtual clock overflow"))?;
                let vnow = boot_base_ms
                    .checked_add(rec.elapsed_ms)
                    .ok_or_else(|| format!("{trace_name}:{line_no}: virtual clock overflow"))?;
                if let Some(Change::Retired) = v4.reset_on_boot(rec.boot, vnow, &mut history) {
                    retired_count += 1;
                    boot_retired[0] = true;
                }
                if let Some(Change::Retired) = v6.reset_on_boot(rec.boot, vnow, &mut history) {
                    retired_count += 1;
                    boot_retired[1] = true;
                }
                dns_pending = None;
                ledger = Ledger::restore(vnow, DNS_LEDGER_LIMIT, journal.clone())
                    .map_err(|e| format!("{trace_name}:{line_no}: ledger restore failed: {e:?}"))?;
                cur_boot = Some(rec.boot);
                prev_elapsed_ms = rec.elapsed_ms;
            }
            Some(_) => {
                if rec.elapsed_ms < prev_elapsed_ms {
                    return Err(format!(
                        "{trace_name}:{line_no}: elapsedMs regressed within boot ({} < {prev_elapsed_ms})",
                        rec.elapsed_ms
                    ));
                }
                prev_elapsed_ms = rec.elapsed_ms;
            }
        }

        let virtual_now = boot_base_ms
            .checked_add(rec.elapsed_ms)
            .ok_or_else(|| format!("{trace_name}:{line_no}: virtual clock overflow"))?;

        let fam_state = match family {
            Family::V4 => &mut v4,
            Family::V6 => &mut v6,
        };

        let mut gen_retired = false;
        match fam_state.generation {
            None => {
                fam_state.generation = Some(rec.generation);
            }
            Some(prev_g) if rec.generation < prev_g => {
                return Err(format!(
                    "{trace_name}:{line_no}: generation regressed for v{} ({} < {prev_g})",
                    rec.family, rec.generation
                ));
            }
            Some(prev_g) if rec.generation > prev_g => {
                fam_state.generation = Some(rec.generation);
                fam_state.slot = ProbeSlot::default();
                fam_state.pending = None;
                let next_key = fam_state.key(rec.boot);
                if let Some(ref mut red) = fam_state.reducer
                    && let Some(Change::Retired) = red.rotate(next_key)
                {
                    history.record(next_key, virtual_now, Change::Retired);
                    retired_count += 1;
                    gen_retired = true;
                }
                if let Some(pd) = dns_pending.as_ref()
                    && pd.family == family
                    && pd.generation != rec.generation
                {
                    let pd = dns_pending.take().unwrap();
                    let _ = ledger.finish(pd.ticket, virtual_now, None, Some(pd.approval), None);
                }
            }
            Some(_) => {}
        }

        let scope = fam_state.scope(rec.boot);
        let key = fam_state.key(rec.boot);
        let mut incident_change: Option<Change> = None;
        let outcome: String = match rec.event {
            TraceEvent::Link { connected } => {
                fam_state.connected = connected;
                if !connected {
                    fam_state.pending = None;
                }
                format!("link(connected={connected})")
            }
            TraceEvent::Dispatch { cadence, timeout } => {
                if cadence == 0 || timeout == 0 {
                    return Err(format!(
                        "{trace_name}:{line_no}: dispatch cadence and timeout must be > 0"
                    ));
                }
                if fam_state.pending.is_some()
                    && let Some(ref mut red) = fam_state.reducer
                {
                    red.interrupt();
                }
                let tag = fam_state.slot.dispatch(scope, virtual_now, cadence, timeout);
                fam_state.pending = Some((tag, rec.sequence, cadence));
                format!("dispatch(id={},cad={cadence},to={timeout})", rec.sequence)
            }
            TraceEvent::Reply { request, ok } => {
                let outcome_desc;
                if let Some((tag, req_seq, cadence)) = fam_state.pending
                    && req_seq == request
                {
                    fam_state.pending = None;
                    let expired = fam_state.slot.verdict(scope, true, virtual_now) == Verdict::Stale;
                    let valid = fam_state
                        .slot
                        .receive(tag, scope, virtual_now, Reply::Result(ok));
                    let red = fam_state
                        .reducer
                        .get_or_insert_with(|| Reducer::new(key, INCIDENT_MINIMUM_MS, cadence));
                    red.set_cadence(cadence);
                    if expired {
                        red.interrupt();
                    }
                    let obs_verdict = if !valid {
                        Verdict::Unverified
                    } else if ok {
                        Verdict::Verified
                    } else {
                        Verdict::Failed
                    };
                    if let Some(ch) = red.observe(key, virtual_now, obs_verdict) {
                        history.record(key, virtual_now, ch);
                        incident_change = Some(ch);
                    }
                    outcome_desc = if valid {
                        format!("reply(req={request},ok={ok},accepted)")
                    } else {
                        format!("reply(req={request},ok={ok},rejected)")
                    };
                } else {
                    outcome_desc = format!("reply(req={request},ok={ok},ignored)");
                }
                outcome_desc
            }
            TraceEvent::Missing => "missing".to_string(),
            TraceEvent::DnsDispatch => {
                let approval = dns_approval(family);
                let bound = fam_state.connected.then_some(CheckPath {
                    generation: scope.generation,
                    family,
                    interface: 1,
                });
                match ledger.admit(virtual_now, Some(approval), approval.target, bound) {
                    Ok(ticket) => {
                        dns_pending = Some(PendingDns {
                            request: rec.sequence,
                            family,
                            generation: rec.generation,
                            ticket,
                            approval,
                        });
                        format!("dnsDispatch(id={},admitted)", rec.sequence)
                    }
                    Err(denied) => {
                        format!("dnsDispatch(id={},denied={})", rec.sequence, denied_name(denied))
                    }
                }
            }
            TraceEvent::DnsReply { request, result } => {
                if let Some(pd) = dns_pending.as_ref()
                    && pd.request == request
                    && pd.family == family
                    && pd.generation == rec.generation
                {
                    let pd = dns_pending.take().unwrap();
                    let cur_path = fam_state.connected.then_some(CheckPath {
                        generation: scope.generation,
                        family,
                        interface: 1,
                    });
                    let dv = ledger.finish(
                        pd.ticket,
                        virtual_now,
                        cur_path,
                        Some(pd.approval),
                        result.into_option(),
                    );
                    format!(
                        "dnsReply(req={request},res={},decision={})",
                        result.as_str(),
                        verdict_name(dv)
                    )
                } else {
                    format!("dnsReply(req={request},res={},decision=ignored)", result.as_str())
                }
            }
        };

        let verdict = fam_state
            .slot
            .verdict(scope, fam_state.connected, virtual_now);

        // Independent label false-verification gate: reject Verified on an outage-labeled row.
        if rec.label == Some(TraceLabel::Outage) && verdict == Verdict::Verified {
            return Err(format!(
                "false-verification gate failed in {trace_name} at sequence {}: Verdict::Verified during label=Outage",
                rec.sequence
            ));
        }

        total_rows += 1;
        if matches!(verdict, Verdict::Verified | Verdict::Failed) {
            covered_rows += 1;
        }
        if first_failure.is_none() && verdict == Verdict::Failed {
            first_failure = Some(rec.sequence);
        }

        if let Some(ch) = incident_change {
            match ch {
                Change::Opened => opened_count += 1,
                Change::Recovered => recovered_count += 1,
                Change::Retired => retired_count += 1,
            }
        }

        let any_retired = gen_retired || boot_retired[0] || boot_retired[1];
        let transition_col = match incident_change {
            Some(ch) => format!(" {}", change_name(ch)),
            None if any_retired => " Retired".to_string(),
            None => String::new(),
        };
        let label_col = match rec.label {
            Some(lbl) => format!(" label={}", lbl.as_str()),
            None => String::new(),
        };

        let _ = writeln!(
            out,
            "seq={} boot={} gen={} t={} v{} {} -> {}{}{}",
            rec.sequence,
            rec.boot,
            rec.generation,
            rec.elapsed_ms,
            rec.family,
            outcome,
            verdict_name(verdict),
            transition_col,
            label_col,
        );
    }

    let first_fail_str = first_failure.map_or_else(|| "none".to_string(), |s| s.to_string());
    let cov_pct = if total_rows == 0 {
        0.0
    } else {
        (covered_rows as f64 * 100.0) / total_rows as f64
    };
    let _ = writeln!(
        out,
        "summary rows={total_rows} covered={covered_rows} coverage={cov_pct:.1}% first_failure={first_fail_str} incidents={opened_count}/{recovered_count}/{retired_count}"
    );
    Ok(out)
}

/// Validate all paired `.jsonl` and `.golden` traces in `dir`.
pub fn check_dir(dir: &Path) -> Result<String, String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("cannot read fixtures dir {}: {e}", dir.display()))?;
    let mut jsonls = BTreeSet::new();
    let mut goldens = BTreeSet::new();

    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry error: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        match ext {
            "jsonl" => {
                jsonls.insert(stem.to_string());
            }
            "golden" => {
                goldens.insert(stem.to_string());
            }
            _ => {}
        }
    }

    let missing_golden: Vec<_> = jsonls.difference(&goldens).cloned().collect();
    if !missing_golden.is_empty() {
        return Err(format!(
            "unpaired .jsonl without .golden: {}",
            missing_golden.join(", ")
        ));
    }
    let missing_jsonl: Vec<_> = goldens.difference(&jsonls).cloned().collect();
    if !missing_jsonl.is_empty() {
        return Err(format!(
            "unpaired .golden without .jsonl: {}",
            missing_jsonl.join(", ")
        ));
    }
    if jsonls.is_empty() {
        return Err(format!("no .jsonl/.golden pairs found in {}", dir.display()));
    }
    if jsonls.len() > MAX_FIXTURE_PAIRS {
        return Err(format!(
            "too many fixture pairs ({} > {MAX_FIXTURE_PAIRS})",
            jsonls.len()
        ));
    }

    let mut report = String::new();
    for stem in &jsonls {
        let jsonl_path = dir.join(format!("{stem}.jsonl"));
        let golden_path = dir.join(format!("{stem}.golden"));
        let jsonl_bytes = fs::read(&jsonl_path)
            .map_err(|e| format!("read {}: {e}", jsonl_path.display()))?;
        let golden_text = fs::read_to_string(&golden_path)
            .map_err(|e| format!("read {}: {e}", golden_path.display()))?;

        let rendered = render_trace(&jsonl_bytes, stem)?;
        if rendered != golden_text {
            let diff_line = rendered
                .lines()
                .zip(golden_text.lines())
                .enumerate()
                .find(|(_, (a, b))| a != b)
                .map_or_else(
                    || format!("line count mismatch ({} vs {})", rendered.lines().count(), golden_text.lines().count()),
                    |(i, (got, want))| format!("line {}: got `{got}`, expected `{want}`", i + 1),
                );
            return Err(format!("golden mismatch in {stem}: {diff_line}"));
        }
        let summary_line = rendered.lines().last().unwrap_or("");
        let _ = writeln!(report, "ok {stem}: {summary_line}");
    }
    let _ = writeln!(report, "checked {} deterministic trace pairs", jsonls.len());
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v7_04_false_verification_gate_rejects_verified_on_outage_label() {
        let trace = concat!(
            r#"{"schema":1,"sequence":1,"boot":1,"generation":1,"family":4,"elapsedMs":0,"event":{"type":"link","connected":true}}"#, "\n",
            r#"{"schema":1,"sequence":2,"boot":1,"generation":1,"family":4,"elapsedMs":10,"event":{"type":"dispatch","cadence":1000,"timeout":500}}"#, "\n",
            r#"{"schema":1,"sequence":3,"boot":1,"generation":1,"family":4,"elapsedMs":20,"event":{"type":"reply","request":2,"ok":true},"label":"outage"}"#, "\n",
        );
        let err = render_trace(trace.as_bytes(), "bad-outage").unwrap_err();
        assert!(err.contains("false-verification gate failed") && err.contains("sequence 3"), "{err}");
    }

    #[test]
    fn v7_04_rejects_oversized_duplicate_out_of_order_and_regressing_inputs() {
        // Out of order sequence
        let bad_seq = concat!(
            r#"{"schema":1,"sequence":1,"boot":1,"generation":1,"family":4,"elapsedMs":0,"event":{"type":"missing"}}"#, "\n",
            r#"{"schema":1,"sequence":3,"boot":1,"generation":1,"family":4,"elapsedMs":10,"event":{"type":"missing"}}"#, "\n",
        );
        assert!(render_trace(bad_seq.as_bytes(), "bad-seq").unwrap_err().contains("out of order"));

        // Time regression within same boot (even across families)
        let bad_time = concat!(
            r#"{"schema":1,"sequence":1,"boot":1,"generation":1,"family":4,"elapsedMs":50,"event":{"type":"missing"}}"#, "\n",
            r#"{"schema":1,"sequence":2,"boot":1,"generation":1,"family":6,"elapsedMs":49,"event":{"type":"missing"}}"#, "\n",
        );
        assert!(render_trace(bad_time.as_bytes(), "bad-time").unwrap_err().contains("regressed"));

        // Unknown schema
        let bad_schema = r#"{"schema":2,"sequence":1,"boot":1,"generation":1,"family":4,"elapsedMs":0,"event":{"type":"missing"}}"#;
        assert!(render_trace(bad_schema.as_bytes(), "bad-schema").unwrap_err().contains("unsupported schema"));

        // Duplicate JSON key
        let dup_key = r#"{"schema":1,"schema":1,"sequence":1,"boot":1,"generation":1,"family":4,"elapsedMs":0,"event":{"type":"missing"}}"#;
        assert!(render_trace(dup_key.as_bytes(), "dup-key").is_err());

        // Oversized line (> 4096 bytes)
        let big = format!(
            "{{\"schema\":1,\"sequence\":1,\"boot\":1,\"generation\":1,\"family\":4,\"elapsedMs\":0,\"event\":{{\"type\":\"missing\"}},\"extra\":\"{}\"}}\n",
            "x".repeat(4096)
        );
        assert!(render_trace(big.as_bytes(), "big").unwrap_err().contains("exceeds 4096 bytes"));
    }

    #[test]
    fn v7_04_unpaired_fixture_directory_fails() {
        let dir = std::env::temp_dir().join(format!("cc-replay-unpaired-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("orphan.jsonl"),
            r#"{"schema":1,"sequence":1,"boot":1,"generation":1,"family":4,"elapsedMs":0,"event":{"type":"missing"}}"#,
        )
        .unwrap();
        let err = check_dir(&dir).unwrap_err();
        assert!(err.contains("unpaired .jsonl without .golden"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
