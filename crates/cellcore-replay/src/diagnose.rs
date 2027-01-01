use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use cellcore_model::diagnosis::{
    CauseCode, DiagnosisScope, OpeningSnapshot, RULE_VERSION, Signal, SignalKind, diagnose,
};
use serde::{Deserialize, Serialize};

const MAX_DIAGNOSIS_ROWS: usize = 4_096;
const DIAGNOSIS_VALIDITY_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosisOrigin {
    Synthetic,
    Field,
}

impl DiagnosisOrigin {
    fn as_str(self) -> &'static str {
        match self {
            Self::Synthetic => "synthetic",
            Self::Field => "field",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiagnosisSignalRow {
    pub id: u64,
    pub kind: String,
    pub age_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiagnosisRow {
    pub schema: u64,
    pub incident_id: u64,
    pub origin: DiagnosisOrigin,
    pub scope: String,
    pub signals: Vec<DiagnosisSignalRow>,
    pub label: String,
}

#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassStats {
    pub total: usize,
    pub top1: usize,
    pub top3: usize,
    pub abstentions: usize,
    pub predicted_primary: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosisReport {
    pub schema: u64,
    pub rule_version: u32,
    pub total: usize,
    pub eligible: usize,
    pub top1_eligible: usize,
    pub top3_eligible: usize,
    pub top3_accuracy: Option<f64>,
    pub abstentions: usize,
    pub origins: BTreeMap<String, BTreeMap<String, ClassStats>>,
}

pub fn diagnose_ndjson(raw: &str) -> Result<DiagnosisReport, String> {
    let mut rows = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: DiagnosisRow = serde_json::from_str(trimmed)
            .map_err(|e| format!("diagnosis row {line_no}: invalid JSON: {e}"))?;
        if row.schema != 1 {
            return Err(format!("diagnosis row {line_no}: unsupported schema {}", row.schema));
        }
        if row.incident_id == 0 {
            return Err(format!("diagnosis row {line_no}: incidentId must be nonzero"));
        }
        rows.push((line_no, row));
    }
    if rows.is_empty() || rows.len() > MAX_DIAGNOSIS_ROWS {
        return Err(format!(
            "diagnosis row count {} out of range (1..={MAX_DIAGNOSIS_ROWS})",
            rows.len()
        ));
    }

    let mut seen_per_origin: BTreeSet<(DiagnosisOrigin, u64)> = BTreeSet::new();
    let mut origins: BTreeMap<String, BTreeMap<String, ClassStats>> = BTreeMap::new();
    let mut eligible = 0usize;
    let mut top1_eligible = 0usize;
    let mut top3_eligible = 0usize;
    let mut total_abstentions = 0usize;

    for (line_no, row) in &rows {
        if !seen_per_origin.insert((row.origin, row.incident_id)) {
            return Err(format!(
                "diagnosis row {line_no}: duplicate incidentId {} for origin {}",
                row.incident_id,
                row.origin.as_str()
            ));
        }
        let scope = DiagnosisScope::parse(&row.scope).ok_or_else(|| {
            format!("diagnosis row {line_no}: unsupported scope {:?}", row.scope)
        })?;
        let mut parsed_signals = Vec::with_capacity(row.signals.len());
        for s in &row.signals {
            if s.id == 0 {
                return Err(format!("diagnosis row {line_no}: signal id must be nonzero"));
            }
            let kind = SignalKind::parse(&s.kind).ok_or_else(|| {
                format!("diagnosis row {line_no}: unsupported signal kind {:?}", s.kind)
            })?;
            parsed_signals.push(Signal {
                id: s.id,
                kind,
                age_ms: s.age_ms,
            });
        }

        let res = diagnose(&OpeningSnapshot {
            incident_id: row.incident_id,
            scope,
            signals: &parsed_signals,
            validity_ms: DIAGNOSIS_VALIDITY_MS,
        });

        let label_cause = CauseCode::parse(&row.label);
        // Group any label outside the known vocabulary as "unrecognized" without echoing it.
        let class_key = label_cause
            .map(CauseCode::as_str)
            .unwrap_or("unrecognized")
            .to_string();

        let origin_map = origins
            .entry(row.origin.as_str().to_string())
            .or_default();
        let stats = origin_map.entry(class_key).or_default();
        stats.total += 1;

        let primary = res.primary_at_open;
        *stats
            .predicted_primary
            .entry(primary.as_str().to_string())
            .or_insert(0) += 1;

        if primary == CauseCode::Unknown {
            stats.abstentions += 1;
            total_abstentions += 1;
        }

        if let Some(expected) = label_cause
            && expected != CauseCode::Unknown
        {
            eligible += 1;
            if primary != CauseCode::Unknown {
                if primary == expected {
                    stats.top1 += 1;
                    top1_eligible += 1;
                }
                if res.candidates().any(|c| c.cause == expected) {
                    stats.top3 += 1;
                    top3_eligible += 1;
                }
            }
        }
    }

    let top3_accuracy = (eligible > 0)
        .then(|| ((top3_eligible as f64 / eligible as f64) * 10_000.0).round() / 10_000.0);

    Ok(DiagnosisReport {
        schema: 1,
        rule_version: RULE_VERSION,
        total: rows.len(),
        eligible,
        top1_eligible,
        top3_eligible,
        top3_accuracy,
        abstentions: total_abstentions,
        origins,
    })
}

pub fn diagnose_file(path: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let report = diagnose_ndjson(&raw)?;
    let mut json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("serialize report: {e}"))?;
    json.push('\n');
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v7_06_diagnose_rejects_unsupported_signals_and_groups_unrecognized_labels() {
        let bad_sig = r#"{"schema":1,"incidentId":1,"origin":"synthetic","scope":"transport","signals":[{"id":1,"kind":"alien_interference","ageMs":10}],"label":"no_sim"}"#;
        assert!(diagnose_ndjson(bad_sig).unwrap_err().contains("unsupported signal kind"));

        let unrec = concat!(
            r#"{"schema":1,"incidentId":1,"origin":"synthetic","scope":"transport","signals":[{"id":1,"kind":"sim_absent","ageMs":10},{"id":2,"kind":"registration_lost","ageMs":10}],"label":"no_sim"}"#, "\n",
            r#"{"schema":1,"incidentId":2,"origin":"synthetic","scope":"transport","signals":[{"id":3,"kind":"contextual_event","ageMs":10}],"label":"secret_carrier_fault"}"#, "\n",
        );
        let rep = diagnose_ndjson(unrec).unwrap();
        assert_eq!(rep.eligible, 1);
        assert_eq!(rep.top1_eligible, 1);
        assert_eq!(rep.top3_eligible, 1);
        assert_eq!(rep.abstentions, 1);
        let syn = &rep.origins["synthetic"];
        assert!(syn.contains_key("unrecognized"));
        assert!(!syn.contains_key("secret_carrier_fault"));
    }
}
