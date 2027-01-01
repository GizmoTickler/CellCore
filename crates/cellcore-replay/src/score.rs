use std::collections::HashSet;
use std::fs;
use std::path::Path;

use cellcore_model::capacity::wilson_95;
use serde::{Deserialize, Serialize};

const MAX_INCIDENTS_PER_DIR: usize = 4_096;
const WINDOW_SECS: u64 = 30;
const SUSTAINED_WINDOW_LEN: usize = 10;
const DECLINE_RATIO: f64 = 0.75;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum HoldoutBasis {
    #[serde(rename = "independentCapacity")]
    IndependentCapacity,
    #[serde(rename = "demandOnly")]
    DemandOnly,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HoldoutIncident {
    pub id: u64,
    pub start_s: u64,
    pub current_bps: u64,
    pub predicted_bps: Option<u64>,
    pub basis: HoldoutBasis,
    pub future_bps: Vec<Option<u64>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HoldoutFile {
    pub schema: u64,
    pub training_end_s: u64,
    #[serde(default)]
    pub down: Vec<HoldoutIncident>,
    #[serde(default)]
    pub up: Vec<HoldoutIncident>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectionScore {
    pub total: usize,
    pub labeled: usize,
    pub demand_only: usize,
    pub incomplete: usize,
    pub matched: usize,
    pub labeled_positives: usize,
    pub predicted_positives: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub coverage: Option<f64>,
    pub coverage95: Option<[f64; 2]>,
    pub precision: Option<f64>,
    pub precision95: Option<[f64; 2]>,
    pub recall: Option<f64>,
    pub recall95: Option<[f64; 2]>,
    pub model_mae_bps: Option<f64>,
    pub persistence_mae_bps: Option<f64>,
    pub mae_gain_bps: Option<f64>,
    pub median_lead_s: Option<f64>,
    pub false_alarms_per_scored_day: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HoldoutReport {
    pub schema: u64,
    pub promotion_allowed: bool,
    pub auto_apply_enabled: bool,
    pub down: DirectionScore,
    pub up: DirectionScore,
}

fn median_f64(vals: &mut [f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    if n % 2 == 1 {
        Some(vals[n / 2])
    } else {
        Some(0.5 * (vals[n / 2 - 1] + vals[n / 2]))
    }
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn interval_arr(pair: Option<(f64, f64)>) -> Option<[f64; 2]> {
    pair.map(|(lo, hi)| [round4(lo), round4(hi)])
}

fn score_direction(
    dir_name: &str,
    training_end_s: u64,
    incidents: &[HoldoutIncident],
) -> Result<DirectionScore, String> {
    if incidents.len() > MAX_INCIDENTS_PER_DIR {
        return Err(format!(
            "{dir_name}: too many incidents ({} > {MAX_INCIDENTS_PER_DIR})",
            incidents.len()
        ));
    }

    let mut seen_ids = HashSet::with_capacity(incidents.len());
    let mut prev_end_s: Option<u64> = None;

    let mut labeled = 0usize;
    let mut demand_only = 0usize;
    let mut incomplete = 0usize;
    let mut matched = 0usize;
    let mut labeled_positives = 0usize;
    let mut predicted_positives = 0usize;
    let mut true_positives = 0usize;
    let mut false_positives = 0usize;
    let mut model_errs = Vec::new();
    let mut pers_errs = Vec::new();
    let mut leads = Vec::new();

    for (idx, inc) in incidents.iter().enumerate() {
        if inc.id == 0 {
            return Err(format!("{dir_name}[{idx}]: id must be positive"));
        }
        if !seen_ids.insert(inc.id) {
            return Err(format!("{dir_name}[{idx}]: duplicate id {}", inc.id));
        }
        if inc.start_s <= training_end_s {
            return Err(format!(
                "{dir_name}[{idx}] (id={}): startS {} must be strictly after trainingEndS {training_end_s}",
                inc.id, inc.start_s
            ));
        }
        if let Some(prev_end) = prev_end_s
            && inc.start_s < prev_end
        {
            return Err(format!(
                "{dir_name}[{idx}] (id={}): startS {} overlaps or precedes previous 30s window end {prev_end}",
                inc.id, inc.start_s
            ));
        }
        prev_end_s = inc.start_s.checked_add(WINDOW_SECS);
        if inc.current_bps == 0 {
            return Err(format!("{dir_name}[{idx}] (id={}): currentBps must be positive", inc.id));
        }
        if inc.future_bps.len() != WINDOW_SECS as usize {
            return Err(format!(
                "{dir_name}[{idx}] (id={}): futureBps length {} != 30",
                inc.id,
                inc.future_bps.len()
            ));
        }

        match inc.basis {
            HoldoutBasis::DemandOnly => {
                demand_only += 1;
                continue;
            }
            HoldoutBasis::IndependentCapacity => {
                let mut concrete = [0u64; 30];
                let mut complete = true;
                for (dst, src) in concrete.iter_mut().zip(inc.future_bps.iter()) {
                    match src {
                        Some(v) => *dst = *v,
                        None => {
                            complete = false;
                            break;
                        }
                    }
                }
                if !complete {
                    incomplete += 1;
                    continue;
                }

                labeled += 1;
                let cutoff = DECLINE_RATIO * inc.current_bps as f64;
                let mut lowest_win_max = u64::MAX;
                let mut first_pos_lead: Option<usize> = None;

                for start in 0..=(WINDOW_SECS as usize - SUSTAINED_WINDOW_LEN) {
                    let win_max = concrete[start..start + SUSTAINED_WINDOW_LEN]
                        .iter()
                        .copied()
                        .max()
                        .unwrap_or(0);
                    if win_max < lowest_win_max {
                        lowest_win_max = win_max;
                    }
                    if first_pos_lead.is_none() && (win_max as f64) <= cutoff {
                        first_pos_lead = Some(start);
                    }
                }

                let actual_pos = (lowest_win_max as f64) <= cutoff;
                if actual_pos {
                    labeled_positives += 1;
                }

                if let Some(pred) = inc.predicted_bps {
                    matched += 1;
                    model_errs.push((pred as f64 - lowest_win_max as f64).abs());
                    pers_errs.push((inc.current_bps as f64 - lowest_win_max as f64).abs());

                    let pred_pos = (pred as f64) <= cutoff;
                    if pred_pos {
                        predicted_positives += 1;
                        if actual_pos {
                            true_positives += 1;
                            if let Some(lead) = first_pos_lead {
                                leads.push(lead as f64);
                            }
                        } else {
                            false_positives += 1;
                        }
                    }
                }
            }
        }
    }

    let coverage = (labeled > 0).then(|| round4(matched as f64 / labeled as f64));
    let precision = (predicted_positives > 0)
        .then(|| round4(true_positives as f64 / predicted_positives as f64));
    let recall = (labeled_positives > 0)
        .then(|| round4(true_positives as f64 / labeled_positives as f64));

    let model_mae = median_f64(&mut model_errs).map(round4);
    let pers_mae = median_f64(&mut pers_errs).map(round4);
    let mae_gain = match (pers_mae, model_mae) {
        (Some(p), Some(m)) => Some(round4(p - m)),
        _ => None,
    };

    let false_alarms_per_scored_day = (matched > 0).then(|| {
        let scored_days = (matched as f64 * WINDOW_SECS as f64) / 86_400.0;
        round4(false_positives as f64 / scored_days)
    });

    Ok(DirectionScore {
        total: incidents.len(),
        labeled,
        demand_only,
        incomplete,
        matched,
        labeled_positives,
        predicted_positives,
        true_positives,
        false_positives,
        coverage,
        coverage95: interval_arr(wilson_95(matched as u64, labeled as u64)),
        precision,
        precision95: interval_arr(wilson_95(true_positives as u64, predicted_positives as u64)),
        recall,
        recall95: interval_arr(wilson_95(true_positives as u64, labeled_positives as u64)),
        model_mae_bps: model_mae,
        persistence_mae_bps: pers_mae,
        mae_gain_bps: mae_gain,
        median_lead_s: median_f64(&mut leads).map(round4),
        false_alarms_per_scored_day,
    })
}

pub fn score_json(raw: &str) -> Result<HoldoutReport, String> {
    let parsed: HoldoutFile =
        serde_json::from_str(raw).map_err(|e| format!("invalid holdout JSON: {e}"))?;
    if parsed.schema != 1 {
        return Err(format!("unsupported holdout schema {} (expected 1)", parsed.schema));
    }
    let total = parsed.down.len() + parsed.up.len();
    if total == 0 || total > MAX_INCIDENTS_PER_DIR {
        return Err(format!(
            "holdout total incidents {total} out of range (1..={MAX_INCIDENTS_PER_DIR})"
        ));
    }
    let down = score_direction("down", parsed.training_end_s, &parsed.down)?;
    let up = score_direction("up", parsed.training_end_s, &parsed.up)?;

    Ok(HoldoutReport {
        schema: 1,
        promotion_allowed: false,
        auto_apply_enabled: false,
        down,
        up,
    })
}

pub fn score_file(path: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let report = score_json(&raw)?;
    let mut json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("serialize report: {e}"))?;
    json.push('\n');
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_future(val: u64) -> Vec<Option<u64>> {
        vec![Some(val); 30]
    }

    #[test]
    fn v7_05_scorer_computes_wilson_mae_and_exclusions() {
        let mut incomplete = mk_future(100_000_000);
        incomplete[5] = None;
        let payload = serde_json::json!({
            "schema": 1,
            "trainingEndS": 1000,
            "down": [
                {
                    "id": 1,
                    "startS": 1001,
                    "currentBps": 100_000_000,
                    "predictedBps": 50_000_000,
                    "basis": "independentCapacity",
                    "futureBps": mk_future(50_000_000),
                },
                {
                    "id": 2,
                    "startS": 1040,
                    "currentBps": 100_000_000,
                    "predictedBps": null,
                    "basis": "independentCapacity",
                    "futureBps": mk_future(60_000_000),
                },
                {
                    "id": 3,
                    "startS": 1080,
                    "currentBps": 100_000_000,
                    "predictedBps": 90_000_000,
                    "basis": "demandOnly",
                    "futureBps": mk_future(20_000_000),
                },
                {
                    "id": 4,
                    "startS": 1120,
                    "currentBps": 100_000_000,
                    "predictedBps": 90_000_000,
                    "basis": "independentCapacity",
                    "futureBps": incomplete,
                }
            ],
            "up": []
        });
        let rep = score_json(&payload.to_string()).unwrap();
        assert!(!rep.promotion_allowed);
        assert!(!rep.auto_apply_enabled);
        assert_eq!(rep.down.labeled, 2);
        assert_eq!(rep.down.demand_only, 1);
        assert_eq!(rep.down.incomplete, 1);
        assert_eq!(rep.down.matched, 1);
        assert_eq!(rep.down.labeled_positives, 2);
        assert_eq!(rep.down.true_positives, 1);
        // Abstention on id=2 counts as missed in recall (1 / 2 = 0.5).
        assert_eq!(rep.down.recall, Some(0.5));
        assert_eq!(rep.down.precision, Some(1.0));
        assert_eq!(rep.down.coverage, Some(0.5));
        assert!(rep.down.coverage95.is_some());
        assert!(rep.down.precision95.is_some());
        assert!(rep.down.recall95.is_some());
        assert_eq!(rep.down.model_mae_bps, Some(0.0));
        assert_eq!(rep.down.persistence_mae_bps, Some(50_000_000.0));
        // Empty `up` direction yields None intervals without panicking.
        assert_eq!(rep.up.coverage95, None);
        assert_eq!(rep.up.precision95, None);
        assert_eq!(rep.up.recall95, None);
    }

    #[test]
    fn v7_05_scorer_rejects_overlap_duplicate_id_and_cutoff_violation() {
        let base = serde_json::json!({
            "schema": 1,
            "trainingEndS": 1000,
            "down": [
                {"id": 1, "startS": 1000, "currentBps": 100, "predictedBps": 100, "basis": "independentCapacity", "futureBps": mk_future(100)}
            ],
            "up": []
        });
        assert!(score_json(&base.to_string()).unwrap_err().contains("trainingEndS"));

        let overlap = serde_json::json!({
            "schema": 1,
            "trainingEndS": 1000,
            "down": [
                {"id": 1, "startS": 1001, "currentBps": 100, "predictedBps": 100, "basis": "independentCapacity", "futureBps": mk_future(100)},
                {"id": 2, "startS": 1020, "currentBps": 100, "predictedBps": 100, "basis": "independentCapacity", "futureBps": mk_future(100)}
            ],
            "up": []
        });
        assert!(score_json(&overlap.to_string()).unwrap_err().contains("overlaps"));

        let dup_id = serde_json::json!({
            "schema": 1,
            "trainingEndS": 1000,
            "down": [
                {"id": 1, "startS": 1001, "currentBps": 100, "predictedBps": 100, "basis": "independentCapacity", "futureBps": mk_future(100)},
                {"id": 1, "startS": 1040, "currentBps": 100, "predictedBps": 100, "basis": "independentCapacity", "futureBps": mk_future(100)}
            ],
            "up": []
        });
        assert!(score_json(&dup_id.to_string()).unwrap_err().contains("duplicate id"));
    }
}
