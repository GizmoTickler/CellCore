use std::fs;
use std::path::Path;
use std::process::Command;

use cellcore_replay::{diagnose, replay, score};

fn fixtures_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/v7"))
}

#[test]
fn v7_04_replay_check_is_deterministic_and_matches_golden() {
    let dir = fixtures_dir();
    let run1 = replay::check_dir(dir).expect("first replay check");
    let run2 = replay::check_dir(dir).expect("second replay check");
    assert_eq!(run1, run2, "repeat replay runs must match byte-for-byte");
    assert!(run1.contains("checked 9 deterministic trace pairs"), "{run1}");
}

#[test]
fn v7_04_mutating_action_breaks_golden_and_outage_verified_fails_even_if_golden_agrees() {
    let dir = std::env::temp_dir().join(format!("cc-replay-neg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Mutating an action breaks its golden.
    let orig_jsonl = fs::read_to_string(fixtures_dir().join("healthy-control.jsonl")).unwrap();
    let orig_golden = fs::read_to_string(fixtures_dir().join("healthy-control.golden")).unwrap();
    let mutated_jsonl = orig_jsonl.replacen(r#""ok":true"#, r#""ok":false"#, 1);
    fs::write(dir.join("healthy-control.jsonl"), mutated_jsonl).unwrap();
    fs::write(dir.join("healthy-control.golden"), &orig_golden).unwrap();
    let err = replay::check_dir(&dir).unwrap_err();
    assert!(err.contains("golden mismatch"), "{err}");

    // 2. False-verification gate rejects Verified on Outage even if golden agrees.
    let outage_jsonl = concat!(
        r#"{"schema":1,"sequence":1,"boot":1,"generation":1,"family":4,"elapsedMs":0,"event":{"type":"link","connected":true}}"#, "\n",
        r#"{"schema":1,"sequence":2,"boot":1,"generation":1,"family":4,"elapsedMs":10,"event":{"type":"dispatch","cadence":1000,"timeout":500}}"#, "\n",
        r#"{"schema":1,"sequence":3,"boot":1,"generation":1,"family":4,"elapsedMs":20,"event":{"type":"reply","request":2,"ok":true},"label":"outage"}"#, "\n",
    );
    let agreeing_golden = concat!(
        "seq=1 boot=1 gen=1 t=0 v4 link(connected=true) -> Unverified\n",
        "seq=2 boot=1 gen=1 t=10 v4 dispatch(id=2,cad=1000,to=500) -> Unverified\n",
        "seq=3 boot=1 gen=1 t=20 v4 reply(req=2,ok=true,accepted) -> Verified label=Outage\n",
        "summary rows=3 covered=1 coverage=33.3% first_failure=none incidents=0/0/0\n",
    );
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("bad-label.jsonl"), outage_jsonl).unwrap();
    fs::write(dir.join("bad-label.golden"), agreeing_golden).unwrap();
    let err2 = replay::check_dir(&dir).unwrap_err();
    assert!(err2.contains("false-verification gate failed") && err2.contains("sequence 3"), "{err2}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v7_05_holdout_scorer_cli_is_deterministic_and_blocks_promotion() {
    let path = fixtures_dir().join("capacity-holdout.json");
    let raw = fs::read_to_string(&path).unwrap();
    let rep = score::score_json(&raw).unwrap();
    assert!(!rep.promotion_allowed);
    assert!(!rep.auto_apply_enabled);
    assert_eq!(rep.down.demand_only, 1);
    assert_eq!(rep.down.incomplete, 1);
    assert_eq!(rep.down.labeled, 4);
    assert_eq!(rep.down.matched, 3);
    assert!(rep.down.mae_gain_bps.unwrap() > 0.0);

    let bin = env!("CARGO_BIN_EXE_cellcore-replay");
    let out1 = Command::new(bin).args(["score", path.to_str().unwrap()]).output().unwrap();
    let out2 = Command::new(bin).args(["score", path.to_str().unwrap()]).output().unwrap();
    assert!(out1.status.success());
    assert_eq!(out1.stdout, out2.stdout);
}

#[test]
fn v7_06_diagnosis_cli_achieves_target_accuracy_and_abstains_on_controls() {
    let path = fixtures_dir().join("diagnosis.ndjson");
    let raw = fs::read_to_string(&path).unwrap();
    let rep = diagnose::diagnose_ndjson(&raw).unwrap();
    assert_eq!(rep.eligible, 9);
    assert_eq!(rep.top3_eligible, 9);
    assert!(rep.top3_accuracy.unwrap() >= 0.90);
    assert_eq!(rep.abstentions, 6);

    let bin = env!("CARGO_BIN_EXE_cellcore-replay");
    let out = Command::new(bin).args(["diagnose", path.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success());
}
