# V7-05 | Forecast sustainable capacity

CellCore 7.0 · 27 December 2026 · P1 · Effort/risk: L/Medium · Depends on: 04. Proposed changes, not completed work.

## Goal and drift check

Confidence in the PHY ceiling is not confidence in actual goodput. Low demand is not low capacity. Work from a clean approved integration head on branch integ/v7-capacity. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- crates/cellcore-model crates/cellcore-replay crates/cellcored/src/dataplane/phy_capacity.rs crates/cellcored/src/obs/metrics.rs tests/fixtures/v7 docs/evidence/v7
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, crates/cellcored/src/dataplane/phy_capacity.rs:1058-1077:

```text
    let (ceiling_confidence, model_basis) = if !registered {
        ("none", "offline")
    } else if rrc_state == "IDLE_CAMPED" {
        ("low", "channel_model_idle")
    } else if !idle_or_keepalive_dl && scheduled_dl_se.is_some() && scheduled_mimo_rank.is_some() {
        ("high", "scheduled_mcs")
    } else {
        ("medium", "channel_sinr_cqi")
    };

    PhyCapacitySnapshot {
        updated_at_ms: mono_ms(),
        dl_phy_ceiling_mbps: round1(dl_mbps),
        ul_phy_ceiling_mbps: round1(ul_mbps),
        is_estimate: registered,
        ceiling_confidence: ceiling_confidence.to_string(),
        model_basis: model_basis.to_string(),
        pre_congestion_signal: signal.to_string(),
        rrc_camp_posture: posture.to_string(),
        rrc_state: rrc_state.to_string(),
```

## Implementation sequence

1. Preserve original PHY and SSE fields. Add nullable directional scheduled, sustainable and delivered rates with basis, count, freshness and uncertainty. Do not call a counter delta application goodput. Abstain without demand-qualified evidence.
2. Use streaming baselines with at most 16 local contexts and bounded eviction. Reset on generation changes; gate learning on stable load, valid counter deltas and fresh scheduling. Test idle-to-loaded, rank drop, offload fallback, sparse data, resets and thermal limitation.
3. Start with one forecast: 25% sustained capacity decline lasting at least ten seconds in the next 30 seconds. Predeclare labels, hold out whole later incidents and compare with last-value persistence. Record median absolute error, coverage, lead time and false alarms/device-day by direction.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_05_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_05_
cargo run --locked -p cellcore-replay -- check tests/fixtures/v7
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

No false zero on idle or unsupported observations. Suppress the forecast unless it beats persistence at matched coverage. Block training if demand is the only label. No shaping or radio changes.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
