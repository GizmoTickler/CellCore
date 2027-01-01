# V7-02 | Serialize radio and recovery actions

CellCore 7.0 · 27 December 2026 · P0 · Effort/risk: L/High · Depends on: 01. Proposed changes, not completed work.

## Goal and drift check

The CFUN emergency path continues after a lock timeout. Simply deleting that behavior risks stranding an offline gateway. Replace it only after proving safe handoff. Work from a clean approved integration head on branch integ/v7-coordinator. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- crates/cellcored/src/main.rs crates/cellcored/src/safety crates/cellcored/src/radio.rs crates/cellcored/src/state.rs crates/cellcored/src/revert.rs crates/cellcored/src/mbn_trial.rs crates/cellcored/src/handlers crates/cellcored/src/telemetry crates/cellcored/src/dataplane crates/cellcored/src/obs crates/cellcored/src/ipc.rs docs/SAFETY.md
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, crates/cellcored/src/telemetry/linkwatch.rs:270-282:

```text
pub(super) async fn run_stage2_cfun_cycle(state: &AppState) {
    let guard = crate::radio::lock_bounded(state, Duration::from_secs(8)).await;
    if guard.is_none() {
        state.push_daemon_log("LinkWatch: radio_lock busy for 8s; continuing CFUN recovery");
    }
    let _ = state
        .smd
        .exec("AT+CFUN=0", Priority::Emergency, Duration::from_secs(10))
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let _ = ensure_cfun_one_with_retries(state, Duration::from_secs(12)).await;
    crate::handlers::forget_radio_mode(state);
    drop(guard);
```

## Implementation sequence

1. Inventory CFUN, WDS, SIM, cell recovery, operator, scheduler and router writers. Map resource sets, lock order, priority, failover guard, deadline and restoration semantics. Introduce one admission table in safety/ with action ID, generation, exclusive lease, cancellation and terminal reason. Do not hold shared state locks across I/O.
2. Migrate stage-two recovery and preferred SIM first, then the remaining writers. Require cooperative cancellation acknowledgement at a safe boundary before emergency transfer. Timeout alone never authorizes a second writer. Recheck role and generation after waiting. Preserve explicit Route10 emergency priority without bypassing serialization. Surface stalled ownership and bounded supervised escalation.
3. Persist the existing partial restoration record before any band, RAT, cell lock, MBN or tuning trial write. Restore before new work on restart. Treat MBN reset as a full OS reboot. Inject contention, persistence failure, cancellation and crashes before/after each irreversible boundary. Never replay a completed destructive step.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_02_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_02_
cargo test --locked -p cellcored radio::
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

Maximum one conflicting writer, zero unjournaled trials, no idle optimization while active and bounded emergency escalation. If safe quiescence cannot be shown, retain the known recovery path and block new automation.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
