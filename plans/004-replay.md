# V7-04 | Replay decisions deterministically

CellCore 7.0 · 27 December 2026 · P0 · Effort/risk: L/Low · Depends on: 02, 03. Proposed changes, not completed work.

## Goal and drift check

Testing a second implementation of decision logic gives false confidence. Reuse the exact production reducers with injected time. Work from a clean approved integration head on branch integ/v7-replay. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- Cargo.toml Cargo.lock crates/cellcore-model crates/cellcore-replay crates/cellcored/src/safety crates/cellcored/src/assurance tests/fixtures/v7 docs/evidence/v7 .github/workflows/ci-release.yml
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, crates/cellcored/src/dataplane/liveness.rs:112-123:

```text
/// Pure state transition for per-family active liveness probes.
/// `streak_ms` is how long the current failure streak has lasted (0 for its first
/// failure) and `min_streak_ms` how long it must last before a reconnect is forced.
/// Returns `(usable, next_failures, trigger_zombie_reconnect)`.
pub(crate) fn evaluate_liveness_probe_outcome(
    prev_failures: u8,
    probe_ok: bool,
    streak_ms: u64,
    min_streak_ms: u64,
) -> (Option<bool>, u8, bool) {
    if probe_ok {
        (Some(true), 0, false)
```

## Implementation sequence

1. Create host-only cellcore-replay and share pure admission and assurance rules through cellcore-model. Keep device adapters separate. Parse bounded JSONL with schema, sequence, boot, generation, elapsedMs, event type, typed payload and optional independent label. Reject duplicates, oversized records, unknown schemas and backwards time in one boot.
2. Build a virtual clock, explicit missing-data events and inert effect recorder. Add the check CLI shown below. Canonicalize ordering and IDs. Emit first detection, verdict, proposals, denials and coverage. No network, modem or real action sink.
3. Add golden traces for lock contention, late replies, controller loss, DNS-only failure, restart mid-trial, offload decline, role changes, stale hints and a healthy control. In CI compare two runs byte-for-byte and run negative tests with deliberately broken traces.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_04_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_04_
cargo run --locked -p cellcore-replay -- check tests/fixtures/v7
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

Repeat runs match, corrupt input fails, and changing an action breaks its golden. Stop if replay links into the edge executable or shares no production logic. Replay cannot prove benefit from an unexecuted action.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
