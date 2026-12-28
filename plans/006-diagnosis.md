# V7-06 | Rank causes and explain uncertainty

CellCore 7.0 · 27 December 2026 · P1 · Effort/risk: M/Medium · Depends on: 05. Proposed changes, not completed work.

## Goal and drift check

Identify the likely fault domain without turning correlation into a claim about the carrier. Work from a clean approved integration head on branch integ/v7-diagnosis. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- crates/cellcore-model crates/cellcore-replay crates/cellcored/src/assurance crates/cellcored/src/obs/api.rs tests/fixtures/v7 docs/API.md docs/evidence/v7
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, crates/cellcored/src/obs/events.rs:15-30:

```text
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Handover,
    BandChange,
    RatChange,
    CaChange,
    RegistrationLost,
    RegistrationRegained,
    BearerChange,
    PublicIpChange,
    QuecwatchRecovery,
    R10Action,
    ScheduledReboot,
    DaemonStart,
    OtaInstall,
    FailoverStart,
```

## Implementation sequence

1. Implement a versioned rule table for no SIM, RF degradation, scheduling pressure, queueing, offload fallback, downstream path, DNS, tunnel, thermal and unknown. Define required evidence, contradictions, age, service scope and one discriminating check per rule.
2. Return at most three hypotheses with stable reason codes, supporting and contrary event IDs, confidence band, expiry and next test. No invented probabilities. DNS-only plus working IP excludes CFUN. Missing downstream evidence cannot mean failure. Attach the rule version and result to each incident.
3. Add positive, negative and contradictory fixtures per rule. Score held-out cases using independent labels. Publish class confusion, abstentions, top-one and top-three results, separating synthetic and field cases. Test forward-compatible unknown codes.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_06_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_06_
cargo run --locked -p cellcore-replay -- check tests/fixtures/v7
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

Every ranked explanation has fresh evidence and a negative control. Suppress unqualified causes and return unknown instead of proposing disruption. Target 90% top-three on eligible independent cases.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
