# V7-03 | Verify services and record incidents

CellCore 7.0 · 27 December 2026 · P0 · Effort/risk: L/Medium · Depends on: 01. Proposed changes, not completed work.

## Goal and drift check

A reachable management interface says little about customer DNS, transport or application service. Correlate existing events without creating a flash database. Work from a clean approved integration head on branch integ/v7-assurance. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- crates/cellcored/src/assurance crates/cellcored/src/main.rs crates/cellcored/src/obs crates/cellcored/src/tokens.rs crates/cellcored/src/http_tests.rs crates/cellcored/src/dataplane/liveness.rs crates/cellcore-model docs/API.md PRIVACY.md
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, crates/cellcored/src/obs/events.rs:1-17:

```text
//! Event log: a bounded RAM ring, detectors that diff consecutive telemetry
//! snapshots (no extra AT), and the hooks other modules call.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use super::{lock, obs};
use crate::{auth::now_secs, state::ModemSnapshot};

/// RAM ring size; the flushed file holds the same.
pub const RING_CAP: usize = 1000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Handover,
```

## Implementation sequence

1. Reuse bound liveness probes. Add opt-in DNS, TCP, TLS and minimal HTTP checks for explicitly approved destinations. Bind family/interface, validate certificates, disable redirects and credentials, cap response size, deadline, bytes/day and concurrency. Stop when exhausted and report unverified. Never schedule speed tests.
2. Implement the pure reducer in cellcore-model and cache results under assurance/. Add GET /api/v1/assurance and /api/v1/assurance/incidents using obs/api.rs patterns. Return schemaVersion, generation, ageMs, family, vantage, reasonCodes, coverage and bounded cursor. Explicitly classify routes in tokens.rs; redact identities and destinations. Expose no raw logs to monitoring tokens.
3. Correlate by incident ID and generation. Initially cap at 64 transitions and 16 summaries, referencing the existing event ring. Count overflow, evict closed first. Open after three misses plus elapsed threshold; close after two successes separated by a normal interval. Exercise DNS-only, no SIM, flaky endpoint, disabled checks, overflow and restart using mocked time.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_03_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_03_
cargo test --locked -p cellcored http::contract_tests::
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

No extra default traffic; DNS-only failure does not reset the bearer. A target outage is not a carrier verdict. Disable any probe whose path or cost cannot be established.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
