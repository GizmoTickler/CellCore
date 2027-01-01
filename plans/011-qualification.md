# V7-11 | Qualify and promote one immutable build

CellCore 7.0 · 27 December 2026 · P0 · Effort/risk: L/High · Depends on: 00–08, 10; 09 if shipped. Proposed changes, not completed work.

## Goal and drift check

A running daemon on mgateway0 (SIM installed, no active plan) does not establish customer service. Publishing production pushes main before the production device upgrade. Work from a clean approved integration head on branch integ/v7-qualification. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- docs/evidence/v7 docs/RELEASING.md docs/ROLLBACK.md README.md CHANGELOG.md crates/cellcored/Cargo.toml Cargo.lock package.json package-lock.json packaging/sdxpinn-cellcore/CONTROL/control scripts/tests/test-v7-release.sh .github/workflows/ci-release.yml
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, scripts/release.sh:13-24:

```text
# Order of a release (docs/RELEASING.md has the detail):
#   build               tests, audits, cross build, package, sign; one local
#                       commit containing the new signed feed/
#   publish staging     push that commit to the `staging` branch and wait
#                       until the staging feed URL serves the signed index
#   deploy staging      upgrade the QA modem from the staging feed and wait
#                       for it to report the new version
#   publish production  only while the QA modem runs the new version: push to
#                       `main`, wait until the production feed URL serves it
#   deploy production   upgrade the production modem and wait for it
#
# The two channels are different feed URLs, so nothing reaches a production
```

## Implementation sequence

1. Implement scripts/tests/test-v7-release.sh to validate a redacted manifest of revision, package digest, version, firmware, role, elapsed time, measurements, unknowns, owner and rollback. Negative fixtures must reject missing gates. Verify v6 config migration, pending trial at restart, N-1 restoration, no SIM, controller loss, management, offload and previously available paths independently of OTA daemon health.
2. Only under separate release approval reserve an unused 7.0.0 revision. Align the six version files, check installer digest, run integration gates and scripts/release.sh build "$VERSION". Save signed hashes and N-1. Then use scripts/release.sh publish staging "$VERSION" followed by scripts/release.sh deploy staging "$VERSION". Verify mgateway0 TLS, auth, UI, CLI, inactive-plan behavior, rollback and memory. No bearer credit here.
3. Require isolated live-SIM qualification or a documented production-canary exception. Before separately authorized scripts/release.sh publish production "$VERSION" and scripts/release.sh deploy production "$VERSION", verify primary fiber, rescue files, config backup and operator access. Match staged digests. Confirm mgateway1 bearer, downstream families and Route10 restoration. On regression freeze rollout and follow docs/ROLLBACK.md for signed N-1. Never reuse a published revision.

## Tests and acceptance

Start with a failing contract case. Use local synthetic fixtures, never live credentials in CI. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
git diff --check
bash scripts/tests/test-v7-release.sh --self-test
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

Self-test rejects incomplete evidence. Require zero unsafe writes, a passing rollback matrix, release-equivalent hardware and service results, resource measurements and matching digests. Record restarts, gaps, flash writes and memory during these tests and resolve unexplained restarts. Proceed to the next authorized step when the evidence passes, without a minimum elapsed qualification period. Stop on missing approvals, fiber, backup, evidence or recovery access.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
