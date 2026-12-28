# V7-00 | Freeze the v6 baseline

CellCore 7.0 · 27 December 2026 · P0 · Effort/risk: M/Low · Depends on: None. Proposed changes, not completed work.

## Goal and drift check

Separate observed v6 behavior from the desired v7 behavior before changing the daemon. Work from a clean approved integration head on branch integ/v7-baseline. Confirm prerequisite evidence, read AGENTS.md and docs/SAFETY.md and check these paths from the repository root:

```bash
git status --short
git diff --stat d93e00dd1cd802fde1f46a32c360ab95d562bb5d..HEAD -- scripts/tests/test-v7-baseline.sh tests/fixtures/v7 docs/evidence/v7 .github/workflows/ci-release.yml crates/cellcored/src/obs/metrics.rs
```

These are the only implementation paths in scope plus your plans/README.md row. Account for prior accepted stages; stop on unrelated edits or unexplained contract drift. Current 6.2.1-1 anchor, .github/workflows/ci-release.yml:65-73:

```text
      - name: Enforce aarch64-musl binary size budget (<= 10.5 MiB)
        run: |
          set -euo pipefail
          bin=target/aarch64-unknown-linux-musl/release/cellcored
          bytes=$(stat -c %s "$bin")
          max_bytes=11010048
          printf 'cellcored aarch64-musl: %s bytes (budget <= %s)\n' "$bytes" "$max_bytes" | tee -a "$GITHUB_STEP_SUMMARY"
          test "$bytes" -le "$max_bytes"
```

## Implementation sequence

1. Create tests/fixtures/v7 with sanitized records for no SIM, idle standby, active failover, connected plus unknown v4, NAT to passthrough, DNS-only failure, handover and process restart. Record generation, monotonic offsets, vantage, legacy output and independent expected service outcome. No identifiers, payloads or credentials.
2. Add characterization tests in obs/metrics.rs alongside renders_v200_wan_family_usable_and_qmi_wds_pkt_drop_counters. Capture connected/None as the legacy fallback, not proof. Pin router 19+6 fields, maintenance suffix, CLI, API and PHY SSE timing. Count extra AT and child processes during cached reads with mocks.
3. Implement scripts/tests/test-v7-baseline.sh to check manifest completeness and built artifacts in CI. Write docs/evidence/v7/baseline.md with SHA, binary bytes, staged web bytes, test counts, known failures and an authorized 24-hour idle/load hardware worksheet: RssAnon, flash writes, network bytes, reset counts, latency p50/p95. Mark missing data pending.

## Tests and acceptance

Start with a failing contract case. Name new module-local Rust tests v7_00_* using fake time and synthetic I/O. Repeat the first focused check after each slice and all checks before handoff. Expected: exit zero, at least one focused case exercised, no skipped required scenarios. Run on Linux with the pinned compiler. If adding a crate, review only intentional workspace lockfile changes before locked builds.

```bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo test --workspace --locked v7_00_
# The historical strict web check is not the v7 size gate.
bash scripts/tests/test-v7-baseline.sh --fixtures
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
test "$(stat -c %s target/aarch64-unknown-linux-musl/release/cellcored)" -le 12582912
scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
```

Eight fixtures pass; corrupt manifest fails. No product behavior changes. Require observed headroom before enabling new collectors; do not increase a budget to fix a failed baseline.

The quoted 10.5 MiB check is the unchanged v6 source anchor. Record its outcome separately. For v7, build the frontend, stage with rl_stage_package and sum every regular file under root/www. Require ≤655,360 bytes. Align CI separately.

## Boundaries and handoff

V7 targets: one size-optimized static edge daemon ≤12 MiB (12,582,912 bytes), steady RssAnon ≤6 MiB, complete staged /www ≤640 KiB (655,360 bytes, including icons and fonts), no maps and no new AT/forks on cached reads. Preserve API v1, CLI, router semantics and offline use. Before radio trials persist partial rollback state. Never disable USB/ADB. No device test, publish, push or release is authorized here. With separate authorization use mgateway0 first; mgateway1 requires primary fiber up, rescue and configuration backups, ≤40 speed tests/day and healthy bearer and Route10 at exit.

Stop on scope expansion, missing prerequisites or a gate failing twice after a targeted correction. Disable the new path or back out its isolated change; preserve pending restorations. Keep tests aligned with the contract. Record revision, test counts, resource change, reversal and unresolved evidence; update the index to DONE only with proof, otherwise BLOCKED with reason.
